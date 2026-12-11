//! Detecting attacks in what app-lb already sees.
//!
//! [`crate::obs`] records *what happened*. Nothing there decides whether what
//! happened was an attack, and three things follow from that which this module
//! exists to fix:
//!
//! * **Authentication failure was invisible.** The admin gate answered a bad
//!   credential with a 401 and logged nothing at all, so a password spray against
//!   `/dashboard` left no trace anywhere.
//! * **Scanner traffic was noticed and thrown away.** `/wp-login.php` probes
//!   already accumulate in the unrouted access log; nothing read them.
//! * **Anomalies were only visible to somebody watching.** `crate::metrics`
//!   would show a 5xx surge on the dashboard, to whoever happened to be looking.
//!
//! # Shape
//!
//! A second, independent pipeline beside [`crate::obs`] — not a tee inside
//! [`crate::obs::LogSink`]. That is deliberate: `obs::from_env` returns `None`
//! whenever `APP_LB_OBS_URL` is unset, so a SIEM living inside it would silently
//! not exist on every host without a log collector, which is the opposite of what
//! a security control should do. This one is on unless `APP_LB_SIEM=0`.
//!
//! ```text
//! proxy::logging ─┐
//! admin::authorize├─→ SecuritySink ──try_send──→ Engine ──→ AlertRing ──→ GET /security
//! auth sign-in   ─┘   (bounded queue)            │          (in memory)
//!                                                └────────→ obs::LogSink → app-obs
//!                                                           source="security"
//! ```
//!
//! # This must never become a dependency of the data plane
//!
//! The same invariant [`crate::obs`] holds, for the same reason and by the same
//! means: recording is a `try_send` into a bounded queue and nothing else. No
//! lock, no await, no I/O, no `SiemLog` construction on the request path. A SIEM
//! that can add latency to a request is a SIEM that gets switched off. When the
//! queue is full, observations are dropped and counted — and because *that*
//! failure mode makes a busy network look quiet, [`SiemSnapshot::dropped`] and
//! [`SiemSnapshot::clients_at_capacity`] are reported on `/metrics`, on
//! `/security` and on the dashboard rather than hidden in a counter.
//!
//! # What is borrowed from `u-siem`, and what is not
//!
//! The crate supplies the *vocabulary*: [`SiemLog`] as an ECS-shaped field bag,
//! [`SiemField`], the field-name constants, and the [`LogParser`] /
//! [`LogEnrichment`] traits. Normalizing through them is what makes an app-lb
//! security log indexable next to anything else ECS-shaped, and it keeps these
//! parsers liftable into a real u-siem kernel later without a rewrite.
//!
//! It does **not** supply windowing. `SiemRule::matches` sees one log and no
//! history, so "5 auth failures from one address in 60 seconds" — two of the
//! three detection categories here — is not expressible in it. Those are plain
//! Rust in [`Windows`]. Rule state in u-siem is fed by kernel-side machinery
//! behind `SiemDatasetManager`, which app-lb deliberately does not run. Signature
//! matching also uses one [`RegexSet`] pass rather than `RuleOperator::Matches`
//! per subrule, because it sits on a per-request path.
//!
//! # Bounded by construction
//!
//! Unbounded per-client state is how a detector becomes the vulnerability. Two
//! rules, both load-bearing, both tested:
//!
//! * Every window is a fixed ring of time buckets and distinct-path counting is
//!   a 64-bit sketch — never a `Vec` of timestamps or a set of strings. Cost per
//!   tracked client is constant, and no attacker-controlled string is retained.
//! * At [`SiemConfig::max_clients`] the table sweeps expired entries and then
//!   *drops the new observation* rather than evicting a live one. Evicting the
//!   least-recently-seen is precisely what an attacker engineers, by flooding
//!   fresh addresses to push their own activity out of the table.

use async_trait::async_trait;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc;

use usiem::components::dataset::holder::DatasetHolder;
use usiem::components::enrichment::LogEnrichment;
use usiem::components::parsing::{GeneratorConfig, LogGenerator, LogParser, LogParsingError};
use usiem::events::field::SiemField;
use usiem::events::field_dictionary as fd;
use usiem::events::ip::SiemIp;
use usiem::events::schema::{FieldSchema, FieldType};
use usiem::events::SiemLog;

use crate::bots::{AGENTS, Agent, BotClass, Classifier, RangeBook, Verification};
use crate::obs::{self, Access, LogSink, Record};

/// The `source` every alert record carries into app-obs, beside the existing
/// `access`, `app-lb` and `job`.
pub const SECURITY_SOURCE: &str = "security";

/// The origin every [`SiemLog`] this module builds is stamped with.
const ORIGIN: &str = "app-lb";

/// Ceiling on the path handed to the signature matcher. Deliberately four times
/// [`crate::obs`]'s `MAX_PATH`: truncating at 512 would cut the tail off a long
/// injection payload and blind the matcher to exactly the requests worth
/// catching. What reaches an *alert* is re-truncated to [`MAX_ALERT_PATH`].
const MAX_SCAN_PATH: usize = 2048;
const MAX_ALERT_PATH: usize = 512;

/// Ceiling on a query-parameter *name* recorded in an alert. Names are short;
/// anything longer is someone probing the alert store itself.
const MAX_PARAM_NAME: usize = 64;

/// Ceiling on the `User-Agent` handed to the bot classifier — the same 512
/// bytes the guard scans.
const MAX_USER_AGENT: usize = 512;

/// Buckets per detection window. Twelve is a five-second resolution on the
/// default sixty-second window — fine enough that a burst is not smeared across
/// the whole window, coarse enough to stay in 48 bytes.
const BUCKETS: usize = 12;

// -- configuration ---------------------------------------------------------

/// Thresholds and caps, all environment-only like the rest of app-lb's
/// process-level configuration.
///
/// Defaults are **on**. app-lb's other optional subsystems (`APP_LB_OBS_URL`,
/// `APP_LB_ACME_EMAIL`) are opt-in because they need external configuration — an
/// endpoint, a contact address. This needs none, and a security feature somebody
/// has to remember to enable protects nobody. `APP_LB_SIEM=0` is the escape
/// hatch rather than `=1` being the entry.
#[derive(Debug, Clone)]
pub struct SiemConfig {
    pub queue_capacity: usize,
    pub alert_capacity: usize,
    /// Seconds. Every rate-based rule counts within this.
    pub window: i64,
    pub max_clients: usize,
    pub auth_threshold: u32,
    pub scan_threshold: u32,
    pub rate_threshold: u32,
    /// Seconds. A repeat inside this folds into the open alert.
    pub suppress: i64,
    /// Ceiling on *new* (unfolded) alerts per minute.
    pub max_alerts_per_min: u32,
    /// Match signatures against the query string as well as the path. See
    /// [`AccessObs::scan_query`] for why this is safe and what it costs.
    pub scan_query: bool,
    /// Ship alerts to app-obs as `source="security"` records.
    pub ship: bool,
    /// Classify automated clients by `User-Agent` (`APP_LB_BOTS`).
    pub bots: bool,
    /// Fetch operators' published crawler ranges to verify claims
    /// (`APP_LB_BOTS_RANGES`). Off means no outbound requests, and every claim
    /// stays `claimed` or `unverifiable`.
    pub bot_ranges: bool,
    /// Seconds between range refreshes.
    pub bot_refresh: u64,
    /// Seconds the bot-traffic table counts over. Longer than the detection
    /// window on purpose: "who crawled this in the last hour" is the question.
    pub bot_window: i64,
    /// Rules switched off (`APP_LB_SIEM_DISABLE=rule,rule`). An entry ending
    /// in `.` switches off a family: `bot.` silences every `bot.*` rule.
    pub disabled: Vec<String>,
    /// Ceiling on deployments, subjects and probed paths tracked at once by
    /// the aggregate rules. Refuses new keys when full, like the client table.
    pub max_tracked: usize,
    /// `auth.distributed-stuffing`: failures against one deployment in a
    /// window, from at least `stuffing_sources` distinct sources.
    pub stuffing_failures: u32,
    pub stuffing_sources: u32,
    /// `auth.targeted-account`: distinct sources failing as one identity.
    pub targeted_sources: u32,
    /// `auth.success-after-failures`: failures in the window before a
    /// successful sign-in reads as a takeover.
    pub takeover_failures: u32,
    /// `traffic.error-surge`: requests a deployment needs in the window before
    /// its 5xx ratio is judged, the ratio it must reach, and how many times
    /// its own hour-long baseline that must be.
    pub surge_min_requests: u32,
    pub surge_ratio: f64,
    pub surge_factor: f64,
    /// `traffic.distributed-scan`: distinct sources drawing a 404 on one path.
    pub distributed_scan_sources: u32,
    /// `bot.ai-agent-burst`: requests per minute from one AI agent to one
    /// deployment.
    pub agent_burst_per_min: u32,
    /// `bot.headless`: headless-looking requests from one source per window.
    pub headless_threshold: u32,
    /// `web.oversized-headers`: header count and total bytes.
    pub max_headers: u32,
    pub max_header_bytes: u32,
    /// Fetch each deployment's `robots.txt` for `bot.robots-violation`
    /// (`APP_LB_BOTS_ROBOTS`).
    pub robots: bool,
    /// Verify Web Bot Auth signatures, fetching agents' key directories
    /// (`APP_LB_BOTS_WEB_BOT_AUTH`).
    pub web_bot_auth: bool,
    /// `admin.new-source`: days a network stays known after its last admin
    /// request.
    pub admin_source_days: u32,
}

impl SiemConfig {
    fn from_env() -> Self {
        Self {
            queue_capacity: obs::env_usize("APP_LB_SIEM_QUEUE_CAPACITY", 4096),
            alert_capacity: obs::env_usize("APP_LB_SIEM_ALERT_CAPACITY", 512),
            window: obs::env_usize("APP_LB_SIEM_WINDOW_SECS", 60) as i64,
            max_clients: obs::env_usize("APP_LB_SIEM_MAX_CLIENTS", 16384),
            auth_threshold: obs::env_usize("APP_LB_SIEM_AUTH_THRESHOLD", 8) as u32,
            scan_threshold: obs::env_usize("APP_LB_SIEM_SCAN_THRESHOLD", 30) as u32,
            rate_threshold: obs::env_usize("APP_LB_SIEM_RATE_THRESHOLD", 600) as u32,
            suppress: obs::env_usize("APP_LB_SIEM_SUPPRESS_SECS", 300) as i64,
            max_alerts_per_min: obs::env_usize("APP_LB_SIEM_MAX_ALERTS_PER_MIN", 60) as u32,
            scan_query: obs::env_flag("APP_LB_SIEM_SCAN_QUERY", true),
            ship: obs::env_flag("APP_LB_SIEM_SHIP", true),
            bots: obs::env_flag("APP_LB_BOTS", true),
            bot_ranges: obs::env_flag("APP_LB_BOTS_RANGES", true),
            bot_refresh: obs::env_usize("APP_LB_BOTS_REFRESH_SECS", 86_400).max(60) as u64,
            bot_window: obs::env_usize("APP_LB_BOTS_WINDOW_SECS", 3_600).max(60) as i64,
            disabled: parse_disabled(&std::env::var("APP_LB_SIEM_DISABLE").unwrap_or_default()),
            max_tracked: obs::env_usize("APP_LB_SIEM_MAX_TRACKED", 4096).max(16),
            stuffing_failures: env_u32("APP_LB_SIEM_STUFFING_FAILURES", 40),
            stuffing_sources: env_u32("APP_LB_SIEM_STUFFING_SOURCES", 10),
            targeted_sources: env_u32("APP_LB_SIEM_TARGETED_SOURCES", 5),
            takeover_failures: env_u32("APP_LB_SIEM_TAKEOVER_FAILURES", 5),
            surge_min_requests: env_u32("APP_LB_SIEM_SURGE_MIN_REQUESTS", 50),
            surge_ratio: env_f64("APP_LB_SIEM_SURGE_RATIO", 0.25),
            surge_factor: env_f64("APP_LB_SIEM_SURGE_FACTOR", 3.0),
            distributed_scan_sources: env_u32("APP_LB_SIEM_DISTRIBUTED_SCAN_SOURCES", 10),
            agent_burst_per_min: env_u32("APP_LB_SIEM_AGENT_BURST_PER_MIN", 120),
            headless_threshold: env_u32("APP_LB_SIEM_HEADLESS_THRESHOLD", 10),
            max_headers: env_u32("APP_LB_SIEM_MAX_HEADERS", 100),
            max_header_bytes: env_u32("APP_LB_SIEM_MAX_HEADER_BYTES", 32_768),
            robots: obs::env_flag("APP_LB_BOTS_ROBOTS", true),
            web_bot_auth: obs::env_flag("APP_LB_BOTS_WEB_BOT_AUTH", true),
            admin_source_days: env_u32("APP_LB_SIEM_ADMIN_SOURCE_DAYS", 7).max(1),
        }
    }

    /// Whether `rule` may raise alerts. Detection state is still kept for a
    /// disabled rule; only its alerts are dropped.
    pub fn enabled(&self, rule: &str) -> bool {
        !self.disabled.iter().any(|d| {
            if d.ends_with('.') {
                rule.starts_with(d.as_str())
            } else {
                rule == d
            }
        })
    }
}

fn parse_disabled(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty())
        .collect()
}

fn env_u32(name: &str, default: u32) -> u32 {
    obs::env_usize(name, default as usize).min(u32::MAX as usize) as u32
}

/// A positive finite float, else `default` — a typo must not switch a rule
/// into firing on everything.
fn env_f64(name: &str, default: f64) -> f64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(default)
}

// -- what the sources hand over --------------------------------------------

/// One thing worth analysing.
///
/// Flat, owned, `Copy`-where-it-matters data — never a [`SiemLog`]. Building one
/// of those is a dozen allocations and two tree inserts, which is fine in the
/// background task and not fine on a request path.
#[derive(Debug)]
pub enum Observation {
    Access(Box<AccessObs>),
    Auth(Box<AuthObs>),
    Admin(Box<AdminObs>),
}

/// One proxied request, as [`crate::proxy`] saw it.
#[derive(Debug)]
pub struct AccessObs {
    pub ts: i64,
    /// Parsed once, here, so every downstream map keys on 17 bytes of `Copy`
    /// data instead of a `String`. A pingora unix-socket peer stringifies to a
    /// path and fails to parse, which correctly excludes it from IP-keyed
    /// detection rather than inventing a key for it.
    pub client: Option<IpAddr>,
    pub deployment: Option<Box<str>>,
    pub method: Box<str>,
    pub path: Box<str>,
    pub host: Option<Box<str>>,
    /// Present only under `APP_LB_SIEM_SCAN_QUERY`, and **consumed by the
    /// matcher, never stored**.
    ///
    /// This is the one place app-lb's "the query string is never logged" rule is
    /// bent, and the bend is structural rather than promised: the raw query
    /// arrives here as its own field, is read by [`Signatures::scan`], and dies
    /// with the observation. It is not on [`Access`], so no code path exists that
    /// could carry it into a [`Record`] and out to app-obs. On a match the alert
    /// records the parameter *name* only — `web.sqli in query parameter "id"` —
    /// never the value. Most SQLi and XSS payloads live in a parameter value; a
    /// path-only detector is blind to them, and this is the narrowest way to see
    /// them that keeps the credential in an OAuth callback out of the log store.
    pub scan_query: Option<Box<str>>,
    /// Clipped to [`MAX_USER_AGENT`]. Read by the bot classifier and **never
    /// stored**: an alert carries the catalog name it matched, not this text.
    pub user_agent: Option<Box<str>>,
    pub status: Option<u16>,
    pub duration_nanos: u64,
    pub bytes: u64,
    /// What the request's headers looked like, as counts and flags. No header
    /// value is kept here.
    pub headers: HeaderFacts,
    /// A Web Bot Auth signature, when the request carried one. The three
    /// headers are signed public values, not credentials, and are read by the
    /// verifier and never stored.
    pub signed: Option<Box<crate::bot_auth::SignedHeaders>>,
    /// Arrived from another fleet member, which already inspected the
    /// client's own headers; the header rules skip it.
    pub hop: bool,
    /// A security group refused the request, or would have.
    pub group_denial: Option<Box<GroupDenial>>,
}

/// A security group's verdict on one request (`security_groups.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDenial {
    pub namespace: String,
    pub group: String,
    /// Refused; `false` for a group in monitor mode, which only reports.
    pub enforced: bool,
}

/// Headers that would otherwise mislead an upstream into believing the
/// client is local. app-lb overwrites `X-Forwarded-For` itself, but an
/// application may read any of these.
const FORWARDED_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "x-originating-ip",
    "x-remote-addr",
    "x-remote-ip",
];

/// Headers that rewrite the request path inside some frameworks, bypassing
/// path-based access control at the edge.
const OVERRIDE_HEADERS: &[&str] = &["x-original-url", "x-rewrite-url"];

/// The shape of a request's headers: sizes and the presence of a few that
/// detection cares about. Built on the completion path, so it reads each
/// header once and allocates nothing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeaderFacts {
    pub count: u32,
    /// Names plus values, in bytes.
    pub bytes: u32,
    pub accept_language: bool,
    /// An `Authorization` header or a cookie: the request presented
    /// *something*, so it is not an anonymous probe.
    pub credentials: bool,
    /// The first path-override header present.
    pub override_header: Option<&'static str>,
    /// A forwarding header claims the client is loopback.
    pub forwarded_loopback: bool,
}

impl HeaderFacts {
    pub fn of(h: &http::HeaderMap) -> Self {
        let mut f = Self::default();
        for (name, value) in h.iter() {
            f.count = f.count.saturating_add(1);
            f.bytes = f
                .bytes
                .saturating_add((name.as_str().len() + value.len()).min(u32::MAX as usize) as u32);
        }
        f.accept_language = h.contains_key(http::header::ACCEPT_LANGUAGE);
        f.credentials =
            h.contains_key(http::header::AUTHORIZATION) || h.contains_key(http::header::COOKIE);
        f.override_header = OVERRIDE_HEADERS.iter().copied().find(|n| h.contains_key(*n));
        f.forwarded_loopback = FORWARDED_HEADERS.iter().any(|n| {
            h.get_all(*n).iter().any(|v| {
                v.to_str().unwrap_or("").split(',').any(|part| {
                    let part = part.trim().trim_start_matches('[');
                    let part = part.split(']').next().unwrap_or(part);
                    part.eq_ignore_ascii_case("localhost")
                        || part.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
                        || part
                            .rsplit_once(':')
                            .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
                            .is_some_and(|ip| ip.is_loopback())
                })
            })
        });
        f
    }
}

/// The Web Bot Auth headers, clipped, when all of `Signature` and
/// `Signature-Input` are present.
pub fn signed_headers(h: &http::HeaderMap) -> Option<Box<crate::bot_auth::SignedHeaders>> {
    let get = |n: &str| {
        h.get(n)
            .and_then(|v| v.to_str().ok())
            .map(|v| Box::from(clip(v, crate::bot_auth::MAX_HEADER)))
    };
    Some(Box::new(crate::bot_auth::SignedHeaders {
        signature: get("signature")?,
        input: get("signature-input")?,
        agent: get("signature-agent"),
    }))
}

/// One successful admin API request, for the audit rules.
#[derive(Debug)]
pub struct AdminObs {
    pub ts: i64,
    pub client: Option<IpAddr>,
    pub event: AdminEvent,
    /// Who: `operator`, `token <name> (<id>)`, or a federated user. Clipped.
    pub actor: Box<str>,
    pub method: Box<str>,
    pub path: Box<str>,
}

/// What an admin request did, as far as the audit rules care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminEvent {
    /// Anything else — counted only for `admin.new-source`.
    Request,
    TokenMinted,
    RuleChanged,
    PluginChanged,
}

impl AdminEvent {
    /// Classify a request the gate admitted and the handler answered with a
    /// success, by its route template and method.
    pub fn of(method: &str, route: &str) -> Self {
        match (method, route) {
            ("POST", "/tokens") => Self::TokenMinted,
            ("POST", "/security/rules")
            | ("PATCH" | "DELETE", "/security/rules/:id")
            | ("PUT" | "DELETE", "/namespaces/:name/security-groups/:group") => Self::RuleChanged,
            ("PUT" | "DELETE", "/api/plugins/:id")
            | ("POST", "/api/plugins/:id/enable" | "/api/plugins/:id/disable")
            | ("PUT" | "DELETE", "/namespaces/:name/plugins/:id") => Self::PluginChanged,
            _ => Self::Request,
        }
    }
}

/// One rejected credential.
#[derive(Debug)]
pub struct AuthObs {
    pub ts: i64,
    pub client: Option<IpAddr>,
    pub deployment: Option<Box<str>>,
    pub path: Box<str>,
    pub action: AuthAction,
    /// The credential *scheme* only — never the credential.
    pub scheme: AuthScheme,
    /// Set only for [`AuthAction::SigninRefused`], where the address is already
    /// in a `tracing::info!` and the rule that needs it counts *distinct*
    /// addresses from one source to spot enumeration.
    pub subject: Option<Box<str>>,
}

/// Which gate said no. Becomes `event.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthAction {
    /// Admin API: no usable credential.
    AdminRejected,
    /// Admin API: the credential was good and the scope was not.
    AdminScope,
    /// Data-plane app-token gate: a bearer was presented and rejected.
    GateToken,
    /// Data-plane JWT gate: a token was presented and did not verify or did not
    /// satisfy the gate's claims.
    GateJwt,
    /// Sign-in: the state/nonce did not match the flow cookie. CSRF-shaped.
    SigninState,
    /// Sign-in: the OAuth token exchange failed.
    SigninExchange,
    /// Sign-in: the id token was rejected.
    SigninToken,
    /// Sign-in: a valid identity the allow-list refused.
    SigninRefused,
    /// Sign-in: completed, and a session issued. Not a failure: it is what
    /// `auth.success-after-failures` looks for after a run of failures.
    SigninSuccess,
}

impl AuthAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::AdminRejected => "admin-rejected",
            Self::AdminScope => "admin-scope",
            Self::GateToken => "gate-token",
            Self::GateJwt => "gate-jwt",
            Self::SigninState => "signin-state",
            Self::SigninExchange => "signin-exchange",
            Self::SigninToken => "signin-token",
            Self::SigninRefused => "signin-refused",
            Self::SigninSuccess => "signin-success",
        }
    }

    /// Whether this counts toward the brute-force window. A provider-side token
    /// exchange failure is usually a hiccup rather than an attempt, and counting
    /// it would let a flaky IdP raise a brute-force alert.
    fn counts_as_attempt(self) -> bool {
        !matches!(self, Self::SigninExchange | Self::SigninSuccess)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    None,
    Basic,
    Bearer,
}

impl AuthScheme {
    /// Read the scheme off an `Authorization` header without decoding it.
    ///
    /// Deliberately not parsing the credential: `DashboardAuth::accepts` is one
    /// constant-time compare against a precomputed header precisely so no base64
    /// decode happens per request, and decoding on the *failure* path would
    /// reintroduce parsing of unauthenticated attacker input for no detection
    /// gain — the detector keys on address, not on username.
    pub fn of(header: Option<&str>) -> Self {
        match header {
            Some(h) if h.len() >= 6 && h[..6].eq_ignore_ascii_case("basic ") => Self::Basic,
            Some(h) if h.len() >= 7 && h[..7].eq_ignore_ascii_case("bearer ") => Self::Bearer,
            _ => Self::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Basic => "basic",
            Self::Bearer => "bearer",
        }
    }
}

// -- the write end ---------------------------------------------------------

/// Cloned to every source. Cheap to clone and safe to hold anywhere.
#[derive(Clone)]
pub struct SecuritySink {
    tx: mpsc::Sender<Observation>,
    stats: Arc<SiemStats>,
    scan_query: bool,
    /// Networks whose ordinary admin requests were offered recently.
    admin_seen: Arc<Mutex<HashMap<String, i64>>>,
}

/// How long an ordinary admin request from one network is not offered again.
const ADMIN_REOFFER_MS: i64 = 600_000;

/// The network an admin source is remembered by: a /24 for IPv4 and a /48
/// for IPv6, so an operator's DHCP lease changing is not a new network.
pub fn admin_network(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

impl SecuritySink {
    /// Queue one proxied request.
    ///
    /// Borrows rather than consuming, because [`crate::obs::LogSink::send_access`]
    /// still needs to move the same [`Access`] afterwards. `Access` is not
    /// `Clone`, so if anyone ever reorders those two calls it stops compiling —
    /// which is the good outcome.
    pub fn observe_access(
        &self,
        access: &Access<'_>,
        query: Option<&str>,
        headers: &http::HeaderMap,
        hop: bool,
        group_denial: Option<&GroupDenial>,
    ) {
        let user_agent = headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        let obs = AccessObs {
            ts: obs::now_millis(),
            client: access.client.as_deref().and_then(|c| c.parse().ok()),
            deployment: access.deployment.map(Box::from),
            method: Box::from(access.method),
            path: Box::from(clip(access.path, MAX_SCAN_PATH)),
            host: access.host.map(Box::from),
            scan_query: match (self.scan_query, query) {
                (true, Some(q)) if !q.is_empty() => Some(Box::from(clip(q, MAX_SCAN_PATH))),
                _ => None,
            },
            user_agent: user_agent
                .filter(|ua| !ua.is_empty())
                .map(|ua| Box::from(clip(ua, MAX_USER_AGENT))),
            status: access.status,
            duration_nanos: access.duration.as_nanos().min(u64::MAX as u128) as u64,
            bytes: access.bytes as u64,
            headers: HeaderFacts::of(headers),
            signed: signed_headers(headers),
            hop,
            group_denial: group_denial.map(|d| Box::new(d.clone())),
        };
        self.offer(Observation::Access(Box::new(obs)));
    }

    /// Queue one successful admin request, for the audit rules.
    ///
    /// Mutations are always offered. Other requests are offered only for a
    /// network not offered in the last ten minutes, so a dashboard polling
    /// every ten seconds costs the queue one observation, not sixty.
    pub fn observe_admin(&self, admin: AdminObs) {
        if admin.event == AdminEvent::Request {
            let Some(net) = admin.client.map(admin_network) else {
                return;
            };
            let mut seen = self.admin_seen.lock().expect("admin seen lock");
            if seen.get(&net).is_some_and(|t| admin.ts - t < ADMIN_REOFFER_MS) {
                return;
            }
            if seen.len() >= 1024 {
                seen.retain(|_, t| admin.ts - *t < ADMIN_REOFFER_MS);
                if seen.len() >= 1024 {
                    seen.clear();
                }
            }
            seen.insert(net, admin.ts);
        }
        self.offer(Observation::Admin(Box::new(admin)));
    }

    /// Queue one rejected credential.
    pub fn observe_auth(&self, auth: AuthObs) {
        self.offer(Observation::Auth(Box::new(auth)));
    }

    /// The only `try_send`. Never blocks, never awaits, never does I/O — see the
    /// module header, and [`crate::obs::LogSink::send`], whose discipline this
    /// copies exactly.
    fn offer(&self, o: Observation) {
        let counter = match self.tx.try_send(o) {
            Ok(()) => &self.stats.observed,
            Err(_) => &self.stats.dropped,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Truncate on a char boundary without allocating when it is not needed.
fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// -- counters --------------------------------------------------------------

/// Counters for the pipeline itself.
#[derive(Debug, Default)]
pub struct SiemStats {
    observed: AtomicU64,
    dropped: AtomicU64,
    analyzed: AtomicU64,
    raised: AtomicU64,
    suppressed: AtomicU64,
    tracked_clients: AtomicU64,
    clients_at_capacity: AtomicBool,
}

impl SiemStats {
    pub fn snapshot(&self) -> SiemSnapshot {
        SiemSnapshot {
            observed: self.observed.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            analyzed: self.analyzed.load(Ordering::Relaxed),
            raised: self.raised.load(Ordering::Relaxed),
            suppressed: self.suppressed.load(Ordering::Relaxed),
            tracked_clients: self.tracked_clients.load(Ordering::Relaxed),
            clients_at_capacity: self.clients_at_capacity.load(Ordering::Relaxed),
        }
    }
}

/// What `/metrics` and `/security` report about the engine.
///
/// `dropped` and `clients_at_capacity` are the two worth watching: both mean the
/// SIEM has stopped seeing part of the traffic, and a SIEM that has quietly
/// stopped looking is indistinguishable from a quiet network.
#[derive(Debug, Clone, Serialize)]
pub struct SiemSnapshot {
    pub observed: u64,
    pub dropped: u64,
    pub analyzed: u64,
    pub raised: u64,
    pub suppressed: u64,
    pub tracked_clients: u64,
    pub clients_at_capacity: bool,
}

// -- client identity -------------------------------------------------------

/// A source address, normalized to the unit worth counting: IPv4 to /32, IPv6 to
/// /64.
///
/// Keying on the full IPv6 address would be free to defeat — a /64 is the
/// standard end-site allocation, so an attacker rotates the low 64 bits at no
/// cost and every per-source rule counts one attempt per address forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ClientKey(u128);

impl ClientKey {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self(u32::from(v4) as u128),
            // Mark the v6 side so a v4 address can never collide with a v6 /64.
            IpAddr::V6(v6) => Self((u128::from(v6) >> 64) | (1 << 127)),
        }
    }
}

// -- bounded windows -------------------------------------------------------

/// A sliding count with no allocation and no timestamp list.
///
/// `BUCKETS` fixed slots advanced by zeroing whatever was skipped past. A
/// `VecDeque<Instant>` per client would be an allocation per request and an
/// unbounded one under exactly the load where it matters.
#[derive(Debug, Default, Clone)]
struct RingCounter {
    slots: [u32; BUCKETS],
    /// Epoch millis at which the current head bucket started.
    head_start: i64,
    head: u8,
}

impl RingCounter {
    fn advance(&mut self, now: i64, window: i64) {
        let bucket = (window * 1000 / BUCKETS as i64).max(1);
        if self.head_start == 0 {
            self.head_start = now;
            return;
        }
        let steps = (now - self.head_start) / bucket;
        if steps <= 0 {
            return;
        }
        if steps >= BUCKETS as i64 {
            self.slots = [0; BUCKETS];
        } else {
            for i in 1..=steps {
                let idx = (self.head as i64 + i) as usize % BUCKETS;
                self.slots[idx] = 0;
            }
        }
        self.head = ((self.head as i64 + steps) % BUCKETS as i64) as u8;
        self.head_start += steps * bucket;
    }

    fn record(&mut self, now: i64, window: i64) {
        self.advance(now, window);
        self.slots[self.head as usize] = self.slots[self.head as usize].saturating_add(1);
    }

    fn total(&self) -> u32 {
        self.slots.iter().copied().fold(0u32, u32::saturating_add)
    }
}

/// Everything tracked about one source address. Fixed size, ~120 bytes.
#[derive(Debug, Default, Clone)]
struct ClientWindow {
    requests: RingCounter,
    auth_failures: RingCounter,
    /// 401/403/404 — the responses a scanner collects.
    client_errors: RingCounter,
    /// Distinctness sketch over paths: set bit `hash(path) % 64`. A scanner
    /// walking a wordlist lights many bits; a client retrying one broken URL
    /// lights one. `count_ones()` separates them without storing a single
    /// attacker-controlled string.
    path_sketch: u64,
    /// The same trick over deployment ids, for a credential spray across the
    /// fleet rather than against one host.
    deployment_sketch: u64,
    /// And over sign-in subjects, for account enumeration.
    subject_sketch: u64,
    /// Requests that look like a headless browser: a headless UA, or a
    /// browser UA with no `Accept-Language`.
    headless: RingCounter,
    last_seen: i64,
}

fn sketch_bit(s: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    1u64 << (h.finish() % 64)
}

/// The per-client table, with the cap policy that keeps it from becoming the
/// vulnerability.
struct Windows {
    clients: HashMap<ClientKey, ClientWindow>,
    window: i64,
    max_clients: usize,
    at_capacity: bool,
}

impl Windows {
    fn new(window: i64, max_clients: usize) -> Self {
        Self {
            clients: HashMap::new(),
            window,
            max_clients,
            at_capacity: false,
        }
    }

    /// Borrow the window for `key`, or `None` when the table is full.
    ///
    /// At capacity: sweep whatever has aged out, and if that frees nothing,
    /// refuse the *new* entry. Evicting the least-recently-seen instead would
    /// hand an attacker a way to erase their own history — flood fresh addresses
    /// and the entry counting your attempts is the one that goes.
    fn entry(&mut self, key: ClientKey, now: i64) -> Option<&mut ClientWindow> {
        if !self.clients.contains_key(&key) && self.clients.len() >= self.max_clients {
            self.prune(now);
            if self.clients.len() >= self.max_clients {
                self.at_capacity = true;
                return None;
            }
        }
        let w = self.clients.entry(key).or_default();
        w.last_seen = now;
        Some(w)
    }

    /// Drop entries with nothing left inside the window. Also runs on a timer, so
    /// an idle LB releases its table instead of holding the last burst forever.
    fn prune(&mut self, now: i64) {
        let horizon = self.window * 1000;
        self.clients
            .retain(|_, w| w.last_seen != 0 && now - w.last_seen < horizon);
        if self.clients.len() < self.max_clients {
            self.at_capacity = false;
        }
    }
}

// -- aggregates beyond one source -------------------------------------------

/// A distinct-count sketch that forgets: two 64-bit sketches, rotated every
/// window, so the count covers between one and two windows. A plain sketch on
/// a key that never goes idle — a deployment — would saturate and stay there.
#[derive(Debug, Default, Clone, Copy)]
struct DecayingSketch {
    current: u64,
    previous: u64,
    epoch: i64,
}

impl DecayingSketch {
    fn add(&mut self, bit: u64, now: i64, window: i64) {
        self.roll(now, window);
        self.current |= bit;
    }

    fn roll(&mut self, now: i64, window: i64) {
        let epoch = now / (window * 1000).max(1);
        if epoch != self.epoch {
            self.previous = if epoch == self.epoch + 1 { self.current } else { 0 };
            self.current = 0;
            self.epoch = epoch;
        }
    }

    fn count(&self) -> u32 {
        (self.current | self.previous).count_ones()
    }
}

fn client_bit(ip: IpAddr) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ClientKey::of(ip).hash(&mut h);
    1u64 << (h.finish() % 64)
}

fn hash_key(parts: &[&str]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for p in parts {
        p.hash(&mut h);
    }
    h.finish()
}

/// Smoothing for the error-rate baseline: an exponential moving average over
/// per-minute ratios with a span of about an hour.
const SURGE_ALPHA: f64 = 2.0 / 61.0;
/// Minutes of baseline needed before a surge can be judged against it.
const SURGE_WARM_MINUTES: u32 = 10;
/// Requests a minute needs before its ratio moves the baseline.
const SURGE_MINUTE_FLOOR: u32 = 10;

/// What is tracked about one deployment, for the rules no single source
/// trips.
#[derive(Debug, Default, Clone)]
struct DeploymentWindow {
    auth_failures: RingCounter,
    auth_sources: DecayingSketch,
    requests: RingCounter,
    errors: RingCounter,
    /// The minute being accumulated for the baseline: (minute, requests, 5xx).
    minute: (i64, u32, u32),
    baseline: f64,
    baseline_minutes: u32,
    last_seen: i64,
}

impl DeploymentWindow {
    /// Count one response, folding a finished minute into the baseline.
    /// Returns the window's (requests, 5xx ratio) and the baseline, once warm.
    fn response(&mut self, server_error: bool, now: i64, window: i64) -> (u32, f64, Option<f64>) {
        let minute = now / 60_000;
        if minute != self.minute.0 {
            let (_, req, err) = self.minute;
            if req >= SURGE_MINUTE_FLOOR {
                let ratio = err as f64 / req as f64;
                self.baseline = if self.baseline_minutes == 0 {
                    ratio
                } else {
                    self.baseline + SURGE_ALPHA * (ratio - self.baseline)
                };
                self.baseline_minutes = self.baseline_minutes.saturating_add(1);
            }
            self.minute = (minute, 0, 0);
        }
        self.minute.1 = self.minute.1.saturating_add(1);
        self.requests.record(now, window);
        if server_error {
            self.minute.2 = self.minute.2.saturating_add(1);
            self.errors.record(now, window);
        } else {
            self.errors.advance(now, window);
        }
        let requests = self.requests.total();
        let ratio = self.errors.total() as f64 / requests.max(1) as f64;
        let baseline = (self.baseline_minutes >= SURGE_WARM_MINUTES).then_some(self.baseline);
        (requests, ratio, baseline)
    }
}

/// Failures against one sign-in identity, from however many sources.
#[derive(Debug, Default, Clone)]
struct SubjectWindow {
    failures: RingCounter,
    sources: DecayingSketch,
    last_seen: i64,
}

/// One path drawing 404s on one deployment.
#[derive(Debug, Default, Clone)]
struct ProbedPath {
    sources: DecayingSketch,
    last_seen: i64,
}

trait LastSeen {
    fn last_seen(&self) -> i64;
    fn touch(&mut self, now: i64);
}

macro_rules! last_seen {
    ($($t:ty),*) => {$(
        impl LastSeen for $t {
            fn last_seen(&self) -> i64 { self.last_seen }
            fn touch(&mut self, now: i64) { self.last_seen = now; }
        }
    )*};
}
last_seen!(DeploymentWindow, SubjectWindow, ProbedPath);

/// A capped table with the client table's policy: at capacity, sweep what
/// has aged out, then refuse the new key rather than evict a live one.
struct Tracked<K, V> {
    entries: HashMap<K, V>,
    cap: usize,
    /// Millis an idle entry is kept.
    horizon: i64,
}

impl<K: std::hash::Hash + Eq, V: Default + LastSeen> Tracked<K, V> {
    fn new(cap: usize, horizon: i64) -> Self {
        Self {
            entries: HashMap::new(),
            cap,
            horizon,
        }
    }

    fn entry(&mut self, key: K, now: i64) -> Option<&mut V> {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.cap {
            self.prune(now);
            if self.entries.len() >= self.cap {
                return None;
            }
        }
        let v = self.entries.entry(key).or_default();
        v.touch(now);
        Some(v)
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    fn prune(&mut self, now: i64) {
        let horizon = self.horizon;
        self.entries.retain(|_, v| now - v.last_seen() < horizon);
    }
}

/// The aggregate tables, side by side.
struct Aggregates {
    deployments: Tracked<Option<Box<str>>, DeploymentWindow>,
    subjects: Tracked<u64, SubjectWindow>,
    paths: Tracked<u64, ProbedPath>,
}

impl Aggregates {
    fn new(cfg: &SiemConfig) -> Self {
        // Kept two windows, so a decaying sketch's previous half survives.
        let horizon = cfg.window * 2000;
        Self {
            // A deployment's baseline is an hour of history: keep it while the
            // deployment is serving at all.
            deployments: Tracked::new(cfg.max_tracked, 3_600_000),
            subjects: Tracked::new(cfg.max_tracked, horizon),
            paths: Tracked::new(cfg.max_tracked, horizon),
        }
    }

    fn prune(&mut self, now: i64) {
        self.deployments.prune(now);
        self.subjects.prune(now);
        self.paths.prune(now);
    }
}

/// 404s nobody needs to investigate: what browsers and crawlers ask every
/// site for whether or not it exists.
fn routine_miss(path: &str) -> bool {
    matches!(
        path,
        "/favicon.ico" | "/robots.txt" | "/sitemap.xml" | "/ads.txt" | "/app-ads.txt"
            | "/humans.txt" | "/security.txt" | "/manifest.json" | "/site.webmanifest"
            | "/browserconfig.xml"
    ) || path.starts_with("/apple-touch-icon")
        || path.starts_with("/.well-known/")
}

/// Paths an AI agent looks for when it is discovering an MCP server or an
/// LLM-facing index.
fn agent_discovery_path(path: &str) -> bool {
    path.starts_with("/.well-known/mcp")
        || path == "/.well-known/oauth-protected-resource"
        || matches!(path, "/mcp" | "/mcp/" | "/sse" | "/sse/" | "/llms.txt" | "/llms-full.txt")
}

/// `jane@example.com` → `j***@example.com`: enough to recognise an account
/// in an alert, not enough to make the alert store a list of addresses.
fn mask_subject(s: &str) -> String {
    match s.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().map(String::from).unwrap_or_default();
            format!("{first}***@{domain}")
        }
        None => {
            let first = s.chars().next().map(String::from).unwrap_or_default();
            format!("{first}***")
        }
    }
}

// -- automated traffic -----------------------------------------------------

/// Cap on rows in the bot-traffic table. The key space is already bounded —
/// catalog entries × deployments × four verification states, none of it an
/// attacker-chosen string — but a table without a cap is a promise, not a
/// bound.
const MAX_BOT_ROWS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BotKey {
    deployment: Option<Box<str>>,
    agent: usize,
    verification: Verification,
}

#[derive(Debug, Default, Clone)]
struct BotRow {
    recent: RingCounter,
    /// The last minute, for `bot.ai-agent-burst`.
    minute: RingCounter,
    total: u64,
    /// Distinct sources, as a sketch over [`ClientKey`]s: a rough "how many
    /// addresses", not a list of them.
    sources: u64,
    first_ts: i64,
    last_ts: i64,
}

/// Who is crawling what: requests per (deployment, agent, verification).
pub struct BotBoard {
    rows: Mutex<(HashMap<BotKey, BotRow>, bool)>,
    window: i64,
}

impl BotBoard {
    fn new(window: i64) -> Self {
        Self {
            rows: Mutex::new((HashMap::new(), false)),
            window,
        }
    }

    /// Count one request. Returns whether this is the first sighting of the
    /// key — the moment a `bot.*` sighting alert is worth raising — and the
    /// key's requests in the last minute.
    fn record(&self, key: BotKey, client: Option<IpAddr>, now: i64) -> (bool, u32) {
        let mut guard = self.rows.lock().expect("bot board lock");
        let (rows, at_capacity) = &mut *guard;
        if !rows.contains_key(&key) && rows.len() >= MAX_BOT_ROWS {
            let horizon = self.window * 1000;
            rows.retain(|_, r| now - r.last_ts < horizon);
            if rows.len() >= MAX_BOT_ROWS {
                *at_capacity = true;
                return (false, 0);
            }
        }
        let new = !rows.contains_key(&key);
        let row = rows.entry(key).or_default();
        row.recent.record(now, self.window);
        row.minute.record(now, 60);
        row.total += 1;
        if let Some(ip) = client {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            ClientKey::of(ip).hash(&mut h);
            row.sources |= 1u64 << (h.finish() % 64);
        }
        if row.first_ts == 0 {
            row.first_ts = now;
        }
        row.last_ts = now;
        (new, row.minute.total())
    }

    fn prune(&self, now: i64) {
        let horizon = self.window * 1000;
        let mut guard = self.rows.lock().expect("bot board lock");
        guard.0.retain(|_, r| now - r.last_ts < horizon);
        if guard.0.len() < MAX_BOT_ROWS {
            guard.1 = false;
        }
    }

    fn rows(&self, now: i64) -> (Vec<BotTrafficRow>, bool) {
        let mut guard = self.rows.lock().expect("bot board lock");
        let (rows, at_capacity) = &mut *guard;
        let mut out: Vec<BotTrafficRow> = rows
            .iter_mut()
            .map(|(k, r)| {
                r.recent.advance(now, self.window);
                let agent = &AGENTS[k.agent];
                let action = match (k.deployment.as_deref(), agent.guard_token()) {
                    // A spoofer is a set of addresses, not a token: the
                    // `bot.spoofed` alert carries the per-address block.
                    (Some(d), Some(token)) if k.verification != Verification::Spoofed => Some(
                        block_agent(agent, token, d, format!("bot traffic, {}", agent.name)),
                    ),
                    _ => None,
                };
                BotTrafficRow {
                    deployment: k.deployment.as_deref().map(str::to_string),
                    bot: BotTag::of(agent, k.verification),
                    requests: r.recent.total() as u64,
                    total: r.total,
                    sources: r.sources.count_ones(),
                    first_ts: r.first_ts,
                    last_ts: r.last_ts,
                    action,
                }
            })
            .collect();
        out.sort_by(|a, b| b.requests.cmp(&a.requests).then(b.last_ts.cmp(&a.last_ts)));
        (out, *at_capacity)
    }
}

/// One row of `/security`'s `bots.rows`.
#[derive(Debug, Clone, Serialize)]
pub struct BotTrafficRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    #[serde(flatten)]
    pub bot: BotTag,
    /// Requests inside the window.
    pub requests: u64,
    /// Requests since the row appeared.
    pub total: u64,
    /// Approximate distinct sources (a 64-bit sketch, so it saturates).
    pub sources: u32,
    pub first_ts: i64,
    pub last_ts: i64,
    /// "Block this agent on this deployment", ready to post.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<SuggestedAction>,
}

/// `/security`'s `bots` object.
#[derive(Debug, Clone, Serialize)]
pub struct BotTrafficView {
    pub window_secs: u64,
    /// Busiest first.
    pub rows: Vec<BotTrafficRow>,
    /// The published range lists and whether each has loaded.
    pub ranges: Vec<crate::bots::RangeStatus>,
    /// Whether range verification is switched on at all.
    pub verifying: bool,
    pub at_capacity: bool,
}

/// What the analyzer, the engine and `/security` share about automated traffic.
pub struct BotState {
    classifier: Classifier,
    pub ranges: Arc<RangeBook>,
    board: BotBoard,
    verifying: bool,
    /// `robots.txt` files and Web Bot Auth key directories, fetched on
    /// demand when either check is on.
    lookups: Arc<crate::bots::Lookups>,
}

impl BotState {
    fn new(cfg: &SiemConfig) -> Self {
        Self {
            classifier: Classifier::new(),
            ranges: Arc::new(RangeBook::default()),
            board: BotBoard::new(cfg.bot_window),
            verifying: cfg.bot_ranges,
            lookups: Arc::new(crate::bots::Lookups::default()),
        }
    }

    pub fn view(&self, now: i64) -> BotTrafficView {
        let (rows, at_capacity) = self.board.rows(now);
        BotTrafficView {
            window_secs: self.board.window as u64,
            rows,
            ranges: self.ranges.status(),
            verifying: self.verifying,
            at_capacity,
        }
    }
}

// -- normalization ---------------------------------------------------------

/// Field names we add that `u-siem`'s dictionary has no constant for.
///
/// `event.duration` is written as a literal deliberately: the dictionary has
/// `NETWORK_DURATION` (`network.duration`) and no `EVENT_DURATION`, and the
/// former is *not* a substitute — in ECS it means flow duration at the network
/// layer, not request handling time. `FieldSchema::allow_unknown_fields` carries
/// these, and the golden-field test pins them.
const F_DURATION: &str = "event.duration";
const F_BYTES: &str = "http.response.body.bytes";
const F_SERVICE: &str = "service.name";
const F_SCHEME: &str = "http.request.authorization.scheme";
const F_EXTENSION: &str = "url.extension";
/// ECS `user_agent.name`, set to the *catalog* name the UA matched — never
/// `user_agent.original`, which would carry the raw header into app-obs.
const F_UA_NAME: &str = "user_agent.name";
const F_BOT_CLASS: &str = "heyo.bot.class";
const F_BOT_OPERATOR: &str = "heyo.bot.operator";
const F_BOT_VERIFICATION: &str = "heyo.bot.verification";
/// The origin whose Web Bot Auth signature verified on the request.
const F_SIGNATURE_AGENT: &str = "heyo.bot.signature_agent";

/// `url.query` is in the dictionary and we never set it. See
/// [`AccessObs::scan_query`].
fn access_schema() -> &'static FieldSchema {
    static SCHEMA: OnceLock<FieldSchema> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let mut s = FieldSchema::new();
        s.allow_unknown_fields = true;
        s.fields
            .insert(fd::SOURCE_IP, FieldType::Ip("Client address as seen on the socket"));
        s.fields.insert(
            fd::HTTP_REQUEST_METHOD,
            FieldType::Text("HTTP method"),
        );
        s.fields.insert(fd::URL_PATH, FieldType::Text("Request path, never the query"));
        s.fields.insert(fd::URL_DOMAIN, FieldType::Text("Host header"));
        s.fields.insert(
            fd::HTTP_RESPONSE_STATUS_CODE,
            FieldType::Numeric("Response status, absent when nothing was written"),
        );
        s.fields
            .insert(F_DURATION, FieldType::Numeric("Request handling time, nanoseconds"));
        s.fields.insert(F_BYTES, FieldType::Numeric("Response body bytes"));
        s.fields
            .insert(F_SERVICE, FieldType::Text("Deployment that served the request"));
        s.fields
            .insert(F_EXTENSION, FieldType::Text("Lowercased path extension"));
        s
    })
}

fn control_schema() -> &'static FieldSchema {
    static SCHEMA: OnceLock<FieldSchema> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let mut s = FieldSchema::new();
        s.allow_unknown_fields = true;
        s.fields
            .insert(fd::SOURCE_IP, FieldType::Ip("Client address as seen on the socket"));
        s.fields.insert(fd::URL_PATH, FieldType::Text("Request path"));
        s.fields
            .insert(fd::USER_NAME, FieldType::Text("Refused sign-in subject"));
        s.fields
            .insert(F_SCHEME, FieldType::Text("Credential scheme, never the credential"));
        s.fields
            .insert(F_SERVICE, FieldType::Text("Deployment the credential was for"));
        s
    })
}

/// `LogParser::generator` exists for synthetic-log testing we do not do.
///
/// A local type rather than `usiem::testing::parsers::DummyLogGenerator`: naming
/// a `testing` module from production code is a smell, and its shape is not a
/// stability promise.
#[derive(Clone)]
struct NoGenerator;

impl LogGenerator for NoGenerator {
    fn configure(&mut self, _config: GeneratorConfig) {}
    fn log(&self) -> String {
        String::new()
    }
    fn weight(&self) -> u8 {
        0
    }
}

/// Whether a source address is inside the network.
///
/// `SiemIp::is_local` covers RFC1918 and the RFC6598 CGN range but **not
/// loopback** — 127.0.0.1 comes back `false`. That is a real problem here rather
/// than a nitpick: the admin listener defaults to `127.0.0.1`, so every alert
/// raised against the control plane would be tagged `external`, which is exactly
/// backwards and is the kind of thing an operator reasonably acts on.
fn is_internal(ip: &SiemIp) -> bool {
    if ip.is_local() {
        return true;
    }
    match ip {
        SiemIp::V4(v4) => std::net::Ipv4Addr::from(*v4).is_loopback(),
        SiemIp::V6(v6) => std::net::Ipv6Addr::from(*v6).is_loopback(),
    }
}

fn siem_ip(ip: IpAddr) -> SiemIp {
    match ip {
        IpAddr::V4(v4) => SiemIp::V4(u32::from(v4)),
        IpAddr::V6(v6) => SiemIp::V6(u128::from(v6)),
    }
}

/// Borrow the eight standard methods instead of allocating for them.
fn method_field(m: &str) -> SiemField {
    match m {
        "GET" => SiemField::from_str_slice("GET"),
        "POST" => SiemField::from_str_slice("POST"),
        "PUT" => SiemField::from_str_slice("PUT"),
        "DELETE" => SiemField::from_str_slice("DELETE"),
        "HEAD" => SiemField::from_str_slice("HEAD"),
        "PATCH" => SiemField::from_str_slice("PATCH"),
        "OPTIONS" => SiemField::from_str_slice("OPTIONS"),
        "CONNECT" => SiemField::from_str_slice("CONNECT"),
        other => SiemField::Text(other.to_string().into()),
    }
}

/// Normalizes a proxied request into ECS.
#[derive(Clone)]
struct AccessParser;

impl LogParser for AccessParser {
    fn parse_log(
        &self,
        mut log: SiemLog,
        _datasets: &DatasetHolder,
    ) -> Result<SiemLog, LogParsingError> {
        // The dispatch idiom: hand the log back untouched so the next parser can
        // try it, rather than cloning it per candidate.
        if !log.has_tag("access") {
            return Err(LogParsingError::NoValidParser(log));
        }
        log.set_product(ORIGIN);
        log.set_vendor(ORIGIN);
        log.set_service("proxy");
        log.set_category("webserver");
        log.add_field(fd::EVENT_CATEGORY, SiemField::from_str_slice("web"));
        log.add_field(fd::EVENT_ACTION, SiemField::from_str_slice("http-request"));
        log.add_field(fd::OBSERVER_NAME, SiemField::from_str_slice(ORIGIN));
        Ok(log)
    }
    fn name(&self) -> &'static str {
        "app-lb-access"
    }
    fn description(&self) -> &'static str {
        "app-lb proxy access records"
    }
    fn schema(&self) -> &FieldSchema {
        access_schema()
    }
    fn generator(&self) -> Box<dyn LogGenerator> {
        Box::new(NoGenerator)
    }
}

/// Normalizes a rejected credential into ECS.
#[derive(Clone)]
struct ControlPlaneParser;

impl LogParser for ControlPlaneParser {
    fn parse_log(
        &self,
        mut log: SiemLog,
        _datasets: &DatasetHolder,
    ) -> Result<SiemLog, LogParsingError> {
        if !log.has_tag("auth-failure") {
            return Err(LogParsingError::NoValidParser(log));
        }
        log.set_product(ORIGIN);
        log.set_vendor(ORIGIN);
        log.set_category("authentication");
        log.add_field(fd::EVENT_CATEGORY, SiemField::from_str_slice("authentication"));
        log.add_field(fd::EVENT_OUTCOME, SiemField::from_str_slice("failure"));
        log.add_field(fd::OBSERVER_NAME, SiemField::from_str_slice(ORIGIN));
        Ok(log)
    }
    fn name(&self) -> &'static str {
        "app-lb-control-plane"
    }
    fn description(&self) -> &'static str {
        "app-lb admin, app-token and sign-in gate rejections"
    }
    fn schema(&self) -> &FieldSchema {
        control_schema()
    }
    fn generator(&self) -> Box<dyn LogGenerator> {
        Box::new(NoGenerator)
    }
}

/// Three dataset-free enrichments, so the impl is honest rather than a stub.
///
/// app-lb ships no GeoIP or IOC feed — populating [`DatasetHolder`] would mean
/// the `slow_geoip` feature and a `sled` dependency for a lookup nothing here
/// needs — so this does what can be derived from the log itself.
#[derive(Clone)]
struct LbEnrichment;

impl LogEnrichment for LbEnrichment {
    fn enrich(&self, mut log: SiemLog, _datasets: &DatasetHolder) -> SiemLog {
        // 1. Is the source inside the network? "600 requests a minute" from a
        //    private address is a health check; from a public one it may not be.
        if let Some(SiemField::IP(ip)) = log.field(fd::SOURCE_IP) {
            let tag = if is_internal(ip) { "internal" } else { "external" };
            log.add_tag(tag);
        }
        // 2. Extension, which is a scanner tell and lets signatures match one
        //    short field instead of rescanning the whole path.
        if let Some(SiemField::Text(path)) = log.field(fd::URL_PATH)
            && let Some(ext) = path
                .rsplit('/')
                .next()
                .and_then(|seg| seg.rsplit_once('.'))
                .map(|(_, e)| e.to_ascii_lowercase())
                .filter(|e| !e.is_empty() && e.len() <= 8)
        {
            log.add_field(F_EXTENSION, SiemField::Text(ext.into()));
        }
        // 3. Outcome, when the access parser had a status and left it unset.
        if !log.has_field(fd::EVENT_OUTCOME)
            && let Some(SiemField::U64(status)) = log.field(fd::HTTP_RESPONSE_STATUS_CODE)
        {
            let outcome = if *status < 400 { "success" } else { "failure" };
            log.add_field(fd::EVENT_OUTCOME, SiemField::from_str_slice(outcome));
        }
        log
    }
    fn name(&self) -> &'static str {
        "app-lb-enrichment"
    }
    fn description(&self) -> &'static str {
        "locality tag, url extension and outcome, without datasets"
    }
}

// -- signatures ------------------------------------------------------------

/// One stateless signature.
struct Signature {
    rule: &'static str,
    severity: Severity,
    technique: &'static str,
    what: &'static str,
}

/// Index-aligned with the patterns handed to [`RegexSet::new`].
const SIGNATURES: &[Signature] = &[
    Signature {
        rule: "web.traversal",
        severity: Severity::High,
        technique: "T1083",
        what: "path traversal",
    },
    Signature {
        rule: "web.sqli",
        severity: Severity::High,
        technique: "T1190",
        what: "SQL injection",
    },
    Signature {
        rule: "web.xss",
        severity: Severity::Medium,
        technique: "T1190",
        what: "cross-site scripting",
    },
    Signature {
        rule: "web.rce",
        severity: Severity::Critical,
        technique: "T1190",
        what: "remote code execution",
    },
    Signature {
        rule: "web.secret-probe",
        severity: Severity::Medium,
        technique: "T1595_002",
        what: "sensitive-file probe",
    },
    Signature {
        rule: "web.ssrf",
        severity: Severity::High,
        technique: "T1190",
        what: "server-side request forgery",
    },
    Signature {
        rule: "web.ssti",
        severity: Severity::High,
        technique: "T1190",
        what: "template injection",
    },
    Signature {
        rule: "web.nosqli",
        severity: Severity::High,
        technique: "T1190",
        what: "NoSQL injection",
    },
    Signature {
        rule: "web.cmdi",
        severity: Severity::High,
        technique: "T1059",
        what: "command injection",
    },
    Signature {
        rule: "web.xxe",
        severity: Severity::High,
        technique: "T1190",
        what: "XML external entity",
    },
];

const PATTERNS: &[&str] = &[
    r"(?i)(\.\./|\.\.%2f|%2e%2e[/\\]|\.\.\\)",
    r"(?i)(union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|;\s*drop\s+table|\bsleep\(\s*\d|\bbenchmark\()",
    r"(?i)(<script|%3cscript|javascript:|\bon(error|load)\s*=)",
    r"(?i)(\$\{jndi:|/bin/(ba)?sh\b|;\s*(cat|curl|wget)\s|\bexec\()",
    r"(?i)^/(\.env|\.git/|\.aws/|\.ssh/|wp-login\.php|wp-admin|phpmyadmin|xmlrpc\.php|server-status|config\.json)",
    // SSRF: a URL aimed at the metadata service, a private range, an
    // obfuscated loopback, or a scheme no browser sends. Requires the scheme,
    // so a path that merely mentions an address is not a finding. Plain
    // `localhost` and `127.0.0.1` are left out on purpose: they are the
    // standard OAuth redirect URI for a native app (RFC 8252), and every CLI
    // sign-in would raise this.
    r"(?i)((https?|ftp|gopher|dict|ldap|tftp)(://|%3a%2f%2f)(169\.254\.169\.254|\[?fd00:ec2::254|metadata\.google\.internal|metadata\.azure|100\.100\.100\.200|0\.0\.0\.0|0x7f|2130706433|0177\.0|\[::\]|10\.\d|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|^(file|gopher|dict|ldap|tftp)(://|%3a%2f%2f))",
    // SSTI: the arithmetic and object-walk probes template-injection scanners
    // send, in Jinja/Twig, JSP/EL, ERB and Freemarker spellings.
    r"(?i)(\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}|<%=|#\{\s*\d+\s*[*+]|\{\{[^}]{0,64}(__class__|__globals__|__builtins__|config\.items|self\._|request\.application|lipsum|cycler)|%7b%7b[^%]{0,32}%7d%7d|\$\{[^}]{0,64}(getClass|Runtime|freemarker))",
    // NoSQL operators smuggled into a parameter name (`user[$ne]=`) or a JSON
    // value (`{"$where": ...}`).
    r#"(?i)(\[\$(ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|or|and|not)\]|%5b%24(ne|gt|gte|lt|lte|regex|where|exists|nin)%5d|\{\s*"?\$(ne|gt|gte|lt|lte|regex|where|exists|expr|nin|or)"?\s*:|\$where\b)"#,
    // Command injection: a shell separator or substitution followed by a
    // binary an attacker runs first to see whether it worked. No backticks:
    // `id` in a search box is Markdown far more often than it is a shell.
    r"(?i)((;|\||\|\||&&|\$\(|%0a|%3b|%7c)\s*(cat|curl|wget|id|whoami|uname|ifconfig|nc|ncat|netcat|bash|sh|zsh|python[23]?|perl|ruby|php|ping|nslookup|dig|powershell|cmd(\.exe)?|sleep\s+\d)\b)",
    // XXE: an entity declaration or an external DOCTYPE.
    r#"(?i)(<!ENTITY|%3c!entity|<!DOCTYPE[^>]{0,128}\b(SYSTEM|PUBLIC)\b|SYSTEM\s+["'](file|https?|php|expect|jar|netdoc):)"#,
];

/// Matches the stateless rules in one pass.
///
/// One [`RegexSet`] rather than a regex per rule: this runs per request, and the
/// set evaluates every pattern in a single scan of the input.
struct Signatures {
    set: usiem::regex::RegexSet,
}

impl Signatures {
    fn new() -> Self {
        Self {
            set: usiem::regex::RegexSet::new(PATTERNS).expect("signature patterns must compile"),
        }
    }

    /// Highest-severity match against the path, then the query if scanning it.
    ///
    /// Returns the parameter name on a query hit so the alert can say *where*
    /// without ever recording *what*.
    fn scan(&self, path: &str, query: Option<&str>) -> Option<(&'static Signature, Option<String>)> {
        if allowlisted(path) {
            return None;
        }
        let best = |hay: &str| {
            self.set
                .matches(hay)
                .into_iter()
                .map(|i| &SIGNATURES[i])
                .max_by_key(|s| s.severity)
        };
        if let Some(sig) = best(path) {
            return Some((sig, None));
        }
        let query = query?;
        // Match per parameter value, so the alert can name the parameter. The
        // value itself is read here and goes no further.
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            // The name too: `user[$ne]=` carries its operator there.
            if let Some(sig) = best(&value).or_else(|| best(&name)) {
                let name = obs::truncate(name.into_owned(), MAX_PARAM_NAME);
                return Some((sig, Some(name)));
            }
        }
        None
    }
}

/// Paths app-lb legitimately serves that would otherwise trip a signature.
///
/// This is where the false positives come from, and every entry is a real path
/// this process answers:
///
/// * `/.well-known/acme-challenge/<token>` is answered before routing by
///   [`crate::proxy`], with an opaque CA-supplied token, and matches
///   `web.secret-probe`'s dotted-directory pattern.
/// * A static site serves whatever is on disk, so minified JS containing
///   `javascript:` in a string literal matches `web.xss`.
/// * The sign-in callback carries provider state that has matched `web.sqli`'s
///   quote patterns in the wild.
fn allowlisted(path: &str) -> bool {
    path.starts_with("/.well-known/acme-challenge/")
        || path.starts_with("/.well-known/")
        || path.starts_with("/__applb/auth/")
}

// -- alerts ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Parse the `?severity=` filter. Unknown values are `None`, which reads as
    /// "no floor" rather than "match nothing" — a typo should not silently blank
    /// a security console.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    fn level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warn",
            _ => "info",
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

/// One finding.
///
/// app-lb's own type rather than `usiem::prelude::SiemAlert`, for three reasons
/// worth stating: `SiemAlert` embeds the whole triggering [`SiemLog`], which is
/// the *log* and not the alert and would republish the raw message through
/// `/security`; it has no id, so the dashboard could not key rows across polls;
/// and it has no occurrence count, so folding would be invisible. Owning the
/// wire type is also what keeps `testdata/wire/security-response.json` stable
/// across a u-siem version bump.
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub id: u64,
    /// The finding's fleet-wide identity and how far it has been shipped.
    #[serde(flatten)]
    pub identity: Identity,
    /// Epoch millis of the first occurrence folded into this alert.
    pub ts: i64,
    pub last_ts: i64,
    pub rule: &'static str,
    pub severity: Severity,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    /// Truncated, and never carrying a query string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// MITRE ATT&CK technique id, as a plain string: it is part of app-lb's wire
    /// contract, so it must not move when u-siem's `MitreTechniques` enum does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub technique: Option<&'static str>,
    /// Occurrences folded in. A scanner produces one alert whose count climbs,
    /// not ten thousand alerts.
    pub count: u64,
    /// The triggering event, normalized to ECS field names.
    ///
    /// This is what the `u-siem` dependency is *for*: an alert stored in app-obs
    /// carries `source.ip` and `url.path` under the names any ECS-shaped store
    /// already indexes, so a security query spans app-lb's alerts and anything
    /// else without a translation layer. Built from the enriched [`SiemLog`], so
    /// it can only contain fields a parser set — and no parser sets `url.query`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs: Option<serde_json::Value>,
    /// The automated client this finding is about, for the `bot.*` rules.
    /// Catalog names only — never the raw `User-Agent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot: Option<BotTag>,
}

/// A finding with only its required parts set; callers fill in the rest with
/// struct-update syntax.
fn finding(
    ts: i64,
    rule: &'static str,
    severity: Severity,
    technique: Option<&'static str>,
    title: String,
) -> Alert {
    Alert {
        id: 0,
        identity: Identity::default(),
        ts,
        last_ts: ts,
        rule,
        severity,
        title,
        client: None,
        deployment: None,
        path: None,
        technique,
        count: 1,
        ecs: None,
        bot: None,
    }
}

/// What makes a finding the same finding everywhere it is reported.
///
/// `id` is this process's ring position: it restarts at 1 with app-lb and two
/// hosts both have an alert 7. `event_id` is the finding's own name, the same
/// on every snapshot app-obs receives and unique across the fleet, so a
/// durable store can collapse snapshots and an agent can say which finding it
/// acted on. `seq` rises with each fold, which is how a reader of the
/// snapshots knows which is newest.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Identity {
    pub event_id: String,
    pub seq: u64,
    /// The `seq` last shipped to app-obs, and when.
    #[serde(skip)]
    shipped_seq: u64,
    #[serde(skip)]
    shipped_at: i64,
}

impl Identity {
    /// A fixed identity, for fixtures that pin the wire shape.
    #[cfg(test)]
    pub fn fixed(event_id: &str, seq: u64) -> Self {
        Self {
            event_id: event_id.to_string(),
            seq,
            ..Self::default()
        }
    }

    /// A new finding's identity: a hash of what makes it distinct, with the
    /// host and first occurrence so the same attack seen by two hosts, or
    /// raised again after it went quiet, is two findings.
    fn new(host: &str, a: &Alert) -> Self {
        let mut h = Sha256::new();
        for part in [
            host,
            a.rule,
            a.client.as_deref().unwrap_or(""),
            a.deployment.as_deref().unwrap_or(""),
            a.bot.map(|b| b.agent).unwrap_or(""),
        ] {
            h.update(part.as_bytes());
            h.update([0]);
        }
        h.update(a.ts.to_be_bytes());
        h.update(a.id.to_be_bytes());
        let digest = h.finalize();
        Self {
            event_id: digest[..8].iter().map(|b| format!("{b:02x}")).collect(),
            seq: 1,
            shipped_seq: 0,
            shipped_at: 0,
        }
    }
}

/// How often a folding finding re-ships its climbing count to app-obs, at
/// most. A scanner folding a thousand requests a minute produces two snapshots
/// a minute, not a thousand.
pub const SHIP_EVERY_MS: i64 = 30_000;

/// Which catalog entry a request claimed to be, and whether it checked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BotTag {
    pub agent: &'static str,
    pub operator: &'static str,
    pub class: BotClass,
    pub verification: Verification,
}

impl BotTag {
    fn of(agent: &'static Agent, verification: Verification) -> Self {
        Self {
            agent: agent.name,
            operator: agent.operator,
            class: agent.class,
            verification,
        }
    }
}

/// Project an enriched [`SiemLog`] onto JSON for storage.
///
/// Only the field bag and tags: the message duplicates [`Alert::title`], and the
/// envelope (product, vendor) is constant for everything app-lb emits.
fn ecs_fields(log: &SiemLog) -> serde_json::Value {
    // `SiemLog::fields` includes the envelope `SiemLog::new` sets — the message,
    // origin, product, vendor and the two received/created stamps. Every one of
    // those is either constant for anything app-lb emits or already a field on
    // the alert, and repeating them on every record is bytes app-obs stores
    // forever for no query anyone will run.
    const ENVELOPE: &[&str] = &[
        "message",
        "origin",
        "product",
        "vendor",
        "service",
        "category",
        "tenant",
        "event.type",
        "event.created",
        "event.received",
    ];

    let mut out = serde_json::Map::new();
    for (name, field) in log.fields() {
        if ENVELOPE.contains(&name.as_ref()) {
            continue;
        }
        let value = match field {
            SiemField::Text(t) => serde_json::Value::from(t.to_string()),
            SiemField::IP(ip) => serde_json::Value::from(ip.to_string()),
            SiemField::U64(n) => serde_json::Value::from(*n),
            SiemField::I64(n) => serde_json::Value::from(*n),
            SiemField::F64(n) => serde_json::Value::from(*n),
            SiemField::Date(n) => serde_json::Value::from(*n),
            SiemField::User(u) => serde_json::Value::from(u.clone()),
            SiemField::Domain(d) => serde_json::Value::from(d.clone()),
            _ => continue,
        };
        out.insert(name.to_string(), value);
    }
    let tags: Vec<String> = log.tags().iter().map(|t| t.to_string()).collect();
    if !tags.is_empty() {
        out.insert("tags".into(), serde_json::Value::from(tags));
    }
    serde_json::Value::Object(out)
}

// -- response actions -------------------------------------------------------

/// What an operator can do about one finding.
///
/// A finding with no answer to "and now what?" is a notification, not a
/// security control. This is the runbook half of an alert: a couple of things
/// worth checking before acting, and — where one exists — a [`RuleSpec`] that is
/// already filled in, so the dashboard's button posts *exactly* the body it
/// showed and what the operator read cannot drift from what the server applies.
///
/// Derived at read time from the alert rather than stored on it. The ring holds
/// hundreds of alerts and app-obs holds them forever; neither should carry a
/// paragraph of advice that is a pure function of three fields.
#[derive(Debug, Clone, Serialize)]
pub struct AlertResponse {
    /// What to check first. Ordered, and deliberately short — a list nobody
    /// finishes reading is the same as no list.
    pub investigate: Vec<&'static str>,
    /// Rules that would mitigate this, ready to post.
    pub actions: Vec<SuggestedAction>,
    /// Where the obvious action does *not* do what it looks like it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caveat: Option<&'static str>,
}

/// One ready-to-apply rule, with the sentence that explains what it will and
/// will not stop.
#[derive(Debug, Clone, Serialize)]
pub struct SuggestedAction {
    /// Stable identifier for the kind of action, so a client can style or
    /// confirm on it without parsing the label.
    pub kind: &'static str,
    /// The button.
    pub label: String,
    /// What it does, and what it leaves alone. Shown next to the button, not
    /// behind it: this is the last thing read before traffic is refused.
    pub effect: String,
    /// The exact body for `POST /security/rules`.
    pub rule: crate::guard::RuleSpec,
}

/// Signatures reused for [`respond`], so "is this path itself the payload?" is
/// answered by the same patterns that raised the alert instead of a second,
/// drifting copy of them.
fn path_signatures() -> &'static Signatures {
    static S: OnceLock<Signatures> = OnceLock::new();
    S.get_or_init(Signatures::new)
}

/// A client block lasts hours; a path block lasts a week.
///
/// Not symmetry for its own sake. An address is a lease — behind CGNAT or a
/// mobile carrier it belongs to somebody else by tomorrow, so a long block
/// punishes a stranger for what its previous holder did. A path pattern never
/// changes hands: `/wp-login.php` is a probe today and a probe next month.
const CLIENT_BLOCK_SECS: u64 = 3_600;
const CLIENT_BLOCK_LONG_SECS: u64 = 86_400;
const PATH_BLOCK_SECS: u64 = 604_800;
/// An agent block is a policy decision rather than an incident response, so it
/// lasts the longest — but still expires, like every block here.
const AGENT_BLOCK_SECS: u64 = 2_592_000;

fn secs_phrase(secs: u64) -> &'static str {
    match secs {
        3_600 => "1 hour",
        86_400 => "24 hours",
        604_800 => "7 days",
        2_592_000 => "30 days",
        _ => "a while",
    }
}

fn block_client(client: &str, secs: u64, note: String) -> SuggestedAction {
    SuggestedAction {
        kind: "block-client",
        label: format!("Block {client} for {}", secs_phrase(secs)),
        effect: format!(
            "Every request from {client} to the data plane is refused with a 403 \
             for {}, then the rule expires on its own. The admin API is not affected.",
            secs_phrase(secs)
        ),
        rule: crate::guard::RuleSpec {
            action: crate::guard::RuleAction::Block,
            match_: crate::guard::MatchSpec {
                client: Some(client.to_string()),
                ..Default::default()
            },
            expires_in_secs: Some(secs),
            note: Some(note),
        },
    }
}

/// The narrower sibling: block one address, but only against the deployment it
/// was caught attacking. The right choice when the address is a shared egress
/// and only one of the things behind it is misbehaving.
fn block_client_on(client: &str, deployment: &str, secs: u64, note: String) -> SuggestedAction {
    SuggestedAction {
        kind: "block-client-deployment",
        label: format!("Block {client} on {deployment} only"),
        effect: format!(
            "Refuses {client} for {} where it is routed to {deployment}, and leaves \
             the rest of the fleet reachable from that address.",
            secs_phrase(secs)
        ),
        rule: crate::guard::RuleSpec {
            action: crate::guard::RuleAction::Block,
            match_: crate::guard::MatchSpec {
                client: Some(client.to_string()),
                deployment: Some(deployment.to_string()),
                ..Default::default()
            },
            expires_in_secs: Some(secs),
            note: Some(note),
        },
    }
}

fn block_path(path: &str, deployment: Option<&str>, note: String) -> SuggestedAction {
    let scope = match deployment {
        Some(d) => format!(" on {d}"),
        None => String::new(),
    };
    SuggestedAction {
        kind: "block-path",
        label: format!("Block {path}{scope} for 7 days"),
        effect: format!(
            "Refuses every request whose path starts with {path}{scope}, from any \
             address — which stops the whole population probing it, not just this one. \
             Check first that nothing legitimate lives under that prefix.",
        ),
        rule: crate::guard::RuleSpec {
            action: crate::guard::RuleAction::Block,
            match_: crate::guard::MatchSpec {
                path_prefix: Some(path.to_string()),
                deployment: deployment.map(str::to_string),
                ..Default::default()
            },
            expires_in_secs: Some(PATH_BLOCK_SECS),
            note: Some(note),
        },
    }
}

fn exempt_client(client: &str, note: String) -> SuggestedAction {
    SuggestedAction {
        kind: "exempt-client",
        label: format!("Exempt {client}"),
        effect: format!(
            "Marks {client} as never-block, so no current or future rule refuses it. \
             Does not stop it being alerted on — this is for a monitor or a load test \
             you recognise, not for silencing the finding.",
        ),
        rule: crate::guard::RuleSpec {
            action: crate::guard::RuleAction::Allow,
            match_: crate::guard::MatchSpec {
                client: Some(client.to_string()),
                ..Default::default()
            },
            // Permanent on purpose, and the one action here that is: an
            // exemption that quietly expires re-exposes the thing it protects,
            // and the failure would show up as an outage in a monitor rather
            // than as anything anyone connects back to this button.
            expires_in_secs: None,
            note: Some(note),
        },
    }
}

/// A block on an agent's own token, on one deployment. Matches what the client
/// *says* it is, so it stops an honest crawler and any spoofer using its name —
/// which is the point — and nothing that does not send the token.
fn block_agent(agent: &Agent, token: &str, deployment: &str, note: String) -> SuggestedAction {
    SuggestedAction {
        kind: "block-agent",
        label: format!("Block {} on {deployment}", agent.name),
        effect: format!(
            "Refuses every request to {deployment} whose User-Agent contains {token:?} \
             with a 403 for {}. Other deployments, and clients that do not send the \
             token, are unaffected.",
            secs_phrase(AGENT_BLOCK_SECS)
        ),
        rule: crate::guard::RuleSpec {
            action: crate::guard::RuleAction::Block,
            match_: crate::guard::MatchSpec {
                user_agent_contains: Some(token.to_string()),
                deployment: Some(deployment.to_string()),
                ..Default::default()
            },
            expires_in_secs: Some(AGENT_BLOCK_SECS),
            note: Some(note),
        },
    }
}

/// Turn a finding into a runbook.
///
/// Pure and total: every rule name gets an answer, including one it has never
/// seen, so adding a detection can never produce an alert the console has
/// nothing to say about.
pub fn respond(alert: &Alert) -> AlertResponse {
    // Only an address app-lb parsed itself is offered as a rule. Anything else
    // would put a string the guard will reject into a button that looks like it
    // works.
    let client = alert
        .client
        .as_deref()
        .filter(|c| c.parse::<IpAddr>().is_ok());
    let note = format!("{} alert #{}", alert.rule, alert.id);
    let mut actions = Vec::new();
    let mut caveat = None;

    let investigate: Vec<&'static str> = match alert.rule {
        r if r.starts_with("auth.") => {
            // The guard is not consulted on the admin listener — that is what
            // keeps a bad rule from locking an operator out of the page that
            // removes it. Which means for an admin-plane spray the honest answer
            // is "not from here", and saying so beats a button that appears to
            // work.
            caveat = Some(
                "app-lb never applies these rules to its own admin API, so that a bad rule \
                 cannot lock you out of the page that deletes it. If this address is \
                 probing the admin plane, block it at the firewall or bind \
                 APP_LB_ADMIN_ADDR to loopback and reach it over SSH.",
            );
            if let Some(c) = client {
                let secs = if r == "auth.brute-force" || r == "auth.scope-denied" {
                    CLIENT_BLOCK_SECS
                } else {
                    CLIENT_BLOCK_LONG_SECS
                };
                actions.push(block_client(c, secs, note.clone()));
            }
            match alert.rule {
                "auth.distributed-stuffing" => vec![
                    "Many addresses, each under the per-address threshold, against one \
                     target: a botnet replaying a leaked credential list. Blocking addresses \
                     one at a time will not keep up.",
                    "Put the deployment behind a sign-in gate or tighten the one it has; a \
                     rate limit on the login path is the next best thing.",
                    "Look for auth.success-after-failures on the same deployment — that is \
                     the list finding a match.",
                ],
                "auth.targeted-account" => vec![
                    "One identity is being tried from many addresses. Tell its owner, and \
                     make sure the account has a second factor.",
                    "If the identity should not have access at all, this is noise from the \
                     allow-list doing its job; if it should, treat it as targeted.",
                ],
                "auth.success-after-failures" => vec![
                    "A sign-in succeeded after a run of failures: the guessing may have \
                     worked. Treat the session as compromised until shown otherwise.",
                    "Revoke the user's sessions and rotate the credential, then check what \
                     the session did in the deployment's own logs.",
                    "If it was the user mistyping a password, the failures and the success \
                     will share one address and a minute or two — that is the benign shape.",
                ],
                "auth.scope-denied" => vec![
                    "This is a valid credential reaching past its scope — treat it as a \
                     possibly-leaked app-token, not as guessing.",
                    "Find it in GET /tokens by its scope and last-used time, and revoke it \
                     with DELETE /tokens/:id.",
                    "Rotate whatever held it before deciding the incident is over.",
                ],
                "auth.enumeration" | "auth.spray" => vec![
                    "Many identities from one address is credential stuffing, so a single \
                     account lockout will not touch it.",
                    "Narrow the sign-in gate: allowed_domains to your Workspace domain, or \
                     allowed_emails to the list that should actually get in.",
                    "Check whether any attempt succeeded — a `security` record with \
                     event.outcome=success from this address is the one that matters.",
                ],
                "auth.signin-state" => vec![
                    "A mismatched sign-in state is usually a stale bookmark or a cookie \
                     dropped by a SameSite policy, not an attack — check the volume before \
                     acting.",
                    "If it is one user in a loop, have them clear the app-lb cookie for \
                     that hostname and try again.",
                ],
                _ => vec![
                    "Confirm this is not your own automation retrying with a stale \
                     credential — that is the common cause and blocking it makes an \
                     outage.",
                    "If it is genuine, blocking the address buys time; rotating the \
                     credential it is guessing at is the fix.",
                    "Check whether any attempt succeeded before treating the block as the \
                     end of it.",
                ],
            }
        }

        "web.method-abuse" | "web.header-override" | "web.oversized-headers"
        | "web.forwarded-spoof" => {
            if let Some(c) = client {
                actions.push(block_client(c, CLIENT_BLOCK_SECS, note.clone()));
            }
            match alert.rule {
                "web.header-override" => vec![
                    "X-Original-URL and X-Rewrite-URL make some frameworks route on a path \
                     other than the one the edge checked — a way past path-based rules.",
                    "If the deployment does not use these headers, nothing is at risk; if \
                     it does, make sure it only trusts them from its own proxy.",
                ],
                "web.forwarded-spoof" => vec![
                    "The client claims to be loopback in a forwarding header, hoping the \
                     application trusts it. app-lb replaces X-Forwarded-For upstream; the \
                     other headers reach the application as sent.",
                    "Check that the deployment does not grant anything based on \
                     X-Real-IP, X-Client-IP or True-Client-IP.",
                ],
                _ => vec![
                    "A probe of how the server handles unusual requests; usually part of \
                     a scanner's sweep.",
                    "On its own it needs no response. Look for other findings from the \
                     same address before blocking.",
                ],
            }
        }

        "web.ssrf" => {
            if let Some(c) = client {
                actions.push(block_client(c, CLIENT_BLOCK_LONG_SECS, note.clone()));
            }
            vec![
                "A parameter carried a URL aimed at the metadata service or a private \
                 network. If the deployment fetches URLs it is given, this is how its \
                 credentials leave.",
                "Check the status: a 200 on an endpoint that fetches URLs is the one to \
                 act on immediately — rotate any cloud credentials the backend holds.",
                "The fix is an allow-list of destinations in the application; a block \
                 here only stops this address.",
            ]
        }

        r if r.starts_with("web.") => {
            if let Some(c) = client {
                actions.push(block_client(c, CLIENT_BLOCK_LONG_SECS, note.clone()));
                if let Some(d) = alert.deployment.as_deref() {
                    actions.push(block_client_on(c, d, CLIENT_BLOCK_LONG_SECS, note.clone()));
                }
            }
            // Offer the path block only when the *path* is what tripped the
            // signature. When the payload was in a query value the path is an
            // ordinary endpoint — `/search`, `/api/items` — and blocking it
            // would take a working feature offline to stop one probe.
            if let Some(p) = alert.path.as_deref()
                && path_signatures().scan(p, None).is_some()
            {
                actions.push(block_path(p, alert.deployment.as_deref(), note.clone()));
            }
            vec![
                "Check the status this got: a 404 means it found nothing, a 200 means it \
                 did and the block is the second thing to do.",
                "The alert names the parameter, never the value — app-lb does not store \
                 query strings. The upstream's own log is where the payload is.",
                "One probe is a scanner and needs no response; a sequence of them from one \
                 address is worth blocking.",
            ]
        }

        "traffic.scanner" => {
            if let Some(c) = client {
                actions.push(block_client(c, CLIENT_BLOCK_LONG_SECS, note.clone()));
                actions.push(exempt_client(c, format!("recognised source, {note}")));
            }
            vec![
                "Distinct paths, not repeats — this is somebody mapping the surface rather \
                 than a client retrying.",
                "Check it against your own vulnerability scanner's source before blocking.",
                "If the paths are all 404s it has found nothing yet, which makes this the \
                 cheap moment to act.",
            ]
        }

        "traffic.rate-spike" => {
            if let Some(c) = client {
                actions.push(block_client(c, CLIENT_BLOCK_SECS, note.clone()));
                actions.push(exempt_client(c, format!("recognised source, {note}")));
            }
            caveat = Some(
                "Rate alone does not distinguish an attack from a launch. Check the \
                 deployment's error rate on the dashboard before refusing traffic — if it \
                 is serving all of this successfully, the answer is more replicas, not a \
                 block.",
            );
            vec![
                "Identify the source first: a CDN or corporate NAT presents thousands of \
                 users as one address, and blocking it takes all of them out.",
                "Compare against the deployment's 5xx rate — a spike that is being served \
                 fine is capacity, not abuse.",
                "If it is abuse, an hour is usually enough; re-issue the rule if it comes \
                 back.",
            ]
        }

        "traffic.error-surge" => {
            caveat = Some(
                "This is the deployment failing, not necessarily anyone attacking it. A \
                 bad release, an exhausted database or a dependency outage all look like \
                 this.",
            );
            vec![
                "Read the deployment's recent logs for the errors themselves, and compare \
                 the start of the surge with the last rollout.",
                "If a rollout lines up, roll back first and investigate second.",
                "If it lines up with a traffic spike instead, the answer is capacity — or, \
                 if the traffic is abuse, a block on its source.",
            ]
        }

        "traffic.distributed-scan" => {
            if let Some(p) = alert.path.as_deref() {
                actions.push(block_path(p, alert.deployment.as_deref(), note.clone()));
            }
            vec![
                "Many addresses asking for the same missing path is a campaign looking for \
                 one vulnerable file or route, not one scanner.",
                "Since it is missing, nothing is exposed. Blocking the path keeps the noise \
                 out of the logs; make sure nothing legitimate will ever live there.",
            ]
        }

        "bot.scanner" | "bot.headless" | "bot.signature-invalid" => {
            if let Some(c) = client {
                let secs = if alert.rule == "bot.headless" {
                    CLIENT_BLOCK_SECS
                } else {
                    CLIENT_BLOCK_LONG_SECS
                };
                actions.push(block_client(c, secs, note.clone()));
                if alert.rule == "bot.headless" {
                    actions.push(exempt_client(c, format!("recognised source, {note}")));
                }
            }
            match alert.rule {
                "bot.scanner" => vec![
                    "A vulnerability scanner announcing itself. It is either your own \
                     scheduled scan or someone else's reconnaissance.",
                    "Check the other findings from this address: signatures that matched \
                     tell you what it was looking for.",
                ],
                "bot.headless" => vec![
                    "A browser driven by a script: scraping, testing, or automation \
                     getting past checks meant for people.",
                    "Your own end-to-end tests look exactly like this — exempt their \
                     source rather than ignoring the rule.",
                ],
                _ => vec![
                    "The request carried a Web Bot Auth signature that does not verify: \
                     an agent's identity being forged, or a broken signer.",
                    "A forged signature is a stronger spoofing signal than a borrowed \
                     User-Agent — someone made an effort to look legitimate.",
                ],
            }
        }

        "access.ip-not-allowed" => {
            if let Some(c) = client {
                actions.push(block_client(c, CLIENT_BLOCK_SECS, note.clone()));
            }
            vec![
                "A deployment covered by a security group was asked for by an address \
                 none of its groups lists. In enforce mode it got a 403; in monitor mode \
                 it was let through and only reported.",
                "If the address is yours — a new office, a VPN exit, a CI runner — add it \
                 to the group (PUT /namespaces/:ns/security-groups/:name).",
                "If it is not, the group is doing its job. Blocking it fleet-wide keeps it \
                 off every other deployment too.",
            ]
        }

        "bot.ai-agent-burst" | "bot.robots-violation" => {
            if let (Some(tag), Some(d)) = (alert.bot, alert.deployment.as_deref())
                && let Some(agent) = crate::bots::agent(tag.agent)
                && let Some(token) = agent.guard_token()
            {
                actions.push(block_agent(agent, token, d, note.clone()));
            }
            if alert.rule == "bot.robots-violation" {
                vec![
                    "A crawler fetched a path this deployment's robots.txt disallows for \
                     it. If its claim is verified, the operator is ignoring the file.",
                    "If the claim is not verified, it may be a spoofer using the name — \
                     in which case robots.txt was never going to stop it.",
                    "Blocking the agent enforces what robots.txt only asks.",
                ]
            } else {
                vec![
                    "An AI agent is fetching from this deployment faster than a person \
                     reading would — a batch job or an agent loop.",
                    "Check the deployment's latency and error rate; if it is coping, this \
                     is a policy question, not an incident.",
                ]
            }
        }

        "agent.mcp-probe" => vec![
            "Something looked for an MCP server or an LLM index here without a \
             credential: an AI client discovering what this deployment offers.",
            "Informational. If the deployment serves MCP, make sure the endpoint asks \
             for authentication.",
        ],

        r if r.starts_with("admin.") => {
            caveat = Some(
                "Admin activity is recorded so that a change nobody remembers making stands \
                 out. It is not an alarm by itself.",
            );
            match r {
                "admin.new-source" => vec![
                    "The admin API was used from a network it has not seen recently. Confirm \
                     with the person or system named in the title.",
                    "If nobody recognises it, revoke the credential it used and rotate \
                     the dashboard password.",
                ],
                _ => vec![
                    "Confirm the change was intended by whoever is named in the title.",
                    "Tokens are listed at GET /tokens, guard rules at GET /security/rules, \
                     plugins at GET /api/plugins.",
                ],
            }
        }

        "bot.spoofed" => {
            if let Some(c) = client {
                actions.push(block_client(c, CLIENT_BLOCK_LONG_SECS, note.clone()));
                if let Some(d) = alert.deployment.as_deref() {
                    actions.push(block_client_on(c, d, CLIENT_BLOCK_LONG_SECS, note.clone()));
                }
            }
            vec![
                "The User-Agent names an operator that publishes its crawler ranges, and \
                 this address is outside them: it is borrowing the name, usually to get \
                 past rules that let that crawler in.",
                "Check the range list's status on the security page — a list that loaded \
                 long ago may predate a range the operator added since.",
                "Treat what it requested as you would any unknown client's traffic.",
            ]
        }

        "bot.ai-crawler" | "bot.ai-agent" => {
            if let (Some(tag), Some(d)) = (alert.bot, alert.deployment.as_deref())
                && let Some(agent) = crate::bots::agent(tag.agent)
                && let Some(token) = agent.guard_token()
            {
                actions.push(block_agent(agent, token, d, note.clone()));
            }
            if alert.rule == "bot.ai-agent" {
                caveat = Some(
                    "This agent fetches pages because a person asked an assistant to read \
                     them. Blocking it stops those people, not a crawler.",
                );
                vec![
                    "This is user-triggered traffic: someone asked an AI assistant about \
                     this deployment's pages.",
                    "Decide as a policy, not as an incident — most sites want to be \
                     readable by assistants their users rely on.",
                    "If the claim is not verified, it may be a spoofer; a spoofed claim \
                     raises bot.spoofed separately.",
                ]
            } else {
                vec![
                    "An AI lab's crawler is collecting this deployment's pages, for \
                     training or for an AI search index.",
                    "Well-behaved crawlers honour robots.txt — a Disallow for the agent's \
                     token is the polite opt-out and keeps working wherever it is served.",
                    "Blocking here is the enforced one: it refuses the request whatever \
                     robots.txt says.",
                ]
            }
        }

        _ => vec![
            "No standing runbook for this rule — read the ECS fields on the alert for the \
             request that raised it.",
        ],
    };

    AlertResponse {
        investigate,
        actions,
        caveat,
    }
}

/// An alert as `GET /security` serves it: the finding plus what to do about it.
///
/// A separate type rather than fields on [`Alert`], so the record that goes to
/// app-obs and the entries in the ring stay exactly what they were.
#[derive(Debug, Clone, Serialize)]
pub struct AlertView {
    #[serde(flatten)]
    pub alert: Alert,
    pub response: AlertResponse,
}

impl From<Alert> for AlertView {
    fn from(alert: Alert) -> Self {
        Self {
            response: respond(&alert),
            alert,
        }
    }
}

/// The in-memory ring `GET /security` serves.
///
/// A `Mutex`, not `ArcSwap` — worth saying, because `ArcSwap` is the house
/// pattern elsewhere ([`crate::acme::ChallengeTable`], `Deployment::backends`).
/// It is the wrong tool here: `ArcSwap` suits read-mostly values replaced
/// *wholesale*, and this ring is mutated in place when a repeat folds into an
/// existing entry, so every push would clone the whole deque. A lock held for
/// microseconds, taken only when an alert fires (rare by construction) and once
/// per ten-second dashboard poll, is correct and simpler. The counters stay
/// atomics so `/metrics` never takes the lock at all.
pub struct AlertRing {
    alerts: Mutex<VecDeque<Alert>>,
    capacity: usize,
    window: i64,
    suppress: i64,
    max_per_min: u32,
    next_id: AtomicU64,
    stats: Arc<SiemStats>,
    by_severity: [AtomicU64; 5],
    /// Ceiling state: new alerts in the current minute.
    minute: Mutex<(i64, u32)>,
    /// The same, for informational bot sightings.
    bot_minute: Mutex<(i64, u32)>,
    /// Automated-traffic state, when `APP_LB_BOTS` is on.
    bots: Option<Arc<BotState>>,
    /// This host's name, folded into every finding's `event_id`.
    host: String,
}

impl AlertRing {
    fn new(cfg: &SiemConfig, stats: Arc<SiemStats>) -> Self {
        Self {
            alerts: Mutex::new(VecDeque::with_capacity(cfg.alert_capacity.min(1024))),
            capacity: cfg.alert_capacity,
            window: cfg.window,
            suppress: cfg.suppress,
            max_per_min: cfg.max_alerts_per_min,
            next_id: AtomicU64::new(1),
            stats,
            by_severity: Default::default(),
            minute: Mutex::new((0, 0)),
            bot_minute: Mutex::new((0, 0)),
            bots: None,
            host: String::new(),
        }
    }

    /// The automated-traffic table, or `None` when `APP_LB_BOTS=0`.
    pub fn bot_traffic(&self, now: i64) -> Option<BotTrafficView> {
        self.bots.as_ref().map(|b| b.view(now))
    }

    /// Fold or raise. Returns the alert only when it is genuinely new, which is
    /// what decides whether a [`Record`] goes to app-obs.
    fn raise(&self, mut alert: Alert, now: i64) -> Option<Alert> {
        let mut alerts = self.alerts.lock().expect("alert ring lock");

        // Layer 1: fold a repeat into the open alert. Scanning the deque is
        // cheaper than a side index that can fall out of sync with eviction, and
        // this path is rare by construction.
        for existing in alerts.iter_mut().rev() {
            if existing.rule == alert.rule
                && existing.client == alert.client
                && existing.deployment == alert.deployment
                && existing.bot.map(|b| b.agent) == alert.bot.map(|b| b.agent)
                && now - existing.last_ts <= self.suppress * 1000
            {
                existing.count += 1;
                existing.last_ts = now;
                existing.identity.seq += 1;
                self.stats.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        // Layer 2: a hard ceiling on *new* alerts. Layer 1 cannot fold a
        // distributed attack, where every source has a distinct key — this is
        // what bounds the record rate app-obs sees in that case.
        //
        // Informational sightings — AI crawlers and agents, agent-endpoint
        // probes — draw on a budget of their own, so a busy crawl day cannot
        // crowd an attack out of the ring.
        {
            let sighting = alert.severity == Severity::Info;
            let budget = if sighting {
                &self.bot_minute
            } else {
                &self.minute
            };
            let mut minute = budget.lock().expect("alert minute lock");
            let this_minute = now / 60_000;
            if minute.0 != this_minute {
                *minute = (this_minute, 0);
            }
            if minute.1 >= self.max_per_min {
                self.stats.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            minute.1 += 1;
        }

        alert.id = self.next_id.fetch_add(1, Ordering::Relaxed);
        alert.identity = Identity::new(&self.host, &alert);
        // Counted as shipped from the start: the caller ships every alert
        // this returns, and when shipping is off nothing reads these.
        alert.identity.shipped_seq = 1;
        alert.identity.shipped_at = now;
        self.by_severity[alert.severity.index()].fetch_add(1, Ordering::Relaxed);
        self.stats.raised.fetch_add(1, Ordering::Relaxed);
        while alerts.len() >= self.capacity {
            alerts.pop_front();
        }
        alerts.push_back(alert.clone());
        Some(alert)
    }

    /// Findings whose count has climbed since they were last shipped, at
    /// most once per [`SHIP_EVERY_MS`] each, marked shipped as they are taken.
    ///
    /// Called on the engine's prune tick rather than on every fold, so a
    /// finding's final count reaches app-obs even after the attack stops and
    /// no further fold arrives to trigger it.
    fn due_updates(&self, now: i64) -> Vec<Alert> {
        let mut alerts = self.alerts.lock().expect("alert ring lock");
        let mut due = Vec::new();
        for a in alerts.iter_mut() {
            let id = &mut a.identity;
            if id.seq > id.shipped_seq && now - id.shipped_at >= SHIP_EVERY_MS {
                id.shipped_seq = id.seq;
                id.shipped_at = now;
                due.push(a.clone());
            }
        }
        due
    }

    /// Newest first, which is the order the dashboard renders.
    pub fn recent(&self, limit: usize) -> Vec<Alert> {
        let alerts = self.alerts.lock().expect("alert ring lock");
        alerts.iter().rev().take(limit).cloned().collect()
    }

    pub fn totals(&self) -> SeverityTotals {
        SeverityTotals {
            info: self.by_severity[0].load(Ordering::Relaxed),
            low: self.by_severity[1].load(Ordering::Relaxed),
            medium: self.by_severity[2].load(Ordering::Relaxed),
            high: self.by_severity[3].load(Ordering::Relaxed),
            critical: self.by_severity[4].load(Ordering::Relaxed),
        }
    }

    pub fn len(&self) -> usize {
        self.alerts.lock().expect("alert ring lock").len()
    }

    /// Reported on `/security` so a reader knows what "8 failures" is counted
    /// over without having to know the server's environment.
    pub fn window_secs(&self) -> u64 {
        self.window as u64
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SeverityTotals {
    pub info: u64,
    pub low: u64,
    pub medium: u64,
    pub high: u64,
    pub critical: u64,
}

/// One alert, as app-obs stores it.
///
/// The deployment falls back the same way [`Access::into_record`] does: app-obs
/// rejects a record naming no deployment, so an admin-plane alert has to land
/// under the LB's own id.
fn alert_record(a: &Alert, lb_deployment: &str) -> Record {
    let mut fields = serde_json::Map::new();
    fields.insert("event_id".into(), a.identity.event_id.clone().into());
    fields.insert("seq".into(), a.identity.seq.into());
    fields.insert("first_ts".into(), a.ts.into());
    // app-obs files a record naming no deployment under the LB's own id; this
    // says whether that id is the finding's or only a fallback.
    fields.insert("attributed".into(), a.deployment.is_some().into());
    if let Some(bot) = a.bot {
        fields.insert(
            "bot".into(),
            serde_json::to_value(bot).unwrap_or(serde_json::Value::Null),
        );
    }
    fields.insert("rule".into(), a.rule.into());
    fields.insert(
        "severity".into(),
        serde_json::to_value(a.severity).unwrap_or(serde_json::Value::Null),
    );
    fields.insert("count".into(), a.count.into());
    if let Some(client) = &a.client {
        fields.insert("client".into(), client.clone().into());
    }
    if let Some(path) = &a.path {
        fields.insert("path".into(), path.clone().into());
    }
    if let Some(t) = a.technique {
        fields.insert("technique".into(), t.into());
    }
    // The normalized event, flattened alongside the alert's own fields so a
    // query in app-obs can filter on `source.ip` or `url.path` directly. Our
    // keys win a collision — `rule`/`severity`/`count` describe the alert, not
    // the event.
    if let Some(serde_json::Value::Object(ecs)) = &a.ecs {
        for (k, v) in ecs {
            fields.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    Record {
        // The snapshot's time: the newest occurrence folded in. For a new
        // finding that is also its first.
        ts: a.last_ts,
        deployment: a
            .deployment
            .clone()
            .unwrap_or_else(|| lb_deployment.to_string()),
        backend: None,
        source: SECURITY_SOURCE,
        level: a.severity.level(),
        message: obs::truncate(a.title.clone(), obs::MAX_MESSAGE),
        fields: Some(serde_json::Value::Object(fields)),
    }
}

// -- the analyzer ----------------------------------------------------------

/// Owns every piece of mutable detection state. Separated from [`Engine`] so the
/// tests can drive it with an injected clock instead of sleeping.
struct Analyzer {
    cfg: SiemConfig,
    windows: Windows,
    signatures: Signatures,
    access_parser: AccessParser,
    control_parser: ControlPlaneParser,
    enrichment: LbEnrichment,
    /// Required by the trait signatures. Every lookup returns `None`, which is
    /// correct: app-lb ships no GeoIP or IOC feed.
    datasets: DatasetHolder,
    /// `None` when `APP_LB_BOTS=0`.
    bots: Option<Arc<BotState>>,
    /// Per-deployment, per-subject and per-path state.
    aggregates: Aggregates,
    /// Networks the admin API has been used from.
    sources: Arc<SourceBook>,
}

impl Analyzer {
    #[cfg(test)]
    fn new(cfg: SiemConfig) -> Self {
        let bots = cfg.bots.then(|| Arc::new(BotState::new(&cfg)));
        Self::with_bots(cfg, bots)
    }

    #[cfg(test)]
    fn with_bots(cfg: SiemConfig, bots: Option<Arc<BotState>>) -> Self {
        let sources = Arc::new(SourceBook::new(None, cfg.admin_source_days));
        Self::with_state(cfg, bots, sources)
    }

    fn with_state(cfg: SiemConfig, bots: Option<Arc<BotState>>, sources: Arc<SourceBook>) -> Self {
        Self {
            bots,
            sources,
            aggregates: Aggregates::new(&cfg),
            windows: Windows::new(cfg.window, cfg.max_clients),
            signatures: Signatures::new(),
            access_parser: AccessParser,
            control_parser: ControlPlaneParser,
            enrichment: LbEnrichment,
            datasets: DatasetHolder::default(),
            cfg,
        }
    }

    /// Normalize, enrich, then detect. `now` is a parameter rather than read from
    /// the clock so every window test is deterministic.
    fn analyze(&mut self, o: Observation, now: i64) -> Vec<Alert> {
        let (mut alerts, log) = match o {
            Observation::Access(a) => self.access(*a, now),
            Observation::Auth(a) => self.auth(*a, now),
            Observation::Admin(a) => self.admin(*a, now),
        };
        alerts.retain(|a| self.cfg.enabled(a.rule));
        // Attached once and shared: every alert from one observation describes
        // the same event.
        if !alerts.is_empty() {
            let ecs = ecs_fields(&log);
            for a in &mut alerts {
                a.ecs = Some(ecs.clone());
            }
        }
        alerts
    }

    fn normalize(&self, mut log: SiemLog, parser: Which) -> SiemLog {
        let parsed = match parser {
            Which::Access => self.access_parser.parse_log(log, &self.datasets),
            Which::Control => self.control_parser.parse_log(log, &self.datasets),
        };
        log = match parsed {
            Ok(l) => l,
            // The parser hands the log back rather than cloning it. Nothing here
            // dispatches across candidates — the source told us which shape it
            // is — so an unparsed log still gets enriched and analyzed.
            Err(LogParsingError::NoValidParser(l))
            | Err(LogParsingError::ParserError(l, _))
            | Err(LogParsingError::NotImplemented(l))
            | Err(LogParsingError::FormatError(l, _)) => l,
            Err(LogParsingError::Discard) => return SiemLog::new("", 0, ORIGIN),
        };
        self.enrichment.enrich(log, &self.datasets)
    }

    fn access(&mut self, o: AccessObs, now: i64) -> (Vec<Alert>, SiemLog) {
        let mut log = SiemLog::new(
            format!("{} {} {}", o.method, o.path, status_text(o.status)),
            o.ts,
            ORIGIN,
        );
        log.add_tag("access");
        if o.deployment.is_none() {
            log.add_tag("unrouted");
        }
        // A Web Bot Auth signature, checked against the signer's published
        // keys once they have been fetched.
        let mut signed_by: Option<String> = None;
        let mut signature_invalid: Option<(Option<String>, &'static str)> = None;
        if let (Some(b), Some(signed), true) =
            (&self.bots, o.signed.as_deref(), self.cfg.web_bot_auth)
        {
            let parts = crate::bot_auth::RequestParts {
                authority: o.host.as_deref().unwrap_or(""),
                method: &o.method,
                path: &o.path,
            };
            match crate::bot_auth::parse(signed, parts) {
                None => {}
                // Something this verifier does not implement is not evidence.
                Some(Err(reason)) if reason.contains("unsupported") => {}
                Some(Err(reason)) => signature_invalid = Some((None, reason)),
                Some(Ok(parsed)) => {
                    if let crate::bots::Lookup::Ready(dir) =
                        b.lookups.directory(&parsed.directory_url(), now)
                    {
                        match crate::bot_auth::verify(&parsed, &dir, now / 1000) {
                            crate::bot_auth::Verdict::Verified { origin } => {
                                signed_by = Some(origin)
                            }
                            crate::bot_auth::Verdict::Invalid { origin, reason } => {
                                signature_invalid = Some((Some(origin), reason))
                            }
                        }
                    }
                }
            }
        }

        // What the UA claims to be, and whether the claim checked out. A
        // signature from one of the agent's own origins settles it.
        let bot = match (&self.bots, o.user_agent.as_deref()) {
            (Some(b), Some(ua)) => b.classifier.classify(ua).map(|i| {
                let agent = &AGENTS[i];
                let signed = signed_by.as_deref().is_some_and(|origin| {
                    let host = crate::bot_auth::origin_host(origin);
                    crate::bots::signature_hosts(agent)
                        .iter()
                        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
                });
                let v = if signed {
                    Verification::Verified
                } else {
                    b.ranges.verify(agent, o.client)
                };
                (i, v)
            }),
            _ => None,
        };
        if let Some(origin) = &signed_by {
            log.add_field(F_SIGNATURE_AGENT, SiemField::Text(origin.clone().into()));
        }
        if let Some((i, v)) = bot {
            let a = &AGENTS[i];
            log.add_tag("bot");
            log.add_field(F_UA_NAME, SiemField::from_str_slice(a.name));
            log.add_field(F_BOT_CLASS, SiemField::from_str_slice(a.class.as_str()));
            log.add_field(F_BOT_OPERATOR, SiemField::from_str_slice(a.operator));
            log.add_field(F_BOT_VERIFICATION, SiemField::from_str_slice(v.as_str()));
        }
        if let Some(ip) = o.client {
            log.add_field(fd::SOURCE_IP, SiemField::IP(siem_ip(ip)));
        }
        log.add_field(fd::HTTP_REQUEST_METHOD, method_field(&o.method));
        log.add_field(fd::URL_PATH, SiemField::Text(o.path.to_string().into()));
        if let Some(host) = &o.host {
            log.add_field(fd::URL_DOMAIN, SiemField::Text(host.to_string().into()));
        }
        if let Some(s) = o.status {
            log.add_field(fd::HTTP_RESPONSE_STATUS_CODE, SiemField::U64(s as u64));
        }
        log.add_field(F_DURATION, SiemField::U64(o.duration_nanos));
        log.add_field(F_BYTES, SiemField::U64(o.bytes));
        if let Some(d) = &o.deployment {
            log.set_service(d.to_string());
            log.add_field(F_SERVICE, SiemField::Text(d.to_string().into()));
        }
        let log = self.normalize(log, Which::Access);

        let mut out = Vec::new();

        // A security group turned the client away (or would have).
        if let Some(d) = &o.group_denial {
            let who = o.client.map(|c| c.to_string()).unwrap_or("an unknown source".into());
            let on = o.deployment.as_deref().unwrap_or("a deployment");
            out.push(Alert {
                client: o.client.map(|c| c.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                ..finding(
                    o.ts,
                    "access.ip-not-allowed",
                    Severity::Low,
                    Some("T1133"),
                    if d.enforced {
                        format!("{who} was refused by security group {:?} on {on}", d.group)
                    } else {
                        format!(
                            "{who} would be refused by security group {:?} on {on} (monitor mode)",
                            d.group
                        )
                    },
                )
            });
        }

        // Stateless: signatures over the path, then the query values.
        if let Some((sig, param)) = self.signatures.scan(&o.path, o.scan_query.as_deref()) {
            let where_ = match &param {
                Some(p) => format!("query parameter {p:?}"),
                None => "path".to_string(),
            };
            out.push(Alert {
                id: 0,
                identity: Identity::default(),
                ts: o.ts,
                last_ts: o.ts,
                rule: sig.rule,
                severity: sig.severity,
                title: format!(
                    "{} attempt in {} from {}",
                    sig.what,
                    where_,
                    o.client.map(|c| c.to_string()).unwrap_or("an unknown source".into())
                ),
                client: o.client.map(|c| c.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                technique: Some(sig.technique),
                count: 1,
                ecs: None,
                bot: None,
            });
        }

        // Header shape. Skipped on a fleet hop: the member the client reached
        // inspected its headers, and these are the hop's.
        if !o.hop {
            let client_name = o
                .client
                .map(|c| c.to_string())
                .unwrap_or_else(|| "an unknown source".into());
            let here = |rule, severity, technique, title| Alert {
                client: o.client.map(|c| c.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                ..finding(o.ts, rule, severity, Some(technique), title)
            };
            if matches!(&*o.method.to_ascii_uppercase(), "TRACE" | "TRACK" | "DEBUG") {
                out.push(here(
                    "web.method-abuse",
                    Severity::Low,
                    "T1592",
                    format!("{client_name} sent a {} request", o.method.to_ascii_uppercase()),
                ));
            }
            if let Some(h) = o.headers.override_header {
                out.push(here(
                    "web.header-override",
                    Severity::Medium,
                    "T1190",
                    format!("{client_name} sent {h}, which rewrites the path behind the edge"),
                ));
            }
            if o.headers.count > self.cfg.max_headers || o.headers.bytes > self.cfg.max_header_bytes {
                out.push(here(
                    "web.oversized-headers",
                    Severity::Low,
                    "T1499",
                    format!(
                        "{client_name} sent {} headers totalling {} bytes",
                        o.headers.count, o.headers.bytes
                    ),
                ));
            }
            if o.headers.forwarded_loopback {
                out.push(here(
                    "web.forwarded-spoof",
                    Severity::Low,
                    "T1036",
                    format!("{client_name} claimed to be loopback in a forwarding header"),
                ));
            }
        }

        // An AI agent looking for an MCP server or an LLM index, anonymously.
        if agent_discovery_path(&o.path) && !o.headers.credentials {
            out.push(Alert {
                client: o.client.map(|c| c.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                bot: bot.map(|(i, v)| BotTag::of(&AGENTS[i], v)),
                ..finding(
                    o.ts,
                    "agent.mcp-probe",
                    Severity::Info,
                    Some("T1595"),
                    format!(
                        "{} looked for an agent endpoint at {}",
                        o.client.map(|c| c.to_string()).unwrap_or("an unknown source".into()),
                        obs::truncate(o.path.to_string(), 64)
                    ),
                )
            });
        }

        // A Web Bot Auth signature that claims an origin and does not hold up.
        if let Some((origin, reason)) = signature_invalid
            && let Some(ip) = o.client
        {
            out.push(Alert {
                client: Some(ip.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                bot: bot.map(|(i, v)| BotTag::of(&AGENTS[i], v)),
                ..finding(
                    o.ts,
                    "bot.signature-invalid",
                    Severity::Medium,
                    Some("T1036"),
                    match origin {
                        Some(origin) => format!("{ip} sent a Web Bot Auth signature for {origin} that fails: {reason}"),
                        None => format!("{ip} sent a malformed Web Bot Auth signature: {reason}"),
                    },
                )
            });
        }

        // Automated traffic: count it, and raise the findings worth a look.
        if let (Some((i, v)), Some(b)) = (bot, self.bots.as_ref()) {
            let agent = &AGENTS[i];
            let tag = BotTag::of(agent, v);
            let (_, per_minute) = b.board.record(
                BotKey {
                    deployment: o.deployment.clone(),
                    agent: i,
                    verification: v,
                },
                o.client,
                now,
            );
            let deployment = o.deployment.as_ref().map(|d| d.to_string());
            let ai = matches!(
                agent.class,
                BotClass::AiAgent | BotClass::AiCrawler | BotClass::AiSearch
            );
            if v == Verification::Spoofed
                && let Some(ip) = o.client
            {
                out.push(Alert {
                    client: Some(ip.to_string()),
                    deployment,
                    path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                    bot: Some(tag),
                    ..finding(
                        o.ts,
                        "bot.spoofed",
                        Severity::Medium,
                        Some("T1036"),
                        format!(
                            "{ip} claims to be {} but is outside {}'s published ranges",
                            agent.name, agent.operator
                        ),
                    )
                });
            } else if agent.class == BotClass::Scanner {
                // Attributed: a scanner is an address worth blocking, and
                // folding by address keeps a sweep to one alert.
                out.push(Alert {
                    client: o.client.map(|c| c.to_string()),
                    deployment,
                    bot: Some(tag),
                    ..finding(
                        o.ts,
                        "bot.scanner",
                        Severity::Low,
                        Some("T1595_002"),
                        format!(
                            "{} is running {} against this deployment",
                            o.client.map(|c| c.to_string()).unwrap_or("an unknown source".into()),
                            agent.name
                        ),
                    )
                });
            } else if let Some(d) = deployment {
                if ai {
                    let (rule, doing) = if agent.class == BotClass::AiAgent {
                        ("bot.ai-agent", "is fetching pages for its users from")
                    } else {
                        ("bot.ai-crawler", "is crawling")
                    };
                    // Unattributed on purpose: one crawler is many addresses, and
                    // folding by agent is what keeps it to one alert.
                    out.push(Alert {
                        deployment: Some(d.clone()),
                        bot: Some(tag),
                        ..finding(
                            o.ts,
                            rule,
                            Severity::Info,
                            None,
                            format!("{} ({}) {doing} {d}", agent.name, agent.operator),
                        )
                    });
                    if per_minute >= self.cfg.agent_burst_per_min {
                        out.push(Alert {
                            deployment: Some(d.clone()),
                            bot: Some(tag),
                            ..finding(
                                o.ts,
                                "bot.ai-agent-burst",
                                Severity::Low,
                                Some("T1498"),
                                format!(
                                    "{} is sending {per_minute} requests a minute to {d}",
                                    agent.name
                                ),
                            )
                        });
                    }
                }
                // A crawler fetching what robots.txt asked it not to. Agents
                // acting for a person are not crawlers and are not held to it.
                if self.cfg.robots
                    && matches!(
                        agent.class,
                        BotClass::AiCrawler | BotClass::AiSearch | BotClass::SearchCrawler | BotClass::Seo
                    )
                    && &*o.path != "/robots.txt"
                    && let Some(host) = o.host.as_deref()
                    && let crate::bots::Lookup::Ready(robots) = b.lookups.robots(host, now)
                    && let Some(rule) = robots.disallowed_by(agent.tokens, &o.path)
                {
                    out.push(Alert {
                        deployment: Some(d.clone()),
                        path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                        bot: Some(tag),
                        ..finding(
                            o.ts,
                            "bot.robots-violation",
                            Severity::Low,
                            None,
                            format!(
                                "{} fetched a path {d}'s robots.txt disallows ({})",
                                agent.name,
                                obs::truncate(rule.to_string(), 64)
                            ),
                        )
                    });
                }
            }
        }

        // Stateful, per deployment: error surges and distributed probing.
        if let (Some(d), Some(status)) = (&o.deployment, o.status) {
            let window = self.cfg.window;
            if let Some(w) = self.aggregates.deployments.entry(Some(d.clone()), now) {
                let (requests, ratio, baseline) = w.response(status >= 500, now, window);
                if let Some(baseline) = baseline
                    && requests >= self.cfg.surge_min_requests
                    && ratio >= self.cfg.surge_ratio
                    && ratio >= baseline * self.cfg.surge_factor
                {
                    out.push(Alert {
                        deployment: Some(d.to_string()),
                        ..finding(
                            o.ts,
                            "traffic.error-surge",
                            Severity::High,
                            None,
                            format!(
                                "{d} is failing {:.0}% of requests, against a baseline of {:.1}%",
                                ratio * 100.0,
                                baseline * 100.0
                            ),
                        )
                    });
                }
            }
            if status == 404
                && !routine_miss(&o.path)
                && let Some(ip) = o.client
                && let Some(p) = self.aggregates.paths.entry(hash_key(&[d, &o.path]), now)
            {
                p.sources.add(client_bit(ip), now, window);
                if p.sources.count() >= self.cfg.distributed_scan_sources {
                    out.push(Alert {
                        deployment: Some(d.to_string()),
                        path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                        ..finding(
                            o.ts,
                            "traffic.distributed-scan",
                            Severity::Medium,
                            Some("T1595_003"),
                            format!(
                                "{} sources are probing {d} for the same missing path",
                                p.sources.count()
                            ),
                        )
                    });
                }
            }
        }

        // A headless browser, by its own name or by the header every real
        // browser sends and a script dressed as one forgets.
        let headless = match bot {
            Some((i, _)) => crate::bots::is_headless(&AGENTS[i]),
            None => {
                o.user_agent.as_deref().is_some_and(|ua| ua.starts_with("Mozilla/"))
                    && !o.headers.accept_language
            }
        };

        // Stateful: per-source rates.
        let Some(ip) = o.client else {
            return (out, log);
        };
        let key = ClientKey::of(ip);
        let (rate, scan, headless_hits) = {
            let window = self.cfg.window;
            let scan_threshold = self.cfg.scan_threshold;
            let rate_threshold = self.cfg.rate_threshold;
            let Some(w) = self.windows.entry(key, now) else {
                return (out, log);
            };
            w.requests.record(now, window);
            if let Some(d) = &o.deployment {
                w.deployment_sketch |= sketch_bit(d);
            }
            let mut scan = false;
            if matches!(o.status, Some(401) | Some(403) | Some(404)) {
                w.client_errors.record(now, window);
                w.path_sketch |= sketch_bit(&o.path);
                // The distinctness gate is what separates enumeration from one
                // broken client retrying a single dead URL.
                scan = w.client_errors.total() >= scan_threshold
                    && w.path_sketch.count_ones() >= 8;
            }
            let headless_hits = if headless {
                w.headless.record(now, window);
                w.headless.total()
            } else {
                0
            };
            (w.requests.total() >= rate_threshold, scan, headless_hits)
        };

        if headless_hits >= self.cfg.headless_threshold {
            out.push(Alert {
                client: Some(ip.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                bot: bot.map(|(i, v)| BotTag::of(&AGENTS[i], v)),
                ..finding(
                    o.ts,
                    "bot.headless",
                    Severity::Low,
                    Some("T1059"),
                    format!("{ip} looks like a headless browser driven by a script"),
                )
            });
        }
        if scan {
            out.push(Alert {
                client: Some(ip.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                ..finding(
                    o.ts,
                    "traffic.scanner",
                    Severity::Medium,
                    Some("T1595"),
                    format!("{ip} is probing for unserved paths"),
                )
            });
        }
        if rate {
            out.push(Alert {
                client: Some(ip.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                ..finding(
                    o.ts,
                    "traffic.rate-spike",
                    Severity::Medium,
                    Some("T1498"),
                    format!("{ip} is sending an unusual volume of requests"),
                )
            });
        }
        (out, log)
    }

    fn auth(&mut self, o: AuthObs, now: i64) -> (Vec<Alert>, SiemLog) {
        let mut log = SiemLog::new(
            format!("{} rejected at {}", o.action.as_str(), o.path),
            o.ts,
            ORIGIN,
        );
        log.add_tag(if o.action == AuthAction::SigninSuccess {
            "auth-success"
        } else {
            "auth-failure"
        });
        log.set_service(match o.action {
            AuthAction::AdminRejected | AuthAction::AdminScope => "admin",
            _ => "auth-gate",
        });
        if let Some(ip) = o.client {
            log.add_field(fd::SOURCE_IP, SiemField::IP(siem_ip(ip)));
        }
        log.add_field(fd::URL_PATH, SiemField::Text(o.path.to_string().into()));
        log.add_field(fd::EVENT_ACTION, SiemField::from_str_slice(o.action.as_str()));
        log.add_field(F_SCHEME, SiemField::from_str_slice(o.scheme.as_str()));
        if let Some(d) = &o.deployment {
            log.add_field(F_SERVICE, SiemField::Text(d.to_string().into()));
        }
        if let Some(s) = &o.subject {
            log.add_field(fd::USER_NAME, SiemField::User(s.to_string()));
        }
        let log = self.normalize(log, Which::Control);

        let mut out = Vec::new();

        // A state/nonce mismatch is CSRF-shaped and never benign, so it is worth
        // an alert on its own rather than after a threshold.
        if o.action == AuthAction::SigninState {
            out.push(Alert {
                id: 0,
                identity: Identity::default(),
                ts: o.ts,
                last_ts: o.ts,
                rule: "auth.signin-state",
                severity: Severity::Medium,
                title: "sign-in state did not match the flow cookie".into(),
                client: o.client.map(|c| c.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                technique: Some("T1190"),
                count: 1,
                ecs: None,
                bot: None,
            });
        }

        // A success after a run of failures — from this address, or against
        // this identity from anywhere — is the account-takeover signal: the
        // guessing worked.
        if o.action == AuthAction::SigninSuccess {
            let from_here = o
                .client
                .and_then(|ip| self.windows.clients.get(&ClientKey::of(ip)))
                .map(|w| w.auth_failures.total())
                .unwrap_or(0);
            let against_subject = o
                .subject
                .as_deref()
                .and_then(|s| self.aggregates.subjects.get(&hash_key(&[s])))
                .map(|w| w.failures.total())
                .unwrap_or(0);
            let failures = from_here.max(against_subject);
            if failures >= self.cfg.takeover_failures {
                let who = o.subject.as_deref().map(mask_subject);
                out.push(Alert {
                    client: o.client.map(|c| c.to_string()),
                    deployment: o.deployment.as_ref().map(|d| d.to_string()),
                    path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                    ..finding(
                        o.ts,
                        "auth.success-after-failures",
                        Severity::High,
                        Some("T1078"),
                        format!(
                            "sign-in succeeded{} after {failures} failures in the window",
                            who.map(|w| format!(" as {w}")).unwrap_or_default()
                        ),
                    )
                });
            }
            return (out, log);
        }

        let Some(ip) = o.client else {
            return (out, log);
        };
        if !o.action.counts_as_attempt() {
            return (out, log);
        }

        // Many sources against one deployment, each staying under the
        // per-source threshold: stuffing from a botnet.
        {
            let window = self.cfg.window;
            if let Some(w) = self.aggregates.deployments.entry(o.deployment.clone(), now) {
                w.auth_failures.record(now, window);
                w.auth_sources.add(client_bit(ip), now, window);
                if w.auth_failures.total() >= self.cfg.stuffing_failures
                    && w.auth_sources.count() >= self.cfg.stuffing_sources
                {
                    let target = o.deployment.as_deref().unwrap_or("the admin API");
                    out.push(Alert {
                        deployment: o.deployment.as_ref().map(|d| d.to_string()),
                        ..finding(
                            o.ts,
                            "auth.distributed-stuffing",
                            Severity::High,
                            Some("T1110_004"),
                            format!(
                                "{} failures from {} sources against {target} in the window",
                                w.auth_failures.total(),
                                w.auth_sources.count()
                            ),
                        )
                    });
                }
            }
            // Many sources failing as one identity.
            if let Some(subject) = o.subject.as_deref()
                && let Some(w) = self.aggregates.subjects.entry(hash_key(&[subject]), now)
            {
                w.failures.record(now, window);
                w.sources.add(client_bit(ip), now, window);
                if w.sources.count() >= self.cfg.targeted_sources {
                    out.push(Alert {
                        deployment: o.deployment.as_ref().map(|d| d.to_string()),
                        ..finding(
                            o.ts,
                            "auth.targeted-account",
                            Severity::High,
                            Some("T1110_001"),
                            format!(
                                "{} sources are failing sign-in as {}",
                                w.sources.count(),
                                mask_subject(subject)
                            ),
                        )
                    });
                }
            }
        }

        let key = ClientKey::of(ip);
        let (brute, spray, enumerating) = {
            let window = self.cfg.window;
            let threshold = self.cfg.auth_threshold;
            let Some(w) = self.windows.entry(key, now) else {
                return (out, log);
            };
            w.auth_failures.record(now, window);
            if let Some(d) = &o.deployment {
                w.deployment_sketch |= sketch_bit(d);
            }
            if let Some(s) = &o.subject {
                w.subject_sketch |= sketch_bit(s);
            }
            let over = w.auth_failures.total() >= threshold;
            (
                over,
                over && w.deployment_sketch.count_ones() >= 4,
                over && w.subject_sketch.count_ones() >= 4,
            )
        };

        if enumerating {
            out.push(Alert {
                id: 0,
                identity: Identity::default(),
                ts: o.ts,
                last_ts: o.ts,
                rule: "auth.enumeration",
                severity: Severity::High,
                title: format!("{ip} is trying many identities against the sign-in gate"),
                client: Some(ip.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                path: None,
                technique: Some("T1110_003"),
                count: 1,
                ecs: None,
                bot: None,
            });
        } else if spray {
            out.push(Alert {
                id: 0,
                identity: Identity::default(),
                ts: o.ts,
                last_ts: o.ts,
                rule: "auth.spray",
                severity: Severity::High,
                title: format!("{ip} is spraying credentials across several deployments"),
                client: Some(ip.to_string()),
                deployment: None,
                path: None,
                technique: Some("T1110_003"),
                count: 1,
                ecs: None,
                bot: None,
            });
        } else if brute {
            let (rule, severity, what) = match o.action {
                // A *valid* credential reaching past its scope is a
                // compromised-token signal, not a guessing attack.
                AuthAction::AdminScope => (
                    "auth.scope-denied",
                    Severity::Medium,
                    "is using a credential beyond its scope",
                ),
                _ => (
                    "auth.brute-force",
                    Severity::High,
                    "is failing authentication repeatedly",
                ),
            };
            out.push(Alert {
                id: 0,
                identity: Identity::default(),
                ts: o.ts,
                last_ts: o.ts,
                rule,
                severity,
                title: format!("{ip} {what}"),
                client: Some(ip.to_string()),
                deployment: o.deployment.as_ref().map(|d| d.to_string()),
                path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                technique: Some("T1110"),
                count: 1,
                ecs: None,
                bot: None,
            });
        }
        (out, log)
    }

    /// The admin-plane audit rules: changes worth a second pair of eyes, and
    /// the first use of the admin API from a network not seen lately.
    fn admin(&mut self, o: AdminObs, now: i64) -> (Vec<Alert>, SiemLog) {
        let mut log = SiemLog::new(format!("{} {} by {}", o.method, o.path, o.actor), o.ts, ORIGIN);
        log.add_tag("admin");
        log.set_service("admin");
        if let Some(ip) = o.client {
            log.add_field(fd::SOURCE_IP, SiemField::IP(siem_ip(ip)));
        }
        log.add_field(fd::HTTP_REQUEST_METHOD, method_field(&o.method));
        log.add_field(fd::URL_PATH, SiemField::Text(o.path.to_string().into()));
        log.add_field(fd::USER_NAME, SiemField::User(o.actor.to_string()));
        let log = self.normalize(log, Which::Control);

        let mut out = Vec::new();
        let from = o
            .client
            .map(|c| format!(" from {c}"))
            .unwrap_or_default();
        let change = match o.event {
            AdminEvent::Request => None,
            AdminEvent::TokenMinted => Some((
                "admin.token-minted",
                "T1098",
                format!("an app-token was minted by {}{from}", o.actor),
            )),
            AdminEvent::RuleChanged => Some((
                "admin.rule-changed",
                "T1562",
                format!("guard rules were changed ({} {}) by {}{from}", o.method, o.path, o.actor),
            )),
            AdminEvent::PluginChanged => Some((
                "admin.plugin-changed",
                "T1505",
                format!("a plugin was changed ({} {}) by {}{from}", o.method, o.path, o.actor),
            )),
        };
        if let Some((rule, technique, title)) = change {
            out.push(Alert {
                client: o.client.map(|c| c.to_string()),
                path: Some(obs::truncate(o.path.to_string(), MAX_ALERT_PATH)),
                ..finding(o.ts, rule, Severity::Low, Some(technique), title)
            });
        }
        if let Some(ip) = o.client
            && !ip.is_loopback()
        {
            let net = admin_network(ip);
            if self.sources.first_use(&net, now / 1000) {
                out.push(Alert {
                    client: Some(ip.to_string()),
                    ..finding(
                        o.ts,
                        "admin.new-source",
                        Severity::Medium,
                        Some("T1078"),
                        format!(
                            "the admin API was used by {} from {net}, a network not seen in {} days",
                            o.actor, self.cfg.admin_source_days
                        ),
                    )
                });
            }
        }
        (out, log)
    }
}

// -- admin networks ----------------------------------------------------------

/// Networks remembered at once. An operator team uses a handful.
const MAX_ADMIN_SOURCES: usize = 4096;
/// After the book is first created, how long it learns without alerting —
/// otherwise every network in use on the day this ships is "new".
const SOURCE_LEARN_SECS: i64 = 3_600;

#[derive(Debug, Default, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
struct SourceRecord {
    /// Epoch seconds the book was first written.
    created: i64,
    /// Network → epoch seconds of its last admin request.
    sources: std::collections::BTreeMap<String, i64>,
}

/// The networks the admin API has been used from, shared across the fleet
/// through the store so one member's operator is not a stranger to the next.
pub struct SourceBook {
    state: Mutex<(SourceRecord, bool)>,
    doc: Option<Arc<dyn crate::fleet_store::Document>>,
    ttl_secs: i64,
}

impl SourceBook {
    pub fn new(doc: Option<Arc<dyn crate::fleet_store::Document>>, days: u32) -> Self {
        Self {
            state: Mutex::new((SourceRecord::default(), false)),
            doc,
            ttl_secs: days as i64 * 86_400,
        }
    }

    /// Record a use of `net`. Returns whether it is a first use worth an
    /// alert: unknown, or not seen within the retention, and the book past
    /// its learning hour.
    fn first_use(&self, net: &str, now: i64) -> bool {
        let mut guard = self.state.lock().expect("admin sources lock");
        let (rec, dirty) = &mut *guard;
        if rec.created == 0 {
            rec.created = now;
        }
        let known = rec.sources.get(net).is_some_and(|t| now - t < self.ttl_secs);
        rec.sources.insert(net.to_string(), now);
        *dirty = true;
        !known && now - rec.created >= SOURCE_LEARN_SECS
    }

    /// Merge with the stored copy and write back what this host learned.
    /// Blocking I/O: run it off the async runtime.
    pub fn sync(&self, now: i64) {
        let Some(doc) = &self.doc else { return };
        let stored = match doc.read() {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "could not read the admin source book");
                return;
            }
        };
        let (theirs, expect) = match &stored {
            Some((body, rev)) => (
                serde_json::from_slice::<SourceRecord>(body).unwrap_or_default(),
                crate::fleet_store::Expect::Revision(*rev),
            ),
            None => (SourceRecord::default(), crate::fleet_store::Expect::Absent),
        };
        let merged = {
            let mut guard = self.state.lock().expect("admin sources lock");
            let (rec, dirty) = &mut *guard;
            if theirs.created != 0 && (rec.created == 0 || theirs.created < rec.created) {
                rec.created = theirs.created;
            }
            for (net, t) in &theirs.sources {
                let e = rec.sources.entry(net.clone()).or_insert(*t);
                *e = (*e).max(*t);
            }
            rec.sources.retain(|_, t| now - *t < self.ttl_secs);
            while rec.sources.len() > MAX_ADMIN_SOURCES {
                let oldest = rec
                    .sources
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => rec.sources.remove(&k),
                    None => break,
                };
            }
            if !*dirty && *rec == theirs {
                return;
            }
            *dirty = false;
            rec.clone()
        };
        let body = match serde_json::to_vec(&merged) {
            Ok(b) => b,
            Err(_) => return,
        };
        if let Err(e) = doc.write(&body, expect) {
            // Another member wrote first; merge again next tick.
            self.state.lock().expect("admin sources lock").1 = true;
            tracing::debug!(error = ?e, "admin source book write lost a race; retrying");
        }
    }
}

enum Which {
    Access,
    Control,
}

fn status_text(s: Option<u16>) -> String {
    match s {
        Some(s) => s.to_string(),
        None => "-".into(),
    }
}

// -- the background service ------------------------------------------------

/// Drains the queue, analyses, and publishes.
pub struct Engine {
    rx: Mutex<Option<mpsc::Receiver<Observation>>>,
    cfg: SiemConfig,
    ring: Arc<AlertRing>,
    stats: Arc<SiemStats>,
    /// `None` when app-obs is not configured. Alerts still reach `/security`.
    obs: Option<LogSink>,
    lb_deployment: Arc<str>,
    bots: Option<Arc<BotState>>,
    sources: Arc<SourceBook>,
}

#[async_trait]
impl BackgroundService for Engine {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(mut rx) = self.rx.lock().expect("siem receiver lock").take() else {
            tracing::error!("siem engine started twice");
            return;
        };
        let mut analyzer =
            Analyzer::with_state(self.cfg.clone(), self.bots.clone(), self.sources.clone());
        // robots.txt and Web Bot Auth key directories, fetched on demand.
        if let Some(b) = &self.bots
            && (self.cfg.robots || self.cfg.web_bot_auth)
        {
            tokio::spawn(b.lookups.clone().run());
        }
        // The one outbound dependency, and an optional one: without it every
        // claim is reported as `claimed` rather than verified or spoofed.
        if let Some(b) = &self.bots
            && self.cfg.bot_ranges
        {
            tokio::spawn(crate::bots::refresh(
                b.ranges.clone(),
                Duration::from_secs(self.cfg.bot_refresh),
            ));
        }
        // Releases per-client state on an LB that has gone quiet, so an idle
        // process does not hold the last burst forever.
        let mut prune = tokio::time::interval(Duration::from_secs(
            (self.cfg.window as u64 / 2).max(5),
        ));
        prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut warned_dropped = false;

        tracing::info!(
            window_secs = self.cfg.window,
            max_clients = self.cfg.max_clients,
            scan_query = self.cfg.scan_query,
            "security monitoring active",
        );

        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = prune.tick() => {
                    let now = obs::now_millis();
                    analyzer.windows.prune(now);
                    analyzer.aggregates.prune(now);
                    let sources = self.sources.clone();
                    tokio::task::spawn_blocking(move || sources.sync(now / 1000));
                    if self.cfg.ship
                        && let Some(sink) = &self.obs
                    {
                        for update in self.ring.due_updates(now) {
                            sink.send(alert_record(&update, &self.lb_deployment));
                        }
                    }
                    if let Some(b) = &self.bots {
                        b.board.prune(now);
                    }
                    self.stats
                        .tracked_clients
                        .store(analyzer.windows.clients.len() as u64, Ordering::Relaxed);
                    self.stats
                        .clients_at_capacity
                        .store(analyzer.windows.at_capacity, Ordering::Relaxed);

                    // A SIEM that has silently stopped seeing traffic looks
                    // exactly like a quiet network, so say so once.
                    if !warned_dropped && self.stats.dropped.load(Ordering::Relaxed) > 0 {
                        warned_dropped = true;
                        tracing::warn!(
                            "the security queue is dropping observations, so detection is \
                             now sampling rather than complete; raise \
                             APP_LB_SIEM_QUEUE_CAPACITY",
                        );
                    }
                }
                got = rx.recv() => {
                    let Some(o) = got else { break };
                    let now = obs::now_millis();
                    self.stats.analyzed.fetch_add(1, Ordering::Relaxed);
                    for alert in analyzer.analyze(o, now) {
                        // `raise` must run unconditionally — it is what puts the
                        // alert in the ring `GET /security` serves. Only the
                        // shipping is optional; folding these into one `&&`
                        // chain would empty the dashboard whenever
                        // `APP_LB_SIEM_SHIP=0`.
                        if let Some(raised) = self.ring.raise(alert, now)
                            && self.cfg.ship
                            && let Some(sink) = &self.obs
                        {
                            sink.send(alert_record(&raised, &self.lb_deployment));
                        }
                    }
                }
            }
        }
    }
}

// -- wiring ----------------------------------------------------------------

/// The pieces `main` wires up. Mirrors [`crate::obs::Obs`].
pub struct Siem {
    /// Cloned into the proxy, the admin API and the sign-in gate.
    pub sink: SecuritySink,
    /// Shared with the admin API for `GET /security`.
    pub ring: Arc<AlertRing>,
    /// Registered as a pingora background service.
    pub engine: Engine,
    /// Read by `/metrics`.
    pub stats: Arc<SiemStats>,
}

/// Build the pipeline, unless `APP_LB_SIEM=0`.
///
/// Allocates a channel and nothing else — `main` calls this before
/// `run_forever`, which may fork to daemonize, so nothing here may own a thread
/// or a connection.
///
/// `obs` is the *events* sink, used only to ship alerts; the SIEM is fully
/// functional without it.
pub fn from_env(
    obs_sink: Option<LogSink>,
    lb_deployment: Arc<str>,
    sources: Option<Arc<dyn crate::fleet_store::Document>>,
) -> Option<Siem> {
    if !obs::env_flag("APP_LB_SIEM", true) {
        return None;
    }
    let cfg = SiemConfig::from_env();
    let stats = Arc::new(SiemStats::default());
    let bots = cfg.bots.then(|| Arc::new(BotState::new(&cfg)));
    let mut ring = AlertRing::new(&cfg, stats.clone());
    ring.bots = bots.clone();
    ring.host = obs::host_name().unwrap_or_default();
    let ring = Arc::new(ring);
    let (tx, rx) = mpsc::channel(cfg.queue_capacity.max(1));
    let sources = Arc::new(SourceBook::new(sources, cfg.admin_source_days));

    Some(Siem {
        sink: SecuritySink {
            tx,
            stats: stats.clone(),
            scan_query: cfg.scan_query,
            admin_seen: Default::default(),
        },
        ring: ring.clone(),
        engine: Engine {
            rx: Mutex::new(Some(rx)),
            cfg,
            ring,
            stats: stats.clone(),
            obs: obs_sink,
            lb_deployment,
            bots,
            sources,
        },
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration as StdDuration;

    fn cfg() -> SiemConfig {
        SiemConfig {
            queue_capacity: 64,
            alert_capacity: 16,
            window: 60,
            max_clients: 8,
            auth_threshold: 5,
            scan_threshold: 10,
            rate_threshold: 100,
            suppress: 300,
            max_alerts_per_min: 1000,
            scan_query: true,
            ship: true,
            bots: true,
            bot_ranges: false,
            bot_refresh: 86_400,
            bot_window: 3_600,
            disabled: Vec::new(),
            max_tracked: 64,
            stuffing_failures: 20,
            stuffing_sources: 5,
            targeted_sources: 3,
            takeover_failures: 3,
            surge_min_requests: 20,
            surge_ratio: 0.25,
            surge_factor: 3.0,
            distributed_scan_sources: 5,
            agent_burst_per_min: 1_000,
            headless_threshold: 5,
            max_headers: 100,
            max_header_bytes: 32_768,
            robots: true,
            web_bot_auth: true,
            admin_source_days: 7,
        }
    }

    fn access(path: &str, status: Option<u16>, client: &str) -> AccessObs {
        AccessObs {
            ts: 1_700_000_000_000,
            client: client.parse().ok(),
            deployment: Some(Box::from("demo")),
            method: Box::from("GET"),
            path: Box::from(path),
            host: Some(Box::from("demo.local")),
            scan_query: None,
            user_agent: None,
            status,
            duration_nanos: 1_400_000,
            bytes: 254,
            headers: HeaderFacts {
                accept_language: true,
                count: 6,
                bytes: 300,
                ..HeaderFacts::default()
            },
            signed: None,
            hop: false,
            group_denial: None,
        }
    }

    #[test]
    fn a_security_group_denial_is_reported() {
        let mut a = Analyzer::new(cfg());
        let mut o = access("/", Some(403), "198.51.100.7");
        o.group_denial = Some(Box::new(GroupDenial {
            namespace: "sam".into(),
            group: "office".into(),
            enforced: true,
        }));
        let alerts = a.analyze(Observation::Access(Box::new(o)), 1_700_000_000_000);
        let hit = alerts.iter().find(|x| x.rule == "access.ip-not-allowed").expect("raised");
        assert_eq!(hit.client.as_deref(), Some("198.51.100.7"));
        assert!(hit.title.contains("\"office\""), "{}", hit.title);
        let mut o = access("/", Some(200), "198.51.100.7");
        o.group_denial = Some(Box::new(GroupDenial {
            namespace: "sam".into(),
            group: "trial".into(),
            enforced: false,
        }));
        let alerts = a.analyze(Observation::Access(Box::new(o)), 1_700_000_000_000);
        let hit = alerts.iter().find(|x| x.rule == "access.ip-not-allowed").expect("raised");
        assert!(hit.title.contains("monitor mode"), "{}", hit.title);
        let r = respond(hit);
        assert!(r.actions.iter().any(|x| x.kind == "block-client"));
    }

    fn auth(client: &str, action: AuthAction) -> AuthObs {
        AuthObs {
            ts: 1_700_000_000_000,
            client: client.parse().ok(),
            deployment: None,
            path: Box::from("/metrics"),
            action,
            scheme: AuthScheme::Basic,
            subject: None,
        }
    }

    /// The invariant the whole module is built around, mirroring obs.rs.
    #[tokio::test]
    async fn a_full_queue_drops_instead_of_blocking() {
        let stats = Arc::new(SiemStats::default());
        let (tx, _rx) = mpsc::channel(1);
        let sink = SecuritySink {
            tx,
            stats: stats.clone(),
            scan_query: false,
            admin_seen: Default::default(),
        };
        for _ in 0..2 {
            sink.observe_auth(auth("1.2.3.4", AuthAction::AdminRejected));
        }
        let s = stats.snapshot();
        assert_eq!((s.observed, s.dropped), (1, 1));
    }

    /// The most important test here: the query string is matched and never kept.
    #[test]
    fn the_query_string_never_reaches_a_field_an_alert_or_a_record() {
        let mut a = Analyzer::new(cfg());
        let mut o = access("/items", Some(200), "203.0.113.9");
        o.scan_query = Some(Box::from("code=SUPERSECRET&id=1' or '1'='1"));

        let alerts = a.analyze(Observation::Access(Box::new(o)), 1_700_000_000_000);
        let alert = alerts
            .iter()
            .find(|x| x.rule == "web.sqli")
            .expect("sqli must be detected in a parameter value");

        // It names where, not what.
        assert!(
            alert.title.contains("query parameter \"id\""),
            "alert should name the parameter: {}",
            alert.title
        );

        let as_alert = serde_json::to_string(alert).unwrap();
        let as_record = serde_json::to_string(&alert_record(alert, "_lb")).unwrap();
        for rendered in [&as_alert, &as_record] {
            assert!(
                !rendered.contains("SUPERSECRET"),
                "a credential from the query reached the log store: {rendered}"
            );
            assert!(
                !rendered.contains("'1'='1"),
                "a parameter *value* reached the log store: {rendered}"
            );
        }
    }

    #[test]
    fn an_access_log_parses_into_the_ecs_field_names_app_obs_expects() {
        let a = Analyzer::new(cfg());
        let mut log = SiemLog::new("GET /x 200", 1, ORIGIN);
        log.add_tag("access");
        log.add_field(fd::SOURCE_IP, SiemField::IP(SiemIp::V4(0x0100_0001)));
        log.add_field(fd::URL_PATH, SiemField::Text("/a/b.php".into()));
        log.add_field(fd::HTTP_RESPONSE_STATUS_CODE, SiemField::U64(404));
        let log = a.normalize(log, Which::Access);

        // Assert against the dictionary constants, so a u-siem bump that renames
        // one fails here instead of silently reshaping every stored log.
        assert_eq!(log.field(fd::EVENT_CATEGORY).is_some(), true);
        assert!(matches!(
            log.field(fd::EVENT_OUTCOME),
            Some(SiemField::Text(o)) if o == "failure"
        ));
        assert!(matches!(
            log.field(F_EXTENSION),
            Some(SiemField::Text(e)) if e == "php"
        ));
        assert_eq!(log.product(), ORIGIN);
        // Never set, by construction.
        assert!(log.field(fd::URL_QUERY).is_none());
    }

    /// `SiemIp::is_local` returns false for 127.0.0.1, and the admin listener
    /// binds loopback by default — so without the override every control-plane
    /// alert would claim an external attacker.
    #[test]
    fn loopback_is_internal_even_though_the_crate_says_otherwise() {
        assert!(
            !SiemIp::V4(u32::from(std::net::Ipv4Addr::LOCALHOST)).is_local(),
            "upstream behaviour changed; the override in `is_internal` may be redundant now",
        );
        for ip in ["127.0.0.1", "::1", "10.1.2.3", "192.168.0.9"] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(is_internal(&siem_ip(parsed)), "{ip} must be internal");
        }
        for ip in ["203.0.113.9", "2001:db8::1"] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(!is_internal(&siem_ip(parsed)), "{ip} must be external");
        }
    }

    /// The envelope is constant or already on the alert; repeating it on every
    /// record is storage app-obs keeps forever for no query.
    #[test]
    fn the_ecs_block_carries_the_event_and_not_the_envelope() {
        let mut a = Analyzer::new(cfg());
        let alerts = a.analyze(
            Observation::Access(Box::new(access("/wp-login.php", Some(404), "203.0.113.9"))),
            1_700_000_000_000,
        );
        let ecs = alerts[0].ecs.as_ref().expect("an alert carries its event");
        let obj = ecs.as_object().unwrap();
        for gone in ["message", "product", "vendor", "origin", "event.received"] {
            assert!(!obj.contains_key(gone), "{gone} is envelope, not event");
        }
        for kept in [fd::SOURCE_IP, fd::URL_PATH, fd::HTTP_RESPONSE_STATUS_CODE] {
            assert!(obj.contains_key(kept), "{kept} is the event itself");
        }
    }

    #[test]
    fn the_wrong_parser_hands_the_log_back_intact() {
        let a = Analyzer::new(cfg());
        let mut log = SiemLog::new("something", 1, ORIGIN);
        log.add_tag("auth-failure");
        match a.access_parser.parse_log(log, &a.datasets) {
            Err(LogParsingError::NoValidParser(back)) => {
                assert_eq!(back.message(), "something");
            }
            _ => panic!("access parser must decline an auth-failure log"),
        }
    }

    #[test]
    fn brute_force_fires_at_the_threshold_and_not_before() {
        let c = cfg();
        let mut a = Analyzer::new(c.clone());
        let now = 1_700_000_000_000;
        for _ in 0..c.auth_threshold - 1 {
            let out = a.analyze(
                Observation::Auth(Box::new(auth("198.51.100.7", AuthAction::AdminRejected))),
                now,
            );
            assert!(out.is_empty(), "must not alert below the threshold");
        }
        let out = a.analyze(
            Observation::Auth(Box::new(auth("198.51.100.7", AuthAction::AdminRejected))),
            now,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rule, "auth.brute-force");
    }

    #[test]
    fn a_window_that_has_slid_past_forgets() {
        let c = cfg();
        let mut a = Analyzer::new(c.clone());
        let now = 1_700_000_000_000;
        for _ in 0..c.auth_threshold - 1 {
            a.analyze(
                Observation::Auth(Box::new(auth("198.51.100.8", AuthAction::AdminRejected))),
                now,
            );
        }
        // Past the whole window, so every bucket is stale.
        let later = now + (c.window + 1) * 1000;
        for _ in 0..c.auth_threshold - 1 {
            let out = a.analyze(
                Observation::Auth(Box::new(auth("198.51.100.8", AuthAction::AdminRejected))),
                later,
            );
            assert!(out.is_empty(), "attempts from a lapsed window must not count");
        }
    }

    /// The highest-value line in the detector: a /64 is one attacker.
    #[test]
    fn an_ipv6_attacker_cannot_rotate_within_a_64_to_escape() {
        let c = cfg();
        let mut a = Analyzer::new(c.clone());
        let now = 1_700_000_000_000;
        let mut fired = None;
        for i in 0..c.auth_threshold {
            let addr = format!("2001:db8:1:2::{:x}", i + 1);
            let out = a.analyze(
                Observation::Auth(Box::new(auth(&addr, AuthAction::AdminRejected))),
                now,
            );
            if let Some(alert) = out.into_iter().next() {
                fired = Some(alert);
            }
        }
        assert!(
            fired.is_some(),
            "rotating the low 64 bits must not reset the counter"
        );
    }

    /// The bound that keeps this from being the vulnerability.
    #[test]
    fn the_client_table_is_capped_and_prefers_dropping_new_over_evicting_live() {
        let c = cfg();
        let mut w = Windows::new(c.window, c.max_clients);
        let now = 1_700_000_000_000;

        // A source with live, in-window activity.
        let live = ClientKey::of("203.0.113.1".parse().unwrap());
        w.entry(live, now).unwrap().requests.record(now, c.window);

        // Flood with fresh sources, all inside the window.
        for i in 0..1000u32 {
            let ip: IpAddr = format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256)
                .parse()
                .unwrap();
            w.entry(ClientKey::of(ip), now);
        }

        assert!(
            w.clients.len() <= c.max_clients,
            "the table must stay bounded, got {}",
            w.clients.len()
        );
        assert!(w.at_capacity, "saturation must be reported");
        assert!(
            w.clients.contains_key(&live),
            "a live entry must not be evicted to make room for a flood",
        );
    }

    #[test]
    fn a_scanner_produces_one_alert_not_ten_thousand() {
        let stats = Arc::new(SiemStats::default());
        let ring = AlertRing::new(&cfg(), stats.clone());
        let now = 1_700_000_000_000;
        let mut shipped = 0;
        for _ in 0..5000 {
            let a = Alert {
                id: 0,
                identity: Identity::default(),
                ts: now,
                last_ts: now,
                rule: "traffic.scanner",
                severity: Severity::Medium,
                title: "probing".into(),
                client: Some("203.0.113.9".into()),
                deployment: Some("demo".into()),
                path: None,
                technique: Some("T1595"),
                count: 1,
                ecs: None,
                bot: None,
            };
            if ring.raise(a, now).is_some() {
                shipped += 1;
            }
        }
        assert_eq!(shipped, 1, "only the first occurrence ships to app-obs");
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.recent(10)[0].count, 5000);
        assert_eq!(stats.snapshot().suppressed, 4999);
    }

    /// A finding keeps one fleet-wide id across its snapshots, its `seq`
    /// climbs as repeats fold in, and the climbing count re-ships at most once
    /// per [`SHIP_EVERY_MS`] — including after the folds stop.
    #[test]
    fn a_folding_finding_reships_its_count_under_one_event_id() {
        let mut ring = AlertRing::new(&cfg(), Arc::new(SiemStats::default()));
        ring.host = "us5".into();
        let now = 1_700_000_000_000;
        let alert = |client: &str| Alert {
            id: 0,
            identity: Identity::default(),
            ts: now,
            last_ts: now,
            rule: "traffic.scanner",
            severity: Severity::Medium,
            title: "probing".into(),
            client: Some(client.into()),
            deployment: Some("demo".into()),
            path: None,
            technique: Some("T1595"),
            count: 1,
            ecs: None,
            bot: None,
        };
        let first = ring.raise(alert("203.0.113.9"), now).unwrap();
        assert_eq!(first.identity.event_id.len(), 16);
        assert_eq!(first.identity.seq, 1);
        let other = ring.raise(alert("203.0.113.10"), now).unwrap();
        assert_ne!(first.identity.event_id, other.identity.event_id);

        let record = alert_record(&first, "_lb");
        let f = record.fields.as_ref().unwrap();
        assert_eq!(f["event_id"], first.identity.event_id.as_str());
        assert_eq!(f["seq"], 1);
        assert_eq!(f["attributed"], true);

        // Nothing to re-ship until a repeat folds in.
        assert!(ring.due_updates(now + SHIP_EVERY_MS).is_empty());
        for i in 1..=4 {
            assert!(ring.raise(alert("203.0.113.9"), now + i).is_none());
        }
        assert!(
            ring.due_updates(now + 1_000).is_empty(),
            "not before the interval"
        );
        let due = ring.due_updates(now + SHIP_EVERY_MS);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].identity.event_id, first.identity.event_id);
        assert_eq!((due[0].identity.seq, due[0].count), (5, 5));
        let update = alert_record(&due[0], "_lb");
        assert_eq!(update.ts, now + 4, "a snapshot is stamped with its latest occurrence");
        assert!(
            ring.due_updates(now + 10 * SHIP_EVERY_MS).is_empty(),
            "shipped once, and quiet since"
        );
    }

    /// `APP_LB_SIEM_SHIP=0` must stop records reaching app-obs and nothing else.
    /// Collapsing the ship check into the same condition as `raise` would empty
    /// `GET /security`, which is a silent way to lose the whole feature.
    #[test]
    fn not_shipping_still_records_the_alert_locally() {
        let mut c = cfg();
        c.ship = false;
        let stats = Arc::new(SiemStats::default());
        let ring = AlertRing::new(&c, stats.clone());
        let now = 1_700_000_000_000;

        // What the engine loop does: raise first, ship second.
        let raised = ring.raise(
            Alert {
                id: 0,
                identity: Identity::default(),
                ts: now,
                last_ts: now,
                rule: "auth.brute-force",
                severity: Severity::High,
                title: "x".into(),
                client: Some("203.0.113.9".into()),
                deployment: None,
                path: None,
                technique: None,
                count: 1,
                ecs: None,
                bot: None,
            },
            now,
        );
        assert!(raised.is_some(), "a new alert is always raised");
        assert_eq!(ring.len(), 1, "and is held for GET /security regardless of shipping");
        assert_eq!(stats.snapshot().raised, 1);
    }

    #[test]
    fn the_ring_never_exceeds_its_capacity() {
        let c = cfg();
        let stats = Arc::new(SiemStats::default());
        let ring = AlertRing::new(&c, stats);
        let now = 1_700_000_000_000;
        for i in 0..c.alert_capacity * 3 {
            ring.raise(
                Alert {
                    id: 0,
                    identity: Identity::default(),
                    ts: now,
                    last_ts: now,
                    rule: "web.sqli",
                    // A distinct key each time, so nothing folds.
                    client: Some(format!("203.0.113.{}", i % 250)),
                    severity: Severity::High,
                    title: "x".into(),
                    deployment: Some(format!("d{i}")),
                    path: None,
                    technique: None,
                    count: 1,
                    ecs: None,
                    bot: None,
                },
                now,
            );
        }
        assert_eq!(ring.len(), c.alert_capacity);
    }

    /// app-lb serves these itself; matching them would make the feature unusable.
    #[test]
    fn app_lbs_own_paths_are_not_attacks() {
        let s = Signatures::new();
        for path in [
            "/.well-known/acme-challenge/tok3n-with-.-dots",
            "/.well-known/openid-configuration",
        ] {
            assert!(
                s.scan(path, None).is_none(),
                "{path} must not be reported as an attack"
            );
        }
    }

    #[test]
    fn ordinary_traffic_raises_nothing() {
        let s = Signatures::new();
        for path in [
            "/",
            "/health",
            "/api/v1/users",
            "/static/app.1f2e3d.js",
            "/assets/logo.svg",
            "/images/photo.jpeg",
            "/docs/getting-started",
            "/v2/items/42",
            "/favicon.ico",
        ] {
            assert!(s.scan(path, None).is_none(), "{path} must be clean");
        }
        // A benign query, including a base64 value with padding.
        assert!(
            s.scan("/api/v1/users", Some("limit=50&cursor=YWJjZGVm==")).is_none(),
            "an ordinary query must be clean"
        );
    }

    #[test]
    fn the_signatures_catch_what_they_are_for() {
        let s = Signatures::new();
        for (path, rule) in [
            ("/files/../../etc/passwd", "web.traversal"),
            ("/wp-login.php", "web.secret-probe"),
            ("/.env", "web.secret-probe"),
            ("/search/<script>alert(1)</script>", "web.xss"),
        ] {
            let hit = s.scan(path, None);
            assert_eq!(
                hit.map(|(sig, _)| sig.rule),
                Some(rule),
                "{path} should match {rule}"
            );
        }
    }

    #[test]
    fn an_alert_becomes_a_record_app_obs_can_store() {
        let a = Alert {
            id: 7,
            identity: Identity::default(),
            ts: 1_700_000_000_000,
            last_ts: 1_700_000_000_000,
            rule: "auth.brute-force",
            severity: Severity::High,
            title: "1.2.3.4 is failing authentication repeatedly".into(),
            client: Some("1.2.3.4".into()),
            // Admin-plane: no deployment of its own.
            deployment: None,
            path: Some("/metrics".into()),
            technique: Some("T1110"),
            count: 9,
            ecs: None,
            bot: None,
        };
        let r = alert_record(&a, "_lb");
        assert_eq!(r.source, SECURITY_SOURCE);
        assert_eq!(r.level, "error");
        // app-obs rejects a record naming no deployment, taking the whole batch
        // with it, so the fallback is load-bearing.
        assert_eq!(r.deployment, "_lb");
    }

    /// The dashboard switches on these strings.
    #[test]
    fn severity_serializes_as_the_string_the_dashboard_switches_on() {
        for (sev, want) in [
            (Severity::Critical, "\"critical\""),
            (Severity::High, "\"high\""),
            (Severity::Medium, "\"medium\""),
            (Severity::Low, "\"low\""),
            (Severity::Info, "\"info\""),
        ] {
            assert_eq!(serde_json::to_string(&sev).unwrap(), want);
        }
    }

    #[test]
    fn a_ring_counter_slides_without_allocating() {
        let mut c = RingCounter::default();
        let now = 1_700_000_000_000;
        for i in 0..5 {
            c.record(now + i * 100, 60);
        }
        assert_eq!(c.total(), 5);
        // A full window later, everything has aged out.
        c.advance(now + 61_000, 60);
        assert_eq!(c.total(), 0);
    }

    #[test]
    fn the_path_sketch_separates_a_wordlist_from_a_retry_loop() {
        let mut retry = 0u64;
        for _ in 0..500 {
            retry |= sketch_bit("/missing");
        }
        assert_eq!(retry.count_ones(), 1, "one path lights one bit");

        let mut walk = 0u64;
        for i in 0..500 {
            walk |= sketch_bit(&format!("/admin{i}"));
        }
        assert!(
            walk.count_ones() >= 8,
            "a wordlist must light many bits, got {}",
            walk.count_ones()
        );
    }

    #[test]
    fn a_scheme_is_read_without_decoding_the_credential() {
        assert_eq!(AuthScheme::of(Some("Basic aGk6dGhlcmU=")), AuthScheme::Basic);
        assert_eq!(AuthScheme::of(Some("bearer applb_x")), AuthScheme::Bearer);
        assert_eq!(AuthScheme::of(Some("weird")), AuthScheme::None);
        assert_eq!(AuthScheme::of(None), AuthScheme::None);
    }

    #[test]
    fn an_unparseable_peer_is_excluded_rather_than_given_a_key() {
        let stats = Arc::new(SiemStats::default());
        let (tx, mut rx) = mpsc::channel(4);
        let sink = SecuritySink {
            tx,
            stats,
            scan_query: false,
            admin_seen: Default::default(),
        };
        sink.observe_access(
            &Access {
                deployment: Some("demo"),
                backend: None,
                method: "GET",
                path: "/",
                host: None,
                status: Some(200),
                duration: StdDuration::from_millis(1),
                bytes: 0,
                // A unix-socket peer stringifies to a path.
                client: Some("/var/run/app.sock".into()),
                error: None,
            },
            None,
            &http::HeaderMap::new(),
            false,
            None,
        );
        match rx.try_recv() {
            Ok(Observation::Access(a)) => assert!(a.client.is_none()),
            _ => panic!("expected an access observation"),
        }
    }

    #[test]
    fn scanning_the_query_is_off_when_configured_off() {
        let stats = Arc::new(SiemStats::default());
        let (tx, mut rx) = mpsc::channel(4);
        let sink = SecuritySink {
            tx,
            stats,
            scan_query: false,
            admin_seen: Default::default(),
        };
        sink.observe_access(
            &Access {
                deployment: Some("demo"),
                backend: None,
                method: "GET",
                path: "/",
                host: None,
                status: Some(200),
                duration: StdDuration::from_millis(1),
                bytes: 0,
                client: Some("1.2.3.4".into()),
                error: None,
            },
            Some("id=1' or '1'='1"),
            &http::HeaderMap::new(),
            false,
            None,
        );
        match rx.try_recv() {
            Ok(Observation::Access(a)) => assert!(
                a.scan_query.is_none(),
                "the query must not be captured when scanning is off"
            ),
            _ => panic!("expected an access observation"),
        }
    }

    // -- automated traffic -------------------------------------------------

    mod bots {
        use super::*;
        use crate::guard::IpPrefix;

        const GPTBOT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)";
        const GPTBOT_RANGES: &str = "https://openai.com/gptbot.json";

        fn from(ua: &str, client: &str) -> Observation {
            let mut a = access("/docs", Some(200), client);
            a.user_agent = Some(Box::from(ua));
            Observation::Access(Box::new(a))
        }

        fn rules(alerts: &[Alert]) -> Vec<&'static str> {
            alerts.iter().map(|a| a.rule).collect()
        }

        #[test]
        fn a_browser_raises_nothing_and_is_not_counted() {
            let mut an = Analyzer::new(cfg());
            let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15";
            assert!(an.analyze(from(ua, "198.51.100.7"), 1_000).is_empty());
            assert!(an.bots.as_ref().unwrap().view(1_000).rows.is_empty());
        }

        #[test]
        fn an_ai_crawler_from_many_addresses_is_one_alert_on_its_deployment() {
            let mut an = Analyzer::new(cfg());
            let ring = AlertRing::new(&cfg(), Arc::new(SiemStats::default()));
            let mut shipped = 0;
            for i in 0..50 {
                for a in an.analyze(from(GPTBOT, &format!("20.171.207.{i}")), 1_000 + i) {
                    assert_eq!(a.rule, "bot.ai-crawler");
                    assert_eq!(a.severity, Severity::Info);
                    assert!(a.client.is_none(), "one crawler is many addresses");
                    let tag = a.bot.unwrap();
                    assert_eq!(
                        (tag.agent, tag.operator, tag.class),
                        ("GPTBot", "OpenAI", BotClass::AiCrawler)
                    );
                    assert_eq!(
                        tag.verification,
                        Verification::Claimed,
                        "ranges never loaded here"
                    );
                    shipped += ring.raise(a, 1_000 + i).is_some() as u32;
                }
            }
            assert_eq!(shipped, 1);
            assert_eq!(ring.recent(10)[0].count, 50);
            let rows = an.bots.as_ref().unwrap().view(2_000).rows;
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].requests, rows[0].total), (50, 50));
            assert!(rows[0].sources > 1);
            let action = rows[0]
                .action
                .as_ref()
                .expect("a row offers the agent block");
            assert_eq!(action.kind, "block-agent");
            assert_eq!(
                action.rule.match_.user_agent_contains.as_deref(),
                Some("GPTBot")
            );
            assert_eq!(action.rule.match_.deployment.as_deref(), Some("demo"));
        }

        #[test]
        fn a_user_triggered_agent_is_its_own_finding() {
            let mut an = Analyzer::new(cfg());
            let ua = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot";
            assert_eq!(
                rules(&an.analyze(from(ua, "23.98.142.180"), 1_000)),
                ["bot.ai-agent"]
            );
        }

        #[test]
        fn a_search_engine_is_counted_but_not_alerted_on() {
            let mut an = Analyzer::new(cfg());
            let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
            assert!(an.analyze(from(ua, "66.249.64.9"), 1_000).is_empty());
            let rows = an.bots.as_ref().unwrap().view(1_000).rows;
            assert_eq!(rows[0].bot.class, BotClass::SearchCrawler);
        }

        #[test]
        fn a_claim_from_outside_the_published_ranges_is_spoofed_and_inside_is_verified() {
            let mut an = Analyzer::new(cfg());
            an.bots.as_ref().unwrap().ranges.install(
                GPTBOT_RANGES,
                vec![IpPrefix::parse("20.171.207.0/24").unwrap()],
                1,
            );
            let inside = an.analyze(from(GPTBOT, "20.171.207.5"), 1_000);
            assert_eq!(rules(&inside), ["bot.ai-crawler"]);
            assert_eq!(inside[0].bot.unwrap().verification, Verification::Verified);

            let outside = an.analyze(from(GPTBOT, "198.51.100.7"), 1_001);
            assert_eq!(
                rules(&outside),
                ["bot.spoofed"],
                "a spoofer is not reported as the crawler"
            );
            assert_eq!(outside[0].client.as_deref(), Some("198.51.100.7"));
            assert_eq!(outside[0].technique, Some("T1036"));
            let ecs = outside[0].ecs.as_ref().unwrap();
            assert_eq!(ecs["heyo.bot.verification"], "spoofed");
            assert_eq!(ecs["user_agent.name"], "GPTBot");

            let rows = an.bots.as_ref().unwrap().view(1_002).rows;
            assert_eq!(rows.len(), 2, "verified and spoofed are separate rows");
            let spoofed = rows
                .iter()
                .find(|r| r.bot.verification == Verification::Spoofed)
                .unwrap();
            assert!(
                spoofed.action.is_none(),
                "blocking the token is not the answer to a spoofer"
            );
        }

        #[test]
        fn the_raw_user_agent_never_reaches_an_alert_or_a_record() {
            let mut an = Analyzer::new(cfg());
            let ua = format!("{GPTBOT} token=hunter2-SECRET");
            let alerts = an.analyze(from(&ua, "20.171.207.5"), 1_000);
            assert!(!alerts.is_empty());
            for a in &alerts {
                let wire = serde_json::to_string(a).unwrap();
                let record = serde_json::to_string(&alert_record(a, "lb")).unwrap();
                assert!(
                    !wire.contains("hunter2") && !record.contains("hunter2"),
                    "{wire}"
                );
            }
        }

        #[test]
        fn bot_sightings_cannot_crowd_an_attack_out_of_the_alert_budget() {
            let mut c = cfg();
            c.max_alerts_per_min = 2;
            let ring = AlertRing::new(&c, Arc::new(SiemStats::default()));
            let mut an = Analyzer::new(c.clone());
            for (i, ua) in ["GPTBot/1.0", "ClaudeBot/1.0", "CCBot/2.0", "Bytespider"]
                .iter()
                .enumerate()
            {
                for a in an.analyze(from(ua, "198.51.100.1"), 1_000 + i as i64) {
                    ring.raise(a, 1_000);
                }
            }
            let attack = an.analyze(
                Observation::Access(Box::new(access(
                    "/../../etc/passwd",
                    Some(404),
                    "203.0.113.9",
                ))),
                1_010,
            );
            assert_eq!(rules(&attack), ["web.traversal"]);
            assert!(
                ring.raise(attack[0].clone(), 1_010).is_some(),
                "the attack still gets an alert"
            );
        }

        #[test]
        fn the_traffic_table_is_bounded() {
            let board = BotBoard::new(3_600);
            for i in 0..MAX_BOT_ROWS {
                let key = BotKey {
                    deployment: Some(format!("d{i}").into()),
                    agent: 0,
                    verification: Verification::Claimed,
                };
                board.record(key, None, 1_000);
            }
            let extra = BotKey {
                deployment: Some("one-too-many".into()),
                agent: 0,
                verification: Verification::Claimed,
            };
            board.record(extra, None, 1_000);
            let (rows, at_capacity) = board.rows(1_000);
            assert_eq!(rows.len(), MAX_BOT_ROWS);
            assert!(at_capacity);
            board.prune(1_000 + 3_600_000);
            assert!(board.rows(1_000 + 3_600_000).0.is_empty());
        }

        #[test]
        fn off_means_off() {
            let mut c = cfg();
            c.bots = false;
            let mut an = Analyzer::new(c);
            assert!(an.analyze(from(GPTBOT, "20.171.207.5"), 1_000).is_empty());
        }
    }

    // -- response actions --------------------------------------------------

    mod response {
        use super::*;

        /// Every rule the analyzer can raise, so a new detection cannot ship
        /// without an answer to "and now what?".
        const EVERY_RULE: &[&str] = &[
            "web.traversal",
            "web.sqli",
            "web.xss",
            "web.rce",
            "web.secret-probe",
            "traffic.scanner",
            "traffic.rate-spike",
            "auth.signin-state",
            "auth.enumeration",
            "auth.spray",
            "auth.scope-denied",
            "auth.brute-force",
            "bot.spoofed",
            "bot.ai-crawler",
            "bot.ai-agent",
            "web.ssrf",
            "web.ssti",
            "web.nosqli",
            "web.cmdi",
            "web.xxe",
            "web.method-abuse",
            "web.header-override",
            "web.oversized-headers",
            "web.forwarded-spoof",
            "auth.distributed-stuffing",
            "auth.targeted-account",
            "auth.success-after-failures",
            "traffic.error-surge",
            "traffic.distributed-scan",
            "bot.scanner",
            "bot.headless",
            "bot.signature-invalid",
            "bot.ai-agent-burst",
            "bot.robots-violation",
            "agent.mcp-probe",
            "admin.token-minted",
            "admin.rule-changed",
            "admin.plugin-changed",
            "admin.new-source",
            "access.ip-not-allowed",
        ];

        fn alert(rule: &'static str, client: Option<&str>, path: Option<&str>) -> Alert {
            Alert {
                id: 7,
                identity: Identity::default(),
                ts: 1_700_000_000_000,
                last_ts: 1_700_000_000_000,
                rule,
                severity: Severity::High,
                title: "something happened".into(),
                client: client.map(str::to_string),
                deployment: Some("demo".into()),
                path: path.map(str::to_string),
                technique: None,
                count: 1,
                ecs: None,
                bot: rule.starts_with("bot.").then(|| {
                    BotTag::of(
                        crate::bots::agent("GPTBot").unwrap(),
                        Verification::Verified,
                    )
                }),
            }
        }

        /// An agent block is offered for a sighting, and it refuses exactly the
        /// agent on exactly that deployment.
        #[test]
        fn an_ai_crawler_finding_offers_a_block_that_stops_that_crawler_there() {
            let r = respond(&alert("bot.ai-crawler", None, None));
            let action = r
                .actions
                .iter()
                .find(|a| a.kind == "block-agent")
                .unwrap_or_else(|| panic!("no block-agent action: {r:?}"));
            let g = crate::guard::Guard::new("", true);
            g.insert(action.rule.clone(), 1_000).unwrap();
            let facts = |ua, deployment| crate::guard::RequestFacts {
                client: "20.171.207.5".parse().ok(),
                host: Some("demo.local"),
                path: "/",
                method: "GET",
                deployment: Some(deployment),
                user_agent: Some(ua),
            };
            let gptbot = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)";
            assert!(matches!(
                g.decide(&facts(gptbot, "demo"), 1_001),
                crate::guard::Decision::Block(_)
            ));
            assert!(matches!(
                g.decide(&facts(gptbot, "other"), 1_001),
                crate::guard::Decision::Pass
            ));
            assert!(matches!(
                g.decide(&facts("Mozilla/5.0 Safari/605", "demo"), 1_001),
                crate::guard::Decision::Pass
            ));
            let agent = respond(&alert("bot.ai-agent", None, None));
            assert!(
                agent.caveat.is_some_and(|c| c.contains("person")),
                "{agent:?}"
            );
        }

        /// The load-bearing one. A button that posts a body the server refuses
        /// is worse than no button: it is discovered mid-incident, by someone
        /// who believed they had just blocked an attacker.
        #[test]
        fn every_suggested_rule_is_one_the_guard_accepts() {
            let g = crate::guard::Guard::new("", true);
            for rule in EVERY_RULE {
                let a = alert(rule, Some("203.0.113.9"), Some("/wp-login.php"));
                let r = respond(&a);
                for action in &r.actions {
                    g.insert(action.rule.clone(), 1_000).unwrap_or_else(|e| {
                        panic!("{rule} suggested a rule the guard refuses: {e}")
                    });
                }
            }
        }

        #[test]
        fn every_rule_has_something_to_say_including_one_that_does_not_exist_yet() {
            for rule in EVERY_RULE.iter().chain(std::iter::once(&"future.rule")) {
                let r = respond(&alert(rule, Some("203.0.113.9"), None));
                assert!(!r.investigate.is_empty(), "{rule} has no runbook");
            }
        }

        /// A block that never lifts is the failure this design expects: it
        /// outlives the attack and breaks somebody months later. Only the
        /// exemption is permanent, and deliberately.
        #[test]
        fn every_suggested_block_expires_and_only_the_exemption_does_not() {
            for rule in EVERY_RULE {
                for action in respond(&alert(rule, Some("203.0.113.9"), Some("/.env"))).actions {
                    let permanent = action.rule.expires_in_secs.is_none();
                    assert_eq!(
                        permanent,
                        action.kind == "exempt-client",
                        "{rule}/{} has the wrong lifetime",
                        action.kind
                    );
                }
            }
        }

        /// Blocking `/search` because a payload arrived in `?q=` takes a working
        /// feature offline to stop one probe. The path block is offered only
        /// when the path is itself what tripped the signature.
        #[test]
        fn a_path_block_is_offered_for_a_probe_path_and_not_for_an_ordinary_one() {
            let probe = respond(&alert("web.secret-probe", Some("203.0.113.9"), Some("/.env")));
            assert!(probe.actions.iter().any(|a| a.kind == "block-path"), "{probe:?}");

            let query_hit = respond(&alert("web.sqli", Some("203.0.113.9"), Some("/search")));
            assert!(
                !query_hit.actions.iter().any(|a| a.kind == "block-path"),
                "an ordinary endpoint must not be offered up for blocking: {query_hit:?}"
            );
            // The client block is still there — there is always something to do.
            assert!(query_hit.actions.iter().any(|a| a.kind == "block-client"));
        }

        /// The guard is not consulted on the admin listener, so an admin-plane
        /// brute force cannot be stopped from here. Saying so beats a button
        /// that looks like it worked.
        #[test]
        fn an_auth_finding_admits_that_a_rule_will_not_cover_the_admin_plane() {
            let r = respond(&alert("auth.brute-force", Some("198.51.100.7"), None));
            let caveat = r.caveat.expect("auth findings carry the admin-plane caveat");
            assert!(caveat.contains("admin"), "{caveat}");
        }

        /// Anything that is not an address app-lb parsed itself would be
        /// refused by the guard, so it is never offered as a rule.
        #[test]
        fn an_unattributed_finding_offers_no_client_rule() {
            for client in [None, Some("not-an-address")] {
                let r = respond(&alert("web.sqli", client, Some("/x")));
                assert!(
                    !r.actions.iter().any(|a| a.kind.contains("client")),
                    "{client:?} must not become a rule: {r:?}"
                );
                assert!(!r.investigate.is_empty(), "there is still advice");
            }
        }

        /// Serialized onto `/security`, so the console can post it back
        /// verbatim. A field renamed here silently breaks the buttons.
        #[test]
        fn a_suggested_rule_serializes_as_the_post_body_the_api_takes() {
            let r = respond(&alert("auth.brute-force", Some("203.0.113.9"), None));
            let body = serde_json::to_value(&r.actions[0].rule).unwrap();
            assert_eq!(body["action"], "block");
            assert_eq!(body["match"]["client"], "203.0.113.9");
            assert_eq!(body["expires_in_secs"], 3600);
            // And it round-trips back into the type the handler deserializes.
            let parsed: crate::guard::RuleSpec = serde_json::from_value(body).unwrap();
            crate::guard::Guard::new("", true).insert(parsed, 1_000).unwrap();
        }
    }

    // -- broader detection -------------------------------------------------

    mod detection {
        use super::*;

        fn rules(alerts: &[Alert]) -> Vec<&'static str> {
            alerts.iter().map(|a| a.rule).collect()
        }

        fn query(path: &str, q: &str) -> Observation {
            let mut a = access(path, Some(200), "198.51.100.7");
            a.scan_query = Some(Box::from(q));
            Observation::Access(Box::new(a))
        }

        fn first_rule(an: &mut Analyzer, o: Observation) -> Option<&'static str> {
            an.analyze(o, 1_000).into_iter().map(|a| a.rule).next()
        }

        #[test]
        fn the_new_signatures_catch_what_they_are_for() {
            let mut an = Analyzer::new(cfg());
            let cases = [
                ("url=http://169.254.169.254/latest/meta-data/", "web.ssrf"),
                ("next=gopher://10.0.0.5:6379/_FLUSHALL", "web.ssrf"),
                ("u=http%3a%2f%2f192.168.1.1/admin", "web.ssrf"),
                ("name={{7*7}}", "web.ssti"),
                ("q={{ self._TemplateReference__context }}", "web.ssti"),
                ("q=${7*7}", "web.ssti"),
                ("user[$ne]=x", "web.nosqli"),
                ("filter={\"$where\": \"sleep(100)\"}", "web.nosqli"),
                ("host=example.com%26%26whoami", "web.cmdi"),
                ("ip=1.1.1.1|nslookup x.attacker", "web.cmdi"),
                ("x=$(id)", "web.cmdi"),
                ("xml=<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>", "web.xxe"),
            ];
            for (q, want) in cases {
                assert_eq!(first_rule(&mut an, query("/search", q)), Some(want), "{q}");
            }
        }

        #[test]
        fn ordinary_values_and_loopback_callbacks_are_not_findings() {
            let mut an = Analyzer::new(cfg());
            for q in [
                // A native app's OAuth redirect (RFC 8252) is loopback by design.
                "redirect_uri=http://localhost:8765/callback",
                "redirect_uri=http://127.0.0.1:53682/",
                "q=cats and dogs",
                "q=Tom & Jerry",
                "q=price {{ total }}",
                "q=`id` in markdown",
                "q=a | b",
                "next=https://example.com/docs",
                "doc=<p>hello</p>",
            ] {
                assert_eq!(first_rule(&mut an, query("/search", q)), None, "{q}");
            }
        }

        #[test]
        fn header_rules_fire_on_the_shapes_they_describe_and_skip_hops() {
            let mut an = Analyzer::new(cfg());
            let mut trace = access("/", Some(405), "198.51.100.7");
            trace.method = Box::from("TRACE");
            assert_eq!(rules(&an.analyze(Observation::Access(Box::new(trace)), 1_000)), ["web.method-abuse"]);

            let mut over = access("/public", Some(200), "198.51.100.8");
            over.headers.override_header = Some("x-original-url");
            over.headers.forwarded_loopback = true;
            over.headers.count = 500;
            let got = rules(&an.analyze(Observation::Access(Box::new(over)), 1_000));
            for r in ["web.header-override", "web.oversized-headers", "web.forwarded-spoof"] {
                assert!(got.contains(&r), "{r} in {got:?}");
            }

            let mut hop = access("/", Some(405), "198.51.100.9");
            hop.method = Box::from("TRACE");
            hop.hop = true;
            assert!(an.analyze(Observation::Access(Box::new(hop)), 1_000).is_empty());
        }

        #[test]
        fn header_facts_count_without_keeping_values() {
            let mut h = http::HeaderMap::new();
            h.insert("accept-language", "en".parse().unwrap());
            h.insert("x-original-url", "/admin".parse().unwrap());
            h.insert("x-forwarded-for", "203.0.113.4, 127.0.0.1".parse().unwrap());
            let f = HeaderFacts::of(&h);
            assert_eq!(f.count, 3);
            assert!(f.accept_language && f.forwarded_loopback && !f.credentials);
            assert_eq!(f.override_header, Some("x-original-url"));
            let mut public = http::HeaderMap::new();
            public.insert("x-real-ip", "[::1]:443".parse().unwrap());
            assert!(HeaderFacts::of(&public).forwarded_loopback);
            public.insert("x-real-ip", "203.0.113.4".parse().unwrap());
            assert!(!HeaderFacts::of(&public).forwarded_loopback);
        }

        #[test]
        fn many_sources_against_one_deployment_is_stuffing_though_none_trips_alone() {
            let mut an = Analyzer::new(cfg());
            let mut got = Vec::new();
            // Four failures each from six sources: under the per-source
            // threshold of five, over the deployment's twenty from five.
            for i in 0..24 {
                let mut a = auth(&format!("203.0.113.{}", i % 6), AuthAction::GateToken);
                a.deployment = Some(Box::from("demo"));
                got.extend(rules(&an.analyze(Observation::Auth(Box::new(a)), 1_000 + i)));
            }
            assert!(got.contains(&"auth.distributed-stuffing"), "{got:?}");
            assert!(!got.contains(&"auth.brute-force"), "{got:?}");
        }

        #[test]
        fn one_identity_failing_from_many_sources_is_targeted() {
            let mut an = Analyzer::new(cfg());
            let mut got = Vec::new();
            for i in 0..3 {
                let mut a = auth(&format!("203.0.113.{i}"), AuthAction::SigninRefused);
                a.subject = Some(Box::from("jane@example.com"));
                got.extend(an.analyze(Observation::Auth(Box::new(a)), 1_000 + i));
            }
            let hit = got.iter().find(|a| a.rule == "auth.targeted-account").expect("targeted");
            assert!(hit.title.contains("j***@example.com"), "{}", hit.title);
            assert!(!hit.title.contains("jane"), "the address is masked");
        }

        #[test]
        fn a_success_after_failures_is_a_takeover_and_a_clean_one_is_not() {
            let mut an = Analyzer::new(cfg());
            let success = |client: &str| {
                let mut a = auth(client, AuthAction::SigninSuccess);
                a.subject = Some(Box::from("jane@example.com"));
                Observation::Auth(Box::new(a))
            };
            assert!(an.analyze(success("198.51.100.1"), 1_000).is_empty());
            for i in 0..3 {
                an.analyze(Observation::Auth(Box::new(auth("198.51.100.2", AuthAction::GateToken))), 1_000 + i);
            }
            assert_eq!(rules(&an.analyze(success("198.51.100.2"), 2_000)), ["auth.success-after-failures"]);
        }

        #[test]
        fn an_error_surge_is_judged_against_the_deployments_own_baseline() {
            let mut an = Analyzer::new(cfg());
            let mut t = 0i64;
            let mut fired = Vec::new();
            // Twelve warm minutes at a 5% error rate: nothing.
            for minute in 0..12 {
                for i in 0..20 {
                    t = minute * 60_000 + i * 1_000;
                    let status = if i == 0 { 500 } else { 200 };
                    let o = access("/", Some(status), &format!("198.51.100.{}", i % 50));
                    fired.extend(rules(&an.analyze(Observation::Access(Box::new(o)), t)));
                }
            }
            assert!(!fired.contains(&"traffic.error-surge"), "{fired:?}");
            // Then most requests fail.
            for i in 0..40 {
                let o = access("/", Some(503), &format!("198.51.100.{}", i % 50));
                fired.extend(rules(&an.analyze(Observation::Access(Box::new(o)), t + 1_000 + i * 500)));
            }
            assert!(fired.contains(&"traffic.error-surge"), "{fired:?}");
        }

        #[test]
        fn many_sources_missing_one_path_is_a_distributed_scan_but_routine_misses_are_not() {
            let mut an = Analyzer::new(cfg());
            let mut got = Vec::new();
            for i in 0..5 {
                for path in ["/favicon.ico", "/.git/config2", "/backup.zip"] {
                    got.extend(rules(&an.analyze(
                        Observation::Access(Box::new(access(path, Some(404), &format!("203.0.113.{i}")))),
                        1_000 + i,
                    )));
                }
            }
            let hits = got.iter().filter(|r| **r == "traffic.distributed-scan").count();
            assert!(hits >= 1, "{got:?}");
        }

        #[test]
        fn scanners_headless_browsers_and_agent_probes_are_named() {
            let mut an = Analyzer::new(cfg());
            let mut nuclei = access("/", Some(404), "198.51.100.30");
            nuclei.user_agent = Some(Box::from("Mozilla/5.0 (compatible; Nuclei - Open-source project)"));
            assert!(rules(&an.analyze(Observation::Access(Box::new(nuclei)), 1_000)).contains(&"bot.scanner"));

            let mut got = Vec::new();
            for i in 0..5 {
                let mut a = access("/", Some(200), "198.51.100.31");
                a.user_agent = Some(Box::from("Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0"));
                a.headers.accept_language = false;
                got.extend(rules(&an.analyze(Observation::Access(Box::new(a)), 1_000 + i)));
            }
            assert!(got.contains(&"bot.headless"), "{got:?}");

            let probe = access("/.well-known/mcp.json", Some(404), "198.51.100.32");
            let found = an.analyze(Observation::Access(Box::new(probe)), 1_000);
            assert_eq!(rules(&found), ["agent.mcp-probe"]);
            assert_eq!(found[0].severity, Severity::Info);
            let mut authed = access("/mcp", Some(200), "198.51.100.33");
            authed.headers.credentials = true;
            assert!(an.analyze(Observation::Access(Box::new(authed)), 1_000).is_empty());
        }

        #[test]
        fn an_ai_agent_over_its_rate_bursts() {
            let mut c = cfg();
            c.agent_burst_per_min = 30;
            let mut an = Analyzer::new(c);
            let ua = "Mozilla/5.0; compatible; ChatGPT-User/1.0; +https://openai.com/bot";
            let mut got = Vec::new();
            for i in 0..30 {
                let mut a = access("/docs", Some(200), "198.51.100.40");
                a.user_agent = Some(Box::from(ua));
                got.extend(rules(&an.analyze(Observation::Access(Box::new(a)), 1_000 + i)));
            }
            assert!(got.contains(&"bot.ai-agent-burst"), "{got:?}");
        }

        #[test]
        fn a_crawler_on_a_disallowed_path_violates_robots_once_the_file_is_known() {
            let mut an = Analyzer::new(cfg());
            let crawl = || {
                let mut a = access("/private/report", Some(200), "198.51.100.50");
                a.user_agent = Some(Box::from("Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"));
                Observation::Access(Box::new(a))
            };
            // Not fetched yet: no verdict, and a fetch is asked for.
            assert!(!rules(&an.analyze(crawl(), 1_000)).contains(&"bot.robots-violation"));
            let lookups = an.bots.as_ref().unwrap().lookups.clone();
            lookups.install_robots(
                "demo.local",
                Some(crate::robots::Robots::parse("User-agent: GPTBot\nDisallow: /private\n")),
                1_000,
            );
            let got = an.analyze(crawl(), 2_000);
            let hit = got.iter().find(|a| a.rule == "bot.robots-violation").expect("violation");
            assert_eq!(hit.deployment.as_deref(), Some("demo"));
        }

        #[test]
        fn a_web_bot_auth_signature_verifies_or_raises() {
            use base64::Engine as _;
            use ring::signature::{Ed25519KeyPair, KeyPair};
            let k = Ed25519KeyPair::from_seed_unchecked(&[3u8; 32]).unwrap();
            let public: [u8; 32] = k.public_key().as_ref().try_into().unwrap();
            let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public);
            let keyid = crate::bot_auth::thumbprint(&x);
            let now = 1_700_000_000_000i64;
            let input = format!(
                r#"("@authority" "signature-agent");created={};keyid="{keyid}";expires={};tag="web-bot-auth""#,
                now / 1000 - 5,
                now / 1000 + 60
            );
            let agent = r#""https://chatgpt.com""#;
            let base = format!("\"@authority\": demo.local\n\"signature-agent\": {agent}\n\"@signature-params\": {input}");
            let good = base64::engine::general_purpose::STANDARD.encode(k.sign(base.as_bytes()).as_ref());
            let signed = |sig: &str| {
                let mut a = access("/docs", Some(200), "198.51.100.60");
                a.user_agent = Some(Box::from("Mozilla/5.0; compatible; ChatGPT-User/1.0; +https://openai.com/bot"));
                a.signed = Some(Box::new(crate::bot_auth::SignedHeaders {
                    signature: format!("sig1=:{sig}:").into(),
                    input: format!("sig1={input}").into(),
                    agent: Some(agent.into()),
                }));
                Observation::Access(Box::new(a))
            };
            let mut an = Analyzer::new(cfg());
            an.bots.as_ref().unwrap().lookups.install_directory(
                "https://chatgpt.com/.well-known/http-message-signatures-directory",
                Some(crate::bot_auth::Directory::of(&[public])),
                now,
            );
            let ok = an.analyze(signed(&good), now);
            let tag = ok.iter().find_map(|a| a.bot).expect("a bot finding");
            assert_eq!(tag.verification, Verification::Verified, "signed by its own origin");
            assert!(!rules(&ok).contains(&"bot.signature-invalid"));

            let forged = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
            assert!(rules(&an.analyze(signed(&forged), now)).contains(&"bot.signature-invalid"));
        }

        #[test]
        fn admin_changes_are_audited_and_a_new_network_is_flagged_after_learning() {
            let mut an = Analyzer::new(cfg());
            let admin = |client: &str, event| {
                Observation::Admin(Box::new(AdminObs {
                    ts: 0,
                    client: client.parse().ok(),
                    event,
                    actor: Box::from("token \"ci\" (t1)"),
                    method: Box::from("POST"),
                    path: Box::from("/tokens"),
                }))
            };
            // Learning hour: the first network is remembered, not flagged.
            assert_eq!(rules(&an.analyze(admin("203.0.113.5", AdminEvent::TokenMinted), 1_000)), ["admin.token-minted"]);
            let later = (SOURCE_LEARN_SECS + 10) * 1000;
            assert!(an.analyze(admin("203.0.113.77", AdminEvent::Request), later).is_empty(), "same /24");
            assert_eq!(rules(&an.analyze(admin("198.51.100.5", AdminEvent::Request), later)), ["admin.new-source"]);
            assert!(an.analyze(admin("127.0.0.1", AdminEvent::Request), later).is_empty());
            assert_eq!(AdminEvent::of("DELETE", "/security/rules/:id"), AdminEvent::RuleChanged);
            assert_eq!(AdminEvent::of("PUT", "/namespaces/:name/plugins/:id"), AdminEvent::PluginChanged);
            assert_eq!(AdminEvent::of("GET", "/tokens"), AdminEvent::Request);
        }

        #[test]
        fn the_source_book_merges_with_what_other_members_wrote() {
            let dir = tempfile::tempdir().unwrap();
            let doc: Arc<dyn crate::fleet_store::Document> = Arc::new(crate::fleet_store::FileDocument::new(
                dir.path().join("admin-sources.json"),
                crate::fleet_store::FileOptions::PLAIN,
            ));
            let a = SourceBook::new(Some(doc.clone()), 7);
            let b = SourceBook::new(Some(doc), 7);
            a.first_use("203.0.113.0/24", 100);
            a.sync(100);
            b.sync(200);
            // b now knows a's network: past the learning hour it is not new.
            assert!(!b.first_use("203.0.113.0/24", 100 + SOURCE_LEARN_SECS));
            assert!(b.first_use("198.51.100.0/24", 100 + SOURCE_LEARN_SECS));
        }

        #[test]
        fn a_disabled_rule_or_family_raises_nothing() {
            let mut c = cfg();
            c.disabled = parse_disabled("web.ssti, bot.");
            assert!(c.enabled("web.sqli") && !c.enabled("web.ssti") && !c.enabled("bot.scanner"));
            let mut an = Analyzer::new(c);
            assert_eq!(first_rule(&mut an, query("/search", "name={{7*7}}")), None);
        }

        #[test]
        fn a_decaying_sketch_forgets_after_two_windows() {
            let mut s = DecayingSketch::default();
            for i in 0..8u64 {
                s.add(1 << i, 1_000, 60);
            }
            assert_eq!(s.count(), 8);
            s.roll(61_000, 60);
            assert_eq!(s.count(), 8, "the previous window still counts");
            s.roll(121_000, 60);
            assert_eq!(s.count(), 0);
        }
    }
}
