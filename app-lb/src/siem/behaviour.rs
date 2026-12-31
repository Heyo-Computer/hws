//! Behaviour scoring: what a caller does across many requests.
//!
//! The rest of [`super`] judges one request, or counts one kind of event. A
//! caller that reads an API description, walks object ids and then reshapes a
//! refused request until it is accepted sends nothing a signature matches. This
//! keeps a small score per caller and raises a finding when it crosses a tier.
//! It detects only; nothing here refuses a request.
//!
//! ```text
//! worker_rpc::finish ─(opted-in deployments)─→ try_send ─→ Engine ─→ AlertRing
//! ```
//!
//! # Cost, and where it runs
//!
//! Userspace, in the manager process, as a background service of its own, with
//! its own queue: a backlog here cannot make the detector beside it drop
//! observations. The request side hashes a credential, copies a few strings and
//! does a `try_send`. A full queue drops the copy and counts it.
//!
//! # Bounds
//!
//! State per caller is fixed-size: counters, 64-bit sketches and [`ROUTES`]
//! route slots. No path, query, header, cookie or body is retained. The caller
//! table is capped, one deployment may use a quarter of it and of the queue,
//! and a full table refuses new callers rather than evicting live ones.
//!
//! State is per app-lb process and is lost on restart.

use super::{
    Alert, AlertRing, ClientKey, Severity, Signatures, alert_record, clip, finding, routine_miss,
};
use crate::obs::{self, Access, LogSink};
use async_trait::async_trait;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use serde::Serialize;
use std::collections::HashMap;
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;

/// Recorded on every finding. Raise it when a signal, a default weight or a
/// tier rule changes, so findings from before and after can be told apart.
pub const RULESET: &str = "1";

/// Routes remembered per caller; the least recently used makes way.
const ROUTES: usize = 8;
const MAX_PATH: usize = 2048;
/// Credentials told apart per address and deployment. Past this, new ones share
/// the address's caller, so a client sending a fresh `Authorization` header on
/// every request cannot start from zero each time or fill the table.
const MAX_CREDENTIALS_PER_ADDRESS: u16 = 8;
/// New behaviour findings one deployment may raise in a minute.
const MAX_FINDINGS_PER_DEPLOYMENT: u32 = 20;
/// Deployments counted individually.
const MAX_DEPLOYMENTS: usize = 4096;

/// Cookie names taken to identify a signed-in caller, besides the one the
/// deployment's own gate is configured with.
const SESSION_COOKIES: &[&str] = &[
    "applb_session",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "connect.sid",
    "JSESSIONID",
    "PHPSESSID",
    "__Host-session",
    "__Secure-session",
];

// -- signals ---------------------------------------------------------------

/// Signals are grouped so that one noisy kind cannot reach a high tier alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Probing,
    Enumeration,
    Recon,
    Payload,
    Client,
}

struct Signal {
    name: &'static str,
    family: Family,
    points: f32,
    cap: f32,
}

#[derive(Debug, Clone, Copy)]
enum S {
    Variation,
    Breakthrough,
    IdWalk,
    Discovery,
    Routes,
    Decoy,
    Signature,
    Client,
}

const N: usize = 8;

/// Indexed by [`S`]. The numbers are starting values to tune.
const SIGNALS: [Signal; N] = [
    Signal {
        name: "variation",
        family: Family::Probing,
        points: 6.0,
        cap: 30.0,
    },
    Signal {
        name: "breakthrough",
        family: Family::Probing,
        points: 35.0,
        cap: 35.0,
    },
    Signal {
        name: "idwalk",
        family: Family::Enumeration,
        points: 6.0,
        cap: 30.0,
    },
    Signal {
        name: "discovery",
        family: Family::Recon,
        points: 8.0,
        cap: 16.0,
    },
    Signal {
        name: "routes",
        family: Family::Recon,
        points: 4.0,
        cap: 20.0,
    },
    Signal {
        name: "decoy",
        family: Family::Recon,
        points: 30.0,
        cap: 30.0,
    },
    Signal {
        name: "signature",
        family: Family::Payload,
        points: 20.0,
        cap: 40.0,
    },
    Signal {
        name: "client",
        family: Family::Client,
        points: 10.0,
        cap: 10.0,
    },
];

/// Failing versions of one route before [`S::Variation`] counts, and before a
/// success reads as [`S::Breakthrough`]. The second is higher so that somebody
/// correcting a form three times does not look like one getting past it.
const VARIATION_AFTER: u32 = 3;
const BREAKTHROUGH_AFTER: u32 = 4;
const ID_WALK_AFTER: u32 = 4;
const ID_WALK_REFUSALS: u8 = 2;
const ROUTE_SWEEP_AFTER: u32 = 4;
const CLIENT_AFTER_REQUESTS: u32 = 8;

/// Paths no real user asks any application for.
fn decoy(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "/.env",
        "/.git/",
        "/.aws/",
        "/.ssh/",
        "/.svn/",
        "/.htpasswd",
        "/id_rsa",
    ]
    .iter()
    .any(|d| p.contains(d))
}

/// Paths that describe an API to whoever asks.
fn discovery(path: &str) -> bool {
    let p = path.trim_end_matches('/').to_ascii_lowercase();
    [
        "/openapi.json",
        "/openapi.yaml",
        "/swagger.json",
        "/swagger",
        "/swagger-ui",
        "/swagger-ui.html",
        "/api-docs",
        "/v3/api-docs",
        "/swagger/index.html",
    ]
    .iter()
    .any(|d| p.ends_with(d))
}

fn asset(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".webp", ".ico", ".woff",
        ".woff2",
    ]
    .iter()
    .any(|e| p.ends_with(e))
}

/// Whether a path segment names one object rather than a kind of one.
fn id_like(s: &str) -> bool {
    let digit = s.bytes().any(|b| b.is_ascii_digit());
    if !digit {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        || (s.len() >= 20
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// `/api/orders/1042` → (`/api/orders/{id}`, `Some("1042")`).
fn template(path: &str) -> (String, Option<String>) {
    let mut ids = Vec::new();
    let t = path
        .split('/')
        .map(|s| {
            if id_like(s) {
                ids.push(s);
                "{id}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    (t, (!ids.is_empty()).then(|| ids.join("/")))
}

fn hash_of(v: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn bit(v: impl Hash) -> u64 {
    1u64 << (hash_of(v) % 64)
}

/// Set `b` in `sketch`, returning whether it was new.
fn mark(sketch: &mut u64, b: u64) -> bool {
    let new = *sketch & b == 0;
    *sketch |= b;
    new
}

// -- configuration ---------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Config {
    pub queue_capacity: usize,
    pub max_callers: usize,
    /// Seconds for a signal's points to halve.
    pub half_life: i64,
    /// Watch, suspicious, likely attack.
    pub tiers: [f32; 3],
    points: [f32; N],
    /// Computed and counted, but adding nothing to a score.
    shadow: [bool; N],
}

impl Default for Config {
    fn default() -> Self {
        Self {
            queue_capacity: 2048,
            max_callers: 8192,
            half_life: 600,
            tiers: [30.0, 60.0, 85.0],
            points: std::array::from_fn(|i| SIGNALS[i].points),
            shadow: [false; N],
        }
    }
}

impl Config {
    pub fn from_env() -> Self {
        let d = Self::default();
        let var = |n: &str| std::env::var(n).unwrap_or_default();
        Self {
            queue_capacity: obs::env_usize("APP_LB_BEHAVIOUR_QUEUE_CAPACITY", d.queue_capacity),
            max_callers: obs::env_usize("APP_LB_BEHAVIOUR_MAX_CALLERS", d.max_callers),
            half_life: obs::env_usize("APP_LB_BEHAVIOUR_HALF_LIFE_SECS", d.half_life as usize)
                .max(1) as i64,
            tiers: parse_tiers(&var("APP_LB_BEHAVIOUR_THRESHOLDS")).unwrap_or(d.tiers),
            points: parse_points(&var("APP_LB_BEHAVIOUR_POINTS"), d.points),
            shadow: parse_shadow(&var("APP_LB_BEHAVIOUR_SHADOW")),
        }
    }
}

/// `30,60,85`: three rising positive numbers, or nothing.
fn parse_tiers(raw: &str) -> Option<[f32; 3]> {
    let v: Vec<f32> = raw
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    match v[..] {
        [a, b, c] if a > 0.0 && a < b && b < c && c.is_finite() => Some([a, b, c]),
        _ => None,
    }
}

/// `idwalk=4,decoy=40`. An unknown name or a bad number changes nothing.
fn parse_points(raw: &str, mut points: [f32; N]) -> [f32; N] {
    for (name, value) in raw.split(',').filter_map(|p| p.split_once('=')) {
        if let Some(i) = SIGNALS.iter().position(|s| s.name == name.trim())
            && let Ok(v) = value.trim().parse::<f32>()
            && v.is_finite()
            && v >= 0.0
        {
            points[i] = v;
        }
    }
    points
}

fn parse_shadow(raw: &str) -> [bool; N] {
    std::array::from_fn(|i| raw.split(',').any(|n| n.trim() == SIGNALS[i].name))
}

// -- what the request side hands over ----------------------------------------

/// One finished request to an opted-in deployment. Dies with its analysis.
struct Observation {
    client: IpAddr,
    deployment: Arc<str>,
    share: Arc<Counters>,
    /// Keyed hash of the credential presented, `0` for none.
    credential: u64,
    method: Box<str>,
    path: Box<str>,
    /// Read for parameter names and signatures; never retained.
    query: Option<Box<str>>,
    /// The content type and rough size of the body, as a hash.
    body_shape: u64,
    /// The `User-Agent` says browser, and no `Sec-Fetch-Mode` came with it.
    claims_browser: bool,
    status: u16,
}

#[derive(Debug, Default)]
struct Counters {
    queued: AtomicUsize,
    /// Copies lost to a full queue or a full caller table.
    missed: AtomicU64,
}

#[derive(Debug, Default)]
struct Shared {
    deployments: RwLock<HashMap<Arc<str>, Arc<Counters>>>,
    scored: AtomicU64,
    dropped: AtomicU64,
    callers: AtomicUsize,
    refused: AtomicU64,
    /// Times each signal fired, shadow ones included.
    fired: [AtomicU64; N],
}

impl Shared {
    fn counters(&self, deployment: &str) -> Option<(Arc<str>, Arc<Counters>)> {
        if let Some((k, v)) = self
            .deployments
            .read()
            .expect("behaviour counters lock")
            .get_key_value(deployment)
        {
            return Some((k.clone(), v.clone()));
        }
        let mut map = self.deployments.write().expect("behaviour counters lock");
        if map.len() >= MAX_DEPLOYMENTS && !map.contains_key(deployment) {
            return None;
        }
        let key: Arc<str> = Arc::from(deployment);
        let v = map.entry(key.clone()).or_default().clone();
        Some((key, v))
    }
}

/// What `/security` reads.
#[derive(Clone)]
pub struct Stats(Arc<Shared>);

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub ruleset: &'static str,
    pub scored: u64,
    pub dropped: u64,
    pub tracked_callers: u64,
    pub callers_refused: u64,
    pub fired: std::collections::BTreeMap<&'static str, u64>,
}

impl Stats {
    pub fn snapshot(&self) -> Snapshot {
        let s = &self.0;
        Snapshot {
            ruleset: RULESET,
            scored: s.scored.load(Ordering::Relaxed),
            dropped: s.dropped.load(Ordering::Relaxed),
            tracked_callers: s.callers.load(Ordering::Relaxed) as u64,
            callers_refused: s.refused.load(Ordering::Relaxed),
            fired: SIGNALS
                .iter()
                .zip(&s.fired)
                .map(|(sig, n)| (sig.name, n.load(Ordering::Relaxed)))
                .collect(),
        }
    }

    /// Requests of one deployment that were never scored.
    pub fn missed(&self, deployment: &str) -> u64 {
        self.0
            .deployments
            .read()
            .expect("behaviour counters lock")
            .get(deployment)
            .map_or(0, |c| c.missed.load(Ordering::Relaxed))
    }
}

#[derive(Clone)]
pub struct Sink {
    tx: mpsc::Sender<Observation>,
    shared: Arc<Shared>,
    /// Per process, so a credential's hash means nothing anywhere else.
    key: RandomState,
    queue_share: usize,
}

impl Sink {
    /// Queue one request of an opted-in deployment. Never blocks or awaits.
    pub fn observe(
        &self,
        access: &Access<'_>,
        query: Option<&str>,
        headers: &http::HeaderMap,
        session_cookie: Option<&str>,
    ) {
        let (Some(deployment), Some(status), Some(client)) = (
            access.deployment,
            access.status,
            access
                .client
                .as_deref()
                .and_then(|c| c.parse::<IpAddr>().ok()),
        ) else {
            return;
        };
        let Some((deployment, share)) = self.shared.counters(deployment) else {
            return;
        };
        let miss = |share: &Counters| {
            share.missed.fetch_add(1, Ordering::Relaxed);
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        };
        if share.queued.fetch_add(1, Ordering::Relaxed) >= self.queue_share {
            share.queued.fetch_sub(1, Ordering::Relaxed);
            return miss(&share);
        }
        let header = |n: http::HeaderName| headers.get(n).and_then(|v| v.to_str().ok());
        let content_type = header(http::header::CONTENT_TYPE).map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });
        // The size's order of magnitude, so ordinary edits to a body are not
        // each a new version of the request.
        let length = header(http::header::CONTENT_LENGTH)
            .and_then(|v| v.parse::<u64>().ok())
            .map(|n| u64::BITS - n.leading_zeros());
        let observation = Observation {
            client,
            deployment,
            share: share.clone(),
            credential: self.credential(headers, session_cookie),
            method: Box::from(clip(access.method, 16)),
            path: Box::from(clip(access.path, MAX_PATH)),
            query: query
                .filter(|q| !q.is_empty())
                .map(|q| Box::from(clip(q, MAX_PATH))),
            body_shape: hash_of((content_type, length)),
            claims_browser: header(http::header::USER_AGENT)
                .is_some_and(|ua| ua.starts_with("Mozilla/"))
                && !headers.contains_key("sec-fetch-mode"),
            status,
        };
        if self.tx.try_send(observation).is_err() {
            share.queued.fetch_sub(1, Ordering::Relaxed);
            miss(&share);
        }
    }

    fn credential(&self, headers: &http::HeaderMap, session_cookie: Option<&str>) -> u64 {
        let keyed = |v: &[u8]| self.key.hash_one(v).max(1);
        if let Some(v) = headers.get(http::header::AUTHORIZATION) {
            return keyed(v.as_bytes());
        }
        headers
            .get_all(http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(name, _)| Some(*name) == session_cookie || SESSION_COOKIES.contains(name))
            .map_or(0, |(_, value)| keyed(value.as_bytes()))
    }
}

// -- state -------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
struct Route {
    key: u64,
    used: i64,
    /// Sketch of the distinct versions that failed.
    variants: u64,
    /// Sketch of the distinct object ids asked for.
    ids: u64,
    refused: u8,
    broken_through: bool,
}

#[derive(Debug, Default, Clone)]
struct Caller {
    points: [f32; N],
    points_at: i64,
    requests: u32,
    loaded_asset: bool,
    discovery: u64,
    missed_routes: u64,
    /// Highest tier already reported, `0` for none.
    reported: u8,
    routes: [Route; ROUTES],
}

impl Caller {
    fn route(&mut self, key: u64, now: i64) -> &mut Route {
        let i = self
            .routes
            .iter()
            .position(|r| r.key == key)
            .unwrap_or_else(|| {
                let oldest = (0..ROUTES)
                    .min_by_key(|i| self.routes[*i].used)
                    .unwrap_or(0);
                self.routes[oldest] = Route {
                    key,
                    ..Route::default()
                };
                oldest
            });
        self.routes[i].used = now;
        &mut self.routes[i]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CallerKey {
    deployment: Arc<str>,
    client: ClientKey,
    credential: u64,
}

struct Analyzer {
    cfg: Config,
    signatures: Signatures,
    scan_query: bool,
    shared: Arc<Shared>,
    callers: HashMap<CallerKey, Caller>,
    credentials: HashMap<(Arc<str>, ClientKey), u16>,
    per_deployment: HashMap<Arc<str>, usize>,
    findings: HashMap<Arc<str>, (i64, u32)>,
}

impl Analyzer {
    fn new(cfg: Config, scan_query: bool, shared: Arc<Shared>) -> Self {
        Self {
            cfg,
            signatures: Signatures::new(),
            scan_query,
            shared,
            callers: HashMap::new(),
            credentials: HashMap::new(),
            per_deployment: HashMap::new(),
            findings: HashMap::new(),
        }
    }

    /// Idle long enough for any score to have decayed to very little.
    fn idle_after(&self) -> i64 {
        self.cfg.half_life * 6 * 1000
    }

    fn prune(&mut self, now: i64) {
        let horizon = self.idle_after();
        let (credentials, per_deployment) = (&mut self.credentials, &mut self.per_deployment);
        self.callers.retain(|k, c| {
            let keep = now - c.points_at < horizon;
            if !keep {
                if let Some(n) = per_deployment.get_mut(&k.deployment) {
                    *n = n.saturating_sub(1);
                }
                if k.credential != 0
                    && let Some(n) = credentials.get_mut(&(k.deployment.clone(), k.client))
                {
                    *n = n.saturating_sub(1);
                }
            }
            keep
        });
        credentials.retain(|_, n| *n > 0);
        per_deployment.retain(|_, n| *n > 0);
        self.findings
            .retain(|_, (minute, _)| *minute == now / 60_000);
        self.shared
            .callers
            .store(self.callers.len(), Ordering::Relaxed);
    }

    /// The key this observation is scored under, or `None` when there is no
    /// room to start tracking it.
    fn admit(&mut self, o: &Observation, now: i64) -> Option<CallerKey> {
        let mut key = CallerKey {
            deployment: o.deployment.clone(),
            client: ClientKey::of(o.client),
            credential: o.credential,
        };
        if self.callers.contains_key(&key) {
            return Some(key);
        }
        let address = (key.deployment.clone(), key.client);
        if key.credential != 0
            && self.credentials.get(&address).copied().unwrap_or(0) >= MAX_CREDENTIALS_PER_ADDRESS
        {
            key.credential = 0;
            if self.callers.contains_key(&key) {
                return Some(key);
            }
        }
        let share = (self.cfg.max_callers / 4).max(1);
        let full = |a: &Self| {
            a.callers.len() >= a.cfg.max_callers
                || a.per_deployment.get(&o.deployment).copied().unwrap_or(0) >= share
        };
        if full(self) {
            self.prune(now);
            if full(self) {
                return None;
            }
        }
        if key.credential != 0 {
            *self.credentials.entry(address).or_default() += 1;
        }
        *self
            .per_deployment
            .entry(key.deployment.clone())
            .or_default() += 1;
        Some(key)
    }

    /// Whether the request carries an attack payload. `web.secret-probe` is
    /// left out: it names paths, some of which real applications serve
    /// (`/wp-login.php`, `/config.json`), and asking for things that are not
    /// there is what the decoy and route signals measure.
    fn payload(&self, o: &Observation) -> bool {
        let query = o.query.as_deref().filter(|_| self.scan_query);
        let found = |path: &str| {
            self.signatures
                .scan(path, query)
                .map(|(signature, _)| signature.rule)
        };
        match found(&o.path) {
            // The path's match hid the query from the scan; look at it alone.
            Some("web.secret-probe") => found("").is_some_and(|r| r != "web.secret-probe"),
            rule => rule.is_some(),
        }
    }

    /// Score one request. `now` is a parameter so tests need no clock.
    fn score(&mut self, o: Observation, now: i64) -> Option<Alert> {
        let Some(key) = self.admit(&o, now) else {
            o.share.missed.fetch_add(1, Ordering::Relaxed);
            self.shared.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        self.shared.scored.fetch_add(1, Ordering::Relaxed);
        // Counting the caller about to be inserted, if it is new.
        let tracked = self.callers.len() + usize::from(!self.callers.contains_key(&key));
        self.shared.callers.store(tracked, Ordering::Relaxed);
        let (path_template, ids) = template(&o.path);
        let is_decoy = decoy(&o.path);
        // A decoy path often matches a signature too. That is one piece of
        // evidence, not two families of it, so only the decoy counts.
        let signature = !is_decoy && self.payload(&o);
        let caller = self.callers.entry(key).or_default();

        // Age what is there.
        if caller.points_at != 0 {
            let halves =
                (now - caller.points_at).max(0) as f32 / (self.cfg.half_life * 1000) as f32;
            let keep = 0.5f32.powf(halves);
            caller.points.iter_mut().for_each(|p| *p *= keep);
        }
        caller.points_at = now;
        caller.requests = caller.requests.saturating_add(1);
        caller.loaded_asset |= o.status < 400 && asset(&o.path);

        let mut hit = [false; N];
        hit[S::Signature as usize] = signature;
        hit[S::Decoy as usize] = is_decoy;
        hit[S::Discovery as usize] =
            discovery(&o.path) && mark(&mut caller.discovery, bit(&path_template));
        if matches!(o.status, 404 | 405) && !is_decoy && !routine_miss(&o.path) {
            hit[S::Routes as usize] = mark(&mut caller.missed_routes, bit(&path_template))
                && caller.missed_routes.count_ones() >= ROUTE_SWEEP_AFTER;
        }
        hit[S::Client as usize] =
            o.claims_browser && !caller.loaded_asset && caller.requests >= CLIENT_AFTER_REQUESTS;

        let mut names: Vec<_> = o
            .query
            .as_deref()
            .map(|q| {
                form_urlencoded::parse(q.as_bytes())
                    .map(|(name, _)| name.into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        let version = bit((&*o.method, names, o.body_shape));
        let route = caller.route(hash_of(&path_template).max(1), now);
        if let Some(id) = ids {
            if matches!(o.status, 401 | 403 | 404) {
                route.refused = route.refused.saturating_add(1);
            }
            hit[S::IdWalk as usize] = mark(&mut route.ids, bit(id))
                && route.ids.count_ones() >= ID_WALK_AFTER
                && route.refused >= ID_WALK_REFUSALS;
        }
        if matches!(o.status, 400 | 403 | 405 | 415 | 422) {
            hit[S::Variation as usize] = mark(&mut route.variants, version)
                && route.variants.count_ones() >= VARIATION_AFTER;
        } else if (200..300).contains(&o.status)
            && !route.broken_through
            && route.variants & version == 0
            && route.variants.count_ones() >= BREAKTHROUGH_AFTER
        {
            route.broken_through = true;
            hit[S::Breakthrough as usize] = true;
        }

        for (i, signal) in SIGNALS.iter().enumerate() {
            if hit[i] {
                self.shared.fired[i].fetch_add(1, Ordering::Relaxed);
                if !self.cfg.shadow[i] {
                    // A raised weight raises the cap with it.
                    let cap = signal.cap.max(self.cfg.points[i]);
                    caller.points[i] = (caller.points[i] + self.cfg.points[i]).min(cap);
                }
            }
        }

        let score: f32 = caller.points.iter().sum();
        let mut families: Vec<Family> = Vec::new();
        for (i, signal) in SIGNALS.iter().enumerate() {
            if caller.points[i] >= 1.0 && !families.contains(&signal.family) {
                families.push(signal.family);
            }
        }
        // Rounded down only for display; a hair of decay between two requests
        // must not keep a score just under the tier it reached.
        let reached = |t: f32| score + 0.5 >= t;
        let mut tier = self.cfg.tiers.iter().filter(|t| reached(**t)).count() as u8;
        if families.len() < 2 {
            tier = tier.min(1);
        }
        if tier == 0 {
            caller.reported = 0;
            return None;
        }
        if tier <= caller.reported {
            return None;
        }
        let minute = self.findings.entry(o.deployment.clone()).or_default();
        if minute.0 != now / 60_000 {
            *minute = (now / 60_000, 0);
        }
        if minute.1 >= MAX_FINDINGS_PER_DEPLOYMENT {
            return None;
        }
        minute.1 += 1;
        caller.reported = tier;

        let signals: serde_json::Map<String, serde_json::Value> = SIGNALS
            .iter()
            .zip(caller.points)
            .filter(|(_, p)| *p >= 1.0)
            .map(|(s, p)| (s.name.to_string(), (p.round() as u64).into()))
            .collect();
        let (rule, severity, what) = match tier {
            1 => ("behaviour.watch", Severity::Low, "is worth watching"),
            2 => (
                "behaviour.suspicious",
                Severity::Medium,
                "is behaving suspiciously",
            ),
            _ => (
                "behaviour.attack",
                Severity::High,
                "looks like an automated attack",
            ),
        };
        let score = score.round() as u64;
        let named = signals.keys().cloned().collect::<Vec<_>>().join(", ");
        let path = obs::truncate(path_template, super::MAX_ALERT_PATH);
        let mut alert = finding(
            now,
            rule,
            severity,
            None,
            format!(
                "{} {what} on {}: {named} (score {score})",
                o.client, o.deployment
            ),
        );
        alert.client = Some(o.client.to_string());
        alert.deployment = Some(o.deployment.to_string());
        alert.ecs = Some(serde_json::json!({
            "source.ip": o.client.to_string(),
            "url.path": path.clone(),
            "heyo.behaviour.score": score,
            "heyo.behaviour.signals": signals,
            "heyo.behaviour.ruleset": RULESET,
            "heyo.behaviour.signed_in": o.credential != 0,
        }));
        alert.path = Some(path);
        Some(alert)
    }
}

// -- the background service --------------------------------------------------

pub struct Engine {
    rx: Mutex<Option<mpsc::Receiver<Observation>>>,
    cfg: Config,
    scan_query: bool,
    /// [`super::SiemConfig::enabled`] for the `behaviour.*` rules.
    disabled: Vec<String>,
    shared: Arc<Shared>,
    ring: Arc<AlertRing>,
    obs: Option<LogSink>,
    lb_deployment: Arc<str>,
}

/// Build the pipeline. Allocates a channel and nothing else, like
/// [`super::from_env`].
pub(super) fn build(
    cfg: Config,
    siem: &super::SiemConfig,
    ring: Arc<AlertRing>,
    obs: Option<LogSink>,
    lb_deployment: Arc<str>,
) -> (Sink, Engine, Stats) {
    let shared = Arc::new(Shared::default());
    let (tx, rx) = mpsc::channel(cfg.queue_capacity.max(1));
    let sink = Sink {
        tx,
        shared: shared.clone(),
        key: RandomState::new(),
        queue_share: (cfg.queue_capacity / 4).max(1),
    };
    let engine = Engine {
        rx: Mutex::new(Some(rx)),
        cfg,
        scan_query: siem.scan_query,
        disabled: siem.disabled.clone(),
        shared: shared.clone(),
        ring,
        obs: obs.filter(|_| siem.ship),
        lb_deployment,
    };
    (sink, engine, Stats(shared))
}

#[async_trait]
impl BackgroundService for Engine {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(mut rx) = self.rx.lock().expect("behaviour receiver lock").take() else {
            tracing::error!("behaviour engine started twice");
            return;
        };
        let mut analyzer = Analyzer::new(self.cfg.clone(), self.scan_query, self.shared.clone());
        let enabled = |rule: &str| {
            !self.disabled.iter().any(|d| {
                if d.ends_with('.') {
                    rule.starts_with(d.as_str())
                } else {
                    rule == d
                }
            })
        };
        let mut prune = tokio::time::interval(Duration::from_secs(30));
        prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = prune.tick() => analyzer.prune(obs::now_millis()),
                got = rx.recv() => {
                    let Some(o) = got else { break };
                    o.share.queued.fetch_sub(1, Ordering::Relaxed);
                    let now = obs::now_millis();
                    if let Some(alert) = analyzer.score(o, now)
                        && enabled(alert.rule)
                        && let Some(raised) = self.ring.raise(alert, now)
                        && let Some(sink) = &self.obs
                    {
                        sink.send(alert_record(&raised, &self.lb_deployment));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "behaviour_tests.rs"]
mod tests;
