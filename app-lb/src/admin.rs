//! The control plane.
//!
//! Runs as a pingora `BackgroundService` so it shares the server's lifecycle and
//! graceful shutdown. It binds its own listener rather than using a pingora
//! listening service, which trades away zero-downtime socket handoff for that
//! port in exchange for real routing — an acceptable deal for an admin API.

use crate::autoscale::{Autoscaler, EvictOutcome};
#[path = "admin_private_networks.rs"]
mod private_networks;
use crate::config::DeploymentSpec;
use crate::jobs::{Jobs, StartError};
use crate::deployment::{Deployment, UpstreamDrain, now_secs};
use crate::metrics::{DeploymentMetricsSnapshot, HostSandboxView, HostUsageSnapshot, Metrics};
use crate::registry::Registry;
use crate::secrets::{SecretSpec, SecretStore};
use crate::siem::AuthAction;
use crate::tls::CertStore;
use async_trait::async_trait;
use axum::extract::{ConnectInfo, MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{AppendHeaders, Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use base64::Engine;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Notify;

#[path = "admin_login.rs"]
mod browser_login;

#[path = "release_console.rs"]
mod release_console;

#[path = "vm_recovery_console.rs"]
mod vm_recovery_console;

/// The live dashboard page. Self-contained (no external fetches beyond the
/// same-origin `/metrics` poll) so it works over an SSH tunnel with no assets.
const DASHBOARD_HTML: &str = include_str!("dashboard.html");

/// The server-rendered landing page at `/`. Self-contained for the same reason
/// the dashboard is: it has to work over an SSH tunnel with no route out.
const DIRECTORY_HTML: &str = include_str!("directory.html");

/// The security console at `GET /siem`.
const SIEM_HTML: &str = include_str!("siem.html");

/// The network topology console at `GET /network`.
const NETWORK_HTML: &str = include_str!("network.html");

/// The disk console at `GET /storage`.
const DISKS_HTML: &str = include_str!("disks.html");

/// The plugin console at `GET /plugins`.
const PLUGINS_HTML: &str = include_str!("plugins.html");

/// A namespace's plugins at `GET /namespaces/:name/plugin-console`.
const NAMESPACE_PLUGINS_HTML: &str = include_str!("namespace_plugins.html");

/// One plugin's dashboard, framed under app-lb's navigation, at
/// `GET /namespaces/:name/plugin-console/:id`.
const PLUGIN_FRAME_HTML: &str = include_str!("plugin_frame.html");

/// How to turn a deployment's hostname into a URL somebody can click.
///
/// The dashboard runs on the *admin* listener, so it cannot infer the data
/// plane's scheme or port from its own location — an app-lb serving HTTPS on
/// 6189 would otherwise be linked as `http://host`, which connects to nothing.
#[derive(Debug, Clone)]
pub struct PublicUrl {
    scheme: &'static str,
    /// Appended as `:port`, unless it is the default for the scheme.
    port: Option<u16>,
}

impl PublicUrl {
    /// Derived from the listener config: the HTTPS listener when TLS is on
    /// (that is where a browser should land), the plaintext one otherwise.
    pub fn from_config(tls_enabled: bool, proxy_addr: &str, tls_addr: &str) -> Self {
        let (scheme, addr, default) = if tls_enabled {
            ("https", tls_addr, 443)
        } else {
            ("http", proxy_addr, 80)
        };
        Self {
            scheme,
            port: port_of(addr).filter(|p| *p != default),
        }
    }

    /// The URL for one route rule, or `None` if it names no host.
    ///
    /// A rule with only a `path_prefix` or a `host_suffix` is deliberately not
    /// linkable: neither names a single hostname a browser could be sent to.
    fn of(&self, rule: &crate::config::RouteRule) -> Option<String> {
        let host = rule.host.as_deref()?.trim();
        if host.is_empty() {
            return None;
        }
        let mut url = format!("{}://{host}", self.scheme);
        if let Some(port) = self.port {
            url.push_str(&format!(":{port}"));
        }
        // A host+path rule only matches under that prefix, so linking the bare
        // host would land on a 404 from this very deployment.
        if let Some(path) = &rule.path_prefix {
            url.push_str(path);
        }
        Some(url)
    }
}

/// The port from a `host:port` listen address, including `[::]:port`.
fn port_of(addr: &str) -> Option<u16> {
    let tail = match addr.rfind(']') {
        Some(end) => addr.get(end + 1..)?.strip_prefix(':')?,
        None => addr.rsplit_once(':')?.1,
    };
    tail.parse().ok()
}

/// The optional Basic-auth gate over the dashboard and `/metrics`.
///
/// Credentials are collapsed to the exact `Authorization` header they must
/// produce, computed once at startup, so verifying a request is a single
/// constant-time byte comparison — no per-request base64 decode, and no branch
/// on where the first mismatch is.
struct DashboardAuth {
    expected_header: String,
}

impl DashboardAuth {
    fn new(user: &str, password: &str) -> Self {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        Self {
            expected_header: format!("Basic {token}"),
        }
    }

    fn accepts(&self, header_value: Option<&str>) -> bool {
        header_value.is_some_and(|got| ct_eq(got.as_bytes(), self.expected_header.as_bytes()))
    }
}

/// Length-then-content comparison that doesn't short-circuit on the first
/// differing byte, so a matching prefix can't be timed out of the credential.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// HTML-escape a value bound for element text / a `<title>` — the display name
/// comes from an env var, so escape it rather than trusting it into markup.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[derive(Clone)]
struct AdminState {
    private_network_controller: Option<crate::config::PrivateNetworkController>,
    views: Option<Arc<crate::fleet::ViewStore>>,
    /// Background commands in sandboxes. Absent in tests that do not need them,
    /// where the routes answer 501.
    operations: Option<Arc<crate::operations::Operations>>,
    /// One-time transfer URLs for large files. Absent without
    /// `APP_LB_TRANSFER_URL`, where the routes answer 501.
    transfers: Option<Arc<crate::transfers::Transfers>>,
    /// Dials tunnel deployments' remote app-lbs. Absent where tunnels are not
    /// served (tests that do not need them), and the registration routes
    /// then answer 501.
    tunnels: Option<Arc<crate::tunnel_dialer::TunnelDialer>>,
    /// How many tunnels one namespace may hold (`APP_LB_TUNNELS_PER_NAMESPACE`).
    tunnels_per_namespace: usize,
    /// The shared fleet store, in fleet mode. Mutations are refused while it
    /// cannot be written, and a write it refuses answers 409 or 503.
    fleet_store: Option<Arc<crate::fleet_sync::Fleet>>,
    /// In fleet mode: forwards a call about another host's deployment, VM,
    /// operation or plugin there, merges listings, and places new pools
    /// (`fleet_admin`).
    fleet_admin: Option<Arc<crate::fleet_admin::FleetAdmin>>,
    /// In fleet mode: app-obs's alert rules and their send records, for
    /// `/fleet/obs-alerts` (`obs_alerts`).
    obs_alerts: Option<Arc<crate::obs_alerts::ObsAlerts>>,
    /// The last pull of the token authority's fleet tokens, if one is bound.
    token_sync: Arc<std::sync::Mutex<TokenSyncStatus>>,
    /// heyvm's image catalog as app-lb manages it; `None` in tests.
    images: Option<Arc<crate::images::ImageCatalog>>,
    /// The global artifact store `/namespaces/:name/artifacts` fronts, with
    /// the key only app-lb holds. `None` when `APP_LB_ARTIFACT_STORE` is unset.
    artifact_store: Arc<crate::store_gateway::StoreSlot>,
    /// Scheduled and manual wakes (`POST /deployments/:id/wake`); `None` in
    /// tests, where a wake is applied to this registry directly.
    wakes: Option<Arc<crate::wake_bus::Wakes>>,
    rollouts: Arc<crate::rollout::Rollouts>,
    registry: Arc<Registry>,
    autoscaler: Arc<Autoscaler>,
    metrics: Arc<Metrics>,
    /// The dashboard page with the display name substituted in, rendered once at
    /// startup. `Arc<str>` so cloning `AdminState` per request is a refcount bump.
    dashboard_html: Arc<str>,
    /// The directory shell, with the display name already substituted. Only
    /// `{{LEDE}}` and `{{CARDS}}` are left, and those are filled per request
    /// because the registry moves.
    directory_html: Arc<str>,
    /// `None` disables the gate — the dashboard and `/metrics` are then open.
    auth: Option<Arc<DashboardAuth>>,
    /// Whether `auth` actually gates the view tier. False when the operator
    /// runs their own sign-in (e.g. Google auth) in front of the dashboard:
    /// the browser-facing pages open up while the credential keeps guarding
    /// the CRUD tier and minting tokens. Meaningless when `auth` is `None`.
    gate_view: bool,
    /// When true, the gate also covers the deployment CRUD routes (reflected in
    /// `router`), so mutations and spec reads require the same credentials.
    gate_admin: bool,
    /// Process start (LB clock), so the dashboard can show how long the numbers
    /// have been accumulating.
    started_at: u64,
    /// Issued certificates, for `GET /certs`.
    certs: Arc<CertStore>,
    /// Where the theme cookie is written and under what name — from
    /// `APP_LB_UI_COOKIE_*`, else the fleet-wide `HEYO_UI_*`.
    ///
    /// Set it to the same realm as an `auth.cookie_domain` in the deployment
    /// specs and one choice of light or dark covers every app in the fleet,
    /// exactly as one sign-in does.
    ui_cookies: Arc<crate::heyo_ui::CookieConfig>,
    /// Stored secrets. Values enter through this API and never leave it.
    secrets: Arc<SecretStore>,
    /// This LB's public addresses, for `GET /ingress`.
    ingress: Arc<Ingress>,
    /// CI workflow objects. app-lb stores and serves them; the `ci`
    /// orchestrator polls them and does the building.
    workflows: Arc<crate::workflows::WorkflowStore>,
    /// Namespaces somebody declared on purpose. The ones deployments merely
    /// mention are not in here — `GET /namespaces` reports the union, and
    /// `declared` on each row is what tells them apart.
    namespaces: Arc<crate::namespaces::NamespaceStore>,
    /// Reusable, namespace-scoped auth providers. A deployment inherits one with
    /// `auth.provider_ref`; the proxy resolves it live. Managed through this API,
    /// walled by namespace exactly as `secrets` is.
    auth_providers: Arc<crate::auth_providers::AuthProviderStore>,
    /// App-tokens. Verified on every gated request, so reads are lock-free.
    tokens: Arc<crate::tokens::TokenStore>,
    /// Resolves bearers the Heyo auth service issued. `None` when
    /// `APP_LB_AUTH_URL` is unset, in which case a foreign bearer is simply
    /// an unknown credential.
    federated: Option<Arc<crate::federated::FederatedAuth>>,
    /// Runs image builds and host updates, and remembers what they did.
    jobs: Arc<Jobs>,
    /// Nudges the ACME manager to issue for a newly-registered hostname instead
    /// of waiting out its sweep interval. `None` when ACME is disabled.
    acme: Option<Arc<Notify>>,
    /// Counters for the app-obs log shipper. `None` when log shipping is off.
    obs: Option<Arc<crate::obs::Stats>>,
    /// Queues rejected credentials for analysis. `None` when `APP_LB_SIEM=0`.
    security: Option<crate::siem::SecuritySink>,
    /// Findings, for `GET /security`. `None` when `APP_LB_SIEM=0`.
    alerts: Option<Arc<crate::siem::AlertRing>>,
    /// Counters for the detection engine, reported beside `obs` on `/metrics`.
    siem: Option<Arc<crate::siem::SiemStats>>,
    /// The block rules the data plane enforces. Always present, unlike the SIEM:
    /// a rule an operator created must keep working whether or not detection is
    /// switched on.
    guard: Arc<crate::guard::Guard>,
    /// The SIEM console, with the display name already substituted.
    siem_html: Arc<str>,
    /// Per-sandbox disk inventory and reclamation. `None` when the daemon's data
    /// directory could not be resolved, which is the only way it is off.
    disks: Option<Arc<crate::disks::DiskStore>>,
    /// The disk console, with the display name already substituted.
    disks_html: Arc<str>,
    /// The built-in plugins and their records. Always present: the set is
    /// compiled in, and an empty set is a page that says so.
    plugins: Arc<crate::plugins::PluginHost>,
    /// The plugin console, with the display name already substituted.
    plugins_html: Arc<str>,
    /// A namespace's plugin list and one plugin's framed dashboard, with the
    /// display name already substituted; the namespace and plugin are filled
    /// per request.
    namespace_plugins_html: Arc<str>,
    plugin_frame_html: Arc<str>,
    /// The network topology console, with the display name already substituted.
    network_html: Arc<str>,
    /// The display name, for the top bar outside a namespace (`topbar.rs`).
    app_name: Arc<str>,
    /// How to turn a deployment's hostname into a link, given where the data
    /// plane actually listens.
    public_url: PublicUrl,
    /// The per-namespace event feed, read by `GET /feeds/:namespace` and
    /// written by the deployment lifecycle handlers.
    feed: Arc<crate::feed::Feed>,
    /// Base domain a hostless deployment's `<id>.<base>` route is built under,
    /// already resolved from config (explicit, else the first wildcard). `None`
    /// disables host synthesis. See [`assume_host`].
    deploy_base_domain: Option<Arc<str>>,
    /// `APP_LB_HOME_URL`: the Heyo front end a namespace user opens this
    /// dashboard from, linked when their session is refused or runs out. They
    /// cannot sign in here directly — see [`browser_login::handoff`].
    home_url: Option<Arc<str>>,
    /// What the dashboard's "Get started" card shows a namespace user, and the
    /// cap on the tokens such a user may mint. See `onboarding.rs`.
    onboarding: Arc<crate::onboarding::Onboarding>,
}

/// `APP_LB_HOME_URL`, when it is an absolute http(s) URL.
fn home_url_from_env() -> Option<Arc<str>> {
    let raw = std::env::var("APP_LB_HOME_URL").ok()?;
    let raw = raw.trim();
    if raw.is_empty() { return None; }
    match reqwest::Url::parse(raw) {
        // The parsed form, not the raw one: serialising percent-encodes
        // anything that could break out of the attribute or script string the
        // templates put it in.
        Ok(u) if matches!(u.scheme(), "https" | "http") => Some(Arc::from(u.as_str())),
        _ => {
            tracing::warn!(value = %raw, "ignoring APP_LB_HOME_URL: not an absolute http(s) URL");
            None
        }
    }
}

impl AdminState {
    /// Ask for an immediate ACME sweep. Issuance is asynchronous — the request
    /// that triggered this returns without waiting for a certificate.
    fn nudge_acme(&self) {
        if let Some(acme) = &self.acme {
            acme.notify_one();
        }
    }
}

pub struct AdminApi {
    addr: String,
    state: AdminState,
}

impl AdminApi {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        addr: String,
        registry: Arc<Registry>,
        autoscaler: Arc<Autoscaler>,
        metrics: Arc<Metrics>,
        name: String,
        dashboard_user: Option<String>,
        dashboard_password: Option<String>,
        gate_view: bool,
        gate_admin: bool,
        federated: Option<Arc<crate::federated::FederatedAuth>>,
        certs: Arc<CertStore>,
        acme: Option<Arc<Notify>>,
        secrets: Arc<SecretStore>,
        workflows: Arc<crate::workflows::WorkflowStore>,
        namespaces: Arc<crate::namespaces::NamespaceStore>,
        auth_providers: Arc<crate::auth_providers::AuthProviderStore>,
        tokens: Arc<crate::tokens::TokenStore>,
        jobs: Arc<Jobs>,
        obs: Option<Arc<crate::obs::Stats>>,
        siem: Option<&crate::siem::Siem>,
        guard: Arc<crate::guard::Guard>,
        disks: Option<Arc<crate::disks::DiskStore>>,
        public_url: PublicUrl,
        feed: Arc<crate::feed::Feed>,
        public_ips: &[std::net::IpAddr],
        deploy_base_domain: Option<String>,
        plugins: Arc<crate::plugins::PluginHost>,
    ) -> Self {
        let ingress = Arc::new(Ingress::from_ips(public_ips));
        // Render the display name into the page once; the placeholder appears in
        // both the <title> and the <h1>.
        let dashboard_html: Arc<str> =
            Arc::from(DASHBOARD_HTML.replace("{{APP_NAME}}", &html_escape(&name)));
        let directory_html: Arc<str> =
            Arc::from(DIRECTORY_HTML.replace("{{APP_NAME}}", &html_escape(&name)));
        let siem_html: Arc<str> = Arc::from(SIEM_HTML.replace("{{APP_NAME}}", &html_escape(&name)));
        let disks_html: Arc<str> =
            Arc::from(DISKS_HTML.replace("{{APP_NAME}}", &html_escape(&name)));
        let plugins_html: Arc<str> =
            Arc::from(PLUGINS_HTML.replace("{{APP_NAME}}", &html_escape(&name)));
        let namespace_plugins_html: Arc<str> =
            Arc::from(NAMESPACE_PLUGINS_HTML.replace("{{APP_NAME}}", &html_escape(&name)));
        let plugin_frame_html: Arc<str> =
            Arc::from(PLUGIN_FRAME_HTML.replace("{{APP_NAME}}", &html_escape(&name)));
        let network_html: Arc<str> =
            Arc::from(NETWORK_HTML.replace("{{APP_NAME}}", &html_escape(&name)));

        // The gate turns on as soon as a password is set; the username is
        // optional and defaults to "admin", so one env var is enough to secure
        // it and there is no "half-configured, silently open" state.
        let auth = dashboard_password.map(|password| {
            let user = dashboard_user.unwrap_or_else(|| "admin".to_string());
            tracing::info!(
                user = %user,
                dashboard = gate_view,
                admin_api = gate_admin,
                "dashboard credentials configured"
            );
            Arc::new(DashboardAuth::new(&user, &password))
        });
        if auth.is_none() {
            tracing::info!("dashboard auth disabled (set APP_LB_DASHBOARD_PASSWORD to enable)");
        }
        // main() rejects gate_admin without a password, so this can't be a
        // silently-open state; assert the invariant in case that check moves.
        debug_assert!(!gate_admin || auth.is_some(), "admin gate needs credentials");

        Self {
            addr,
            state: AdminState {
                private_network_controller: None,
                views: None,
                operations: None,
                transfers: None,
                tunnels: None,
                tunnels_per_namespace: crate::tunnel_dialer::per_namespace_limit(),
                fleet_store: None,
                obs_alerts: None,
                fleet_admin: None,
                token_sync: Default::default(),
                images: None,
                artifact_store: Arc::default(),
                wakes: None,
                rollouts: Arc::new(crate::rollout::Rollouts::new(registry.clone(), autoscaler.clone(), jobs.clone())),
                registry,
                autoscaler,
                metrics,
                dashboard_html,
                directory_html,
                auth,
                gate_view,
                gate_admin,
                federated,
                started_at: now_secs(),
                certs,
                acme,
                secrets,
                ingress,
                workflows,
                namespaces,
                auth_providers,
                tokens,
                jobs,
                obs,
                security: siem.map(|s| s.sink.clone()),
                alerts: siem.map(|s| s.ring.clone()),
                siem: siem.map(|s| s.stats.clone()),
                guard,
                siem_html,
                ui_cookies: Arc::new(crate::heyo_ui::CookieConfig::from_env("APP_LB")),
                disks,
                disks_html,
                plugins,
                plugins_html,
                namespace_plugins_html,
                plugin_frame_html,
                network_html,
                app_name: Arc::from(name.as_str()),
                public_url,
                feed,
                deploy_base_domain: deploy_base_domain
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(Arc::from),
                home_url: home_url_from_env(),
                onboarding: Arc::new(crate::onboarding::Onboarding::from_env()),
            },
        }
    }

    pub fn with_transfers(mut self, transfers: Option<Arc<crate::transfers::Transfers>>) -> Self {
        self.state.transfers = transfers;
        self
    }

    pub fn with_tunnel_dialer(mut self, dialer: Option<Arc<crate::tunnel_dialer::TunnelDialer>>) -> Self {
        self.state.tunnels = dialer;
        self
    }

    pub fn with_operations(mut self, operations: Arc<crate::operations::Operations>) -> Self {
        self.state.operations = Some(operations);
        self
    }

    pub fn with_views(mut self, views: Arc<crate::fleet::ViewStore>) -> Self {
        self.state.views = Some(views);
        self
    }

    pub fn with_fleet_store(mut self, fleet: Option<Arc<crate::fleet_sync::Fleet>>) -> Self {
        self.state.fleet_store = fleet;
        self
    }

    pub fn with_obs_alerts(mut self, alerts: Option<Arc<crate::obs_alerts::ObsAlerts>>) -> Self {
        self.state.obs_alerts = alerts;
        self
    }

    pub fn with_fleet_admin(mut self, admin: Option<Arc<crate::fleet_admin::FleetAdmin>>) -> Self {
        self.state.fleet_admin = admin;
        self
    }

    pub fn with_images(mut self, images: Arc<crate::images::ImageCatalog>) -> Self {
        self.state.images = Some(images);
        self
    }

    pub fn with_artifact_store(mut self, store: Arc<crate::store_gateway::StoreSlot>) -> Self {
        self.state.artifact_store = store;
        self
    }

    pub fn with_private_network_controller(mut self, config: Option<crate::config::PrivateNetworkController>) -> Self {
        self.state.private_network_controller = config;
        self
    }

    pub fn with_wakes(mut self, wakes: Arc<crate::wake_bus::Wakes>) -> Self {
        self.state.wakes = Some(wakes);
        self
    }
}

/// How a request was identified, and what that permits.
///
/// Placed in the request's extensions by the gate, so a handler that needs to
/// know who is asking can say so in its signature. Most do not: the gate itself
/// enforces both the tier and the deployment scope (see [`authorize`]), which
/// keeps the policy in one auditable place rather than in fifteen handlers where
/// exactly one would eventually be forgotten.
#[derive(Clone, Debug)]
pub(crate) enum Caller {
    /// No gate is configured. This build is not checking credentials at all.
    Ungated,
    /// The configured Basic credential. Unscoped by definition — it is the
    /// credential that *mints* tokens, so it necessarily outranks every token it
    /// could produce.
    Operator,
    /// An app-token, carrying its own scope.
    Token(Arc<crate::tokens::AppToken>),
    /// A bearer the Heyo auth service vouched for, carrying the namespaces it
    /// may reach and a tier per namespace. Confined unless the grant says
    /// `fleet:admin`. See `federated.rs`.
    Federated(Arc<crate::federated::Grant>),
}

impl Caller {
    /// Tier check with no particular target. A confined grant passes when
    /// *any* of its namespaces reaches `want`; the per-namespace answer is
    /// [`satisfies_in`](Self::satisfies_in), used once the target is known.
    fn satisfies(&self, want: crate::tokens::AdminScope) -> bool {
        match self {
            Self::Ungated | Self::Operator => true,
            Self::Token(t) => t.admin.satisfies(want),
            Self::Federated(g) => g.fleet || g.namespaces.values().any(|s| s.satisfies(want)),
        }
    }

    /// Tier check against the namespace the route acts on, when the gate
    /// knows it. A token's tier is uniform across its reach, so only a
    /// federated grant — which may be admin in one namespace and view in
    /// another — answers differently here.
    fn satisfies_in(&self, want: crate::tokens::AdminScope, ns: Option<&str>) -> bool {
        match (self, ns) {
            (Self::Federated(g), Some(ns)) if !g.fleet => {
                g.namespaces.get(ns).is_some_and(|s| s.satisfies(want))
            }
            _ => self.satisfies(want),
        }
    }

    /// Whether this caller may act on a deployment, given the namespace the
    /// registry says it lives in — `None` when the deployment does not exist.
    fn may_touch(&self, deployment: &str, namespace: Option<&str>) -> bool {
        match self {
            Self::Ungated | Self::Operator => true,
            Self::Token(t) => match (&t.namespace, namespace) {
                (None, _) => t.allows(deployment),
                (Some(_), Some(ns)) => t.admits(deployment, ns),
                // No such deployment, so no namespace to check against. A
                // namespace token cannot be shown to own it, so it does not —
                // the 403 costs nothing (the handler would 404) and never
                // confirms or denies that the id exists.
                (Some(_), None) => false,
            },
            Self::Federated(g) => {
                g.fleet || namespace.is_some_and(|ns| g.namespaces.contains_key(ns))
            }
        }
    }

    /// Whether this caller is behind a namespace wall — one namespace for a
    /// token, any number for a federated grant. The routes that are about the
    /// whole fleet are closed to a confined caller; `/deployments` narrows
    /// itself instead.
    fn confined(&self) -> bool {
        match self {
            Self::Ungated | Self::Operator => false,
            Self::Token(t) => t.namespace.is_some(),
            Self::Federated(g) => !g.fleet,
        }
    }

    /// Whether this caller may read a namespace-wide surface — the event feed.
    /// An unconfined token needs fleet scope: "which namespaces exist and what
    /// happens in them" is fleet information.
    fn reaches_namespace(&self, ns: &str) -> bool {
        match self {
            Self::Ungated | Self::Operator => true,
            Self::Token(t) => match &t.namespace {
                Some(own) => own == ns,
                None => t.covers_fleet(),
            },
            Self::Federated(g) => g.fleet || g.namespaces.contains_key(ns),
        }
    }

    /// Whether this caller may *see* a deployment on the views that narrow
    /// themselves (the directory, `/metrics`, `/security`) rather than refuse.
    fn may_view(&self, deployment: &str, namespace: &str) -> bool {
        match self {
            Self::Ungated | Self::Operator => true,
            Self::Token(t) => t.admits(deployment, namespace),
            Self::Federated(_) => self.reaches_namespace(namespace),
        }
    }

    /// Whether this caller may use a route that is not about any one deployment
    /// — creating one, listing them all, reading the secret store.
    fn covers_fleet(&self) -> bool {
        match self {
            Self::Ungated | Self::Operator => true,
            Self::Token(t) => t.covers_fleet(),
            Self::Federated(g) => g.fleet,
        }
    }

    /// The deployments this caller may see, or `None` for all of them. Used to
    /// narrow `/metrics` rather than to refuse it: a token scoped to one sandbox
    /// should be able to watch that sandbox.
    fn visible(&self) -> Option<&[String]> {
        match self {
            Self::Ungated | Self::Operator => None,
            Self::Token(t) if t.covers_fleet() => None,
            Self::Token(t) => Some(&t.deployments),
            // A grant names namespaces, never ids; `visible_ids` resolves it
            // against the registry the way a namespace token is resolved.
            Self::Federated(_) => None,
        }
    }

    /// Whether this caller administers *all* of `ns` — the bar for handling
    /// that namespace's tokens. A namespace token narrowed to a few
    /// deployments does not clear it: anything it minted would reach the rest
    /// of the room, and a credential must never mint one wider than itself.
    fn administers_namespace(&self, ns: &str) -> bool {
        use crate::tokens::AdminScope;
        match self {
            Self::Ungated | Self::Operator => true,
            Self::Token(t) if t.covers_fleet() => t.admin == AdminScope::Admin,
            Self::Token(t) => {
                t.namespace.as_deref() == Some(ns)
                    && t.admin == AdminScope::Admin
                    && (t.deployments.is_empty() || t.deployments.iter().any(|d| d == "*"))
            }
            Self::Federated(g) => {
                g.fleet || g.namespaces.get(ns).is_some_and(|s| *s == AdminScope::Admin)
            }
        }
    }

    /// The caller's email, when its credential carries one: a federated
    /// session does, a token does not.
    fn email(&self) -> Option<String> {
        match self {
            Self::Federated(g) => g.subject.email.clone(),
            _ => None,
        }
    }

    /// Who this caller is, for the record a token it mints keeps. `None` for
    /// the operator, whose tokens have always gone unattributed.
    fn principal(&self) -> Option<String> {
        match self {
            Self::Ungated | Self::Operator => None,
            Self::Token(t) => Some(format!("token:{}", t.id)),
            Self::Federated(g) => Some(format!("user:{}", g.subject.user_id)),
        }
    }

    /// The single namespace this caller is confined to, when it reaches exactly
    /// one — the namespace a deployment spec may omit and have filled in. A
    /// namespace token always has exactly one; a federated grant may name
    /// several, so it qualifies only when it names one. An unconfined or
    /// fleet caller has no single namespace to assume, so it gets `None` and the
    /// spec keeps whatever it said (`default` when it said nothing).
    fn sole_namespace(&self) -> Option<&str> {
        match self {
            Self::Ungated | Self::Operator => None,
            Self::Token(t) => t.namespace.as_deref(),
            Self::Federated(g) if !g.fleet && g.namespaces.len() == 1 => {
                g.namespaces.keys().next().map(String::as_str)
            }
            Self::Federated(_) => None,
        }
    }
}

/// The deployment ids `caller` may see, or `None` for all of them.
///
/// [`Caller::visible`] resolved against the registry: a namespace wall names no
/// ids of its own, so the ids behind it have to be looked up at the moment of
/// asking. Every self-narrowing view goes through here so a namespace token and
/// a deployment-list token narrow the same way.
fn visible_ids(state: &AdminState, caller: Option<&Caller>) -> Option<Vec<String>> {
    let caller = caller?;
    if caller.confined() {
        return Some(
            state
                .registry
                .deployments()
                .values()
                .filter(|d| caller.may_view(&d.spec.id, &d.spec.namespace))
                .filter(|d| !state.registry.company_deletions.blocks(&d.spec))
                .map(|d| d.spec.id.clone())
                .collect(),
        );
    }
    caller.visible().map(<[String]>::to_vec)
}

/// Routes that are not about a single deployment but that a deployment-scoped
/// token may still reach, because the handler narrows the answer to that token's
/// scope instead of refusing it.
fn narrows_itself(matched: &str) -> bool {
    // `/siem` is here for the same reason `/dashboard` is: it is a static page
    // that narrows itself from `/security`, so a deployment-scoped token should
    // get the console rather than a 403. `/security/rules` is deliberately
    // absent — a scoped token has no business arming a fleet-wide block.
    // `/ingress` narrows nothing, but it holds nothing to narrow: the LB's
    // public addresses are what every hostname it routes already resolves to.
    // `/namespaces` narrows through `may_view`, exactly as `/metrics` does — it
    // is the deployment directory regrouped, so refusing a scoped token here
    // while handing it the directory would be a wall with a door beside it.
    // `/whoami` is the extreme case of narrowing: it answers only about the
    // credential presented, so there is nothing there for a scoped token to
    // reach past. Refusing it as "fleet-wide" would deny a caller the one fact
    // it already holds, which is how a token's own scope became undiscoverable
    // without a *second*, wider credential to list tokens with.
    matches!(
        matched,
        "/" | "/metrics"
            | "/capacity"
            | "/dashboard"
            | "/security"
            | "/siem"
            | "/ingress"
            | "/network"
            | "/namespaces"
            | "/auth-providers"
            | "/whoami"
            | "/onboarding"
            | "/disks"
    )
}

/// The secret store's routes, which are walled by namespace in their handlers.
fn is_secret_route(matched: &str) -> bool {
    matches!(matched, "/secrets" | "/secrets/:id")
}

/// The auth-provider routes, walled by namespace in their handlers for the same
/// reason the secret ones are: for `POST /auth-providers` the namespace is in
/// the body, and for the item routes it is a path parameter the gate does not
/// read, so the handler checks reach rather than the gate. `GET /auth-providers`
/// is handled by `narrows_itself` instead, like `/secrets` on `GET`.
fn is_auth_provider_route(matched: &str) -> bool {
    matches!(matched, "/auth-providers" | "/auth-providers/:namespace/:name")
}

/// The app-token routes, walled by namespace in their handlers: a confined
/// caller may mint, list, re-scope and revoke only tokens confined to a
/// namespace it administers. See [`confine_new_token`].
fn is_token_route(matched: &str) -> bool {
    matches!(matched, "/tokens" | "/tokens/:id")
}

/// Fleet reads a namespace-confined caller may reach with `?namespace=`. The
/// handler checks the namespace against the caller's reach and restricts the
/// fan-out to gateways that take the caller's own identity. `/fleet`,
/// `/fleet/network` and `/services` stay fleet-wide only.
fn is_fleet_namespace_route(matched: &str) -> bool {
    matches!(matched, "/fleet/deployments" | "/fleet/gateways/:id/metrics")
}

/// The deployment a matched route acts on, if it acts on one.
///
/// Read off the *matched* path rather than the raw URI so this cannot be fooled
/// by a path that merely looks like a deployment route, and the id is then taken
/// positionally from the real path — every such route is `/deployments/:id/…`,
/// so the id is always the second segment.
fn deployment_of<'a>(matched: &str, path: &'a str) -> Option<&'a str> {
    if matched != "/deployments/:id" && !matched.starts_with("/deployments/:id/") {
        return None;
    }
    path.split('/').nth(2).filter(|s| !s.is_empty())
}

/// The one refusal for "this credential has no business with that deployment".
///
/// Shared between the gate and the handlers that decide the same thing later
/// with more context, so every route answers a caller identically whether the id
/// exists, belongs to another namespace, or was never registered at all. Naming
/// only the id the caller supplied is the point: anything drawn from the
/// registry would describe a resource they cannot see.
fn out_of_scope(id: &str) -> String {
    format!("this token is not scoped to deployment \"{id}\"")
}

/// `Bearer <token>`, if that is what was presented.
fn bearer(header: Option<&str>) -> Option<&str> {
    let raw = header?.strip_prefix("Bearer ")?.trim();
    (!raw.is_empty()).then_some(raw)
}

/// `?app_token=…`, accepted on the shell route and nowhere else.
///
/// A credential in a URL is worse than one in a header — it lands in access
/// logs, proxy logs and browser history — so this exists for exactly one reason:
/// a browser's `WebSocket` constructor cannot set headers, and a query parameter
/// is the only thing it *can* carry. Every other route can use a header, so
/// every other route must.
fn ws_query_token(matched: &str, query: Option<&str>) -> Option<String> {
    if matched != "/deployments/:id/shell" {
        return None;
    }
    form_urlencoded::parse(query?.as_bytes())
        .find(|(k, _)| k == "app_token")
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty())
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        // Two schemes, one header line each. Both are advertised, but they must
        // be separate `WWW-Authenticate` lines rather than one comma-joined
        // value: the combined form (`Basic …, Bearer`) is legal per RFC 7235 but
        // ambiguous to parse, and Chrome chokes on the trailing bare `Bearer`
        // token and suppresses its native Basic login prompt entirely — the user
        // lands on the raw 401 body instead of a sign-in dialog. Firefox parses
        // the combined line leniently, which is why it only broke on Chrome.
        //
        // `AppendHeaders` is load-bearing: a plain array of tuples *inserts*
        // into the header map, so the second `WWW-Authenticate` would replace
        // the first and the response would advertise only `Bearer` — no Basic
        // challenge, no browser prompt, same raw-401 symptom as the bug above.
        AppendHeaders([
            (
                header::WWW_AUTHENTICATE,
                "Basic realm=\"app-lb dashboard\", charset=\"UTF-8\"",
            ),
            (header::WWW_AUTHENTICATE, "Bearer"),
        ]),
        "authentication required\n",
    )
        .into_response()
}

/// A 403 rather than a 401: the credential was good, the scope was not, and
/// re-presenting it will not help. The message names the missing scope, because
/// the alternative is somebody rotating a working token trying to fix a
/// permission problem.
fn forbidden(detail: impl Into<String>) -> Response {
    err(StatusCode::FORBIDDEN, detail).into_response()
}

/// What the gate decided about one request.
#[derive(Debug)]
enum Verdict {
    Allow(Caller),
    /// No usable credential. Answered with a challenge.
    Unauthorized,
    /// The credential was good and the scope was not.
    Forbidden(String),
}

/// Everything the gate needs to know about a request, as plain data.
///
/// A struct rather than a borrowed `Request` so the decision is a pure function
/// — the same shape `auth.rs` uses for the data-plane gate, and for the same
/// reason: authorization logic that can only be exercised through a live socket
/// is authorization logic that does not get exercised.
struct Presented<'a> {
    /// The `Authorization` header, verbatim.
    header: Option<&'a str>,
    /// The route pattern axum matched, e.g. `/deployments/:id/exec`.
    matched: Option<&'a str>,
    /// The concrete request path.
    path: &'a str,
    query: Option<&'a str>,
    /// The namespace of the deployment the path names, when it names one that
    /// exists. Resolved by [`authorize`] from the registry, so the decision
    /// itself stays a pure function.
    target_namespace: Option<&'a str>,
    /// What the auth service said about a foreign bearer, when federation is
    /// configured and the bearer is not a local token. Resolved by
    /// [`authorize`] for the same reason `target_namespace` is: the lookup
    /// is async and remote, and the decision should be neither.
    federated: Option<Arc<crate::federated::Grant>>,
}

/// Hold a federated grant to the owners this app-lb has recorded.
///
/// The auth service names each namespace in a grant together with the account
/// that owns it. app-lb keys everything by the name alone, so a name the auth
/// service freed and handed to another account would otherwise open whatever
/// the first owner left here — deployments, secrets, tokens, logs. For every
/// namespace in the grant:
///
/// - an owner is recorded and the auth service names the same one: kept;
/// - an owner is recorded and the auth service names another, or none: the
///   namespace is dropped from the grant, and the refusal logged;
/// - no owner is recorded and the auth service names one: kept, and that
///   owner recorded, which is how a namespace is claimed;
/// - neither: kept. An auth service that predates `namespaces[]` names no
///   owners, and there is nothing to hold it to.
///
/// A `fleet:admin` grant is not confined to namespaces and passes untouched.
/// `default` is never claimed: it is everyone's.
pub(crate) fn bind_grant(
    store: &crate::namespaces::NamespaceStore,
    grant: Arc<crate::federated::Grant>,
) -> Arc<crate::federated::Grant> {
    if grant.fleet {
        return grant;
    }
    let mut dropped: Vec<&str> = Vec::new();
    for ns in grant.namespaces.keys() {
        let recorded = store.get(ns).and_then(|s| s.owner_account.clone());
        let named = grant.accounts.get(ns);
        match (recorded.as_deref(), named) {
            (Some(r), Some(n)) if r == n => {}
            (Some(r), named) => {
                tracing::warn!(
                    namespace = %ns,
                    recorded_owner = %r,
                    named_owner = ?named,
                    user = %grant.subject.user_id,
                    "federated grant refused for a namespace recorded as another account's",
                );
                dropped.push(ns);
            }
            (None, Some(n)) if ns != crate::config::DEFAULT_NAMESPACE => claim_namespace(store, ns, n),
            (None, _) => {}
        }
    }
    if dropped.is_empty() {
        return grant;
    }
    let keep = |ns: &String| !dropped.contains(&ns.as_str());
    Arc::new(crate::federated::Grant {
        subject: grant.subject.clone(),
        namespaces: grant.namespaces.iter().filter(|(ns, _)| keep(ns)).map(|(k, v)| (k.clone(), *v)).collect(),
        accounts: grant.accounts.iter().filter(|(ns, _)| keep(ns)).map(|(k, v)| (k.clone(), v.clone())).collect(),
        fleet: false,
    })
}

/// Record `account` as the owner of `ns`, declaring the namespace if nothing
/// had. A failed write is logged and retried on the caller's next request: the
/// grant is still the auth service's word, so it is not refused for it.
fn claim_namespace(store: &crate::namespaces::NamespaceStore, ns: &str, account: &str) {
    if !crate::config::is_valid_namespace(ns) || !crate::config::is_valid_owner_account(account) {
        return;
    }
    let spec = match store.get(ns) {
        Some(existing) => crate::config::NamespaceSpec { owner_account: Some(account.to_string()), ..(*existing).clone() },
        None => crate::config::NamespaceSpec {
            name: ns.to_string(),
            description: None,
            created_at: now_secs(),
            hosts: Vec::new(),
            owner_account: Some(account.to_string()),
        },
    };
    match store.upsert(spec) {
        Ok(_) => tracing::info!(namespace = %ns, owner = %account, "namespace owner recorded"),
        Err(e) => tracing::warn!(namespace = %ns, error = %e, "could not record the namespace owner; will retry"),
    }
}

/// Decide whether a request gets through, and as whom.
///
/// Three credentials are accepted, in this order of precedence:
///
/// - the configured Basic username/password, which is unscoped,
/// - an app-token as `Authorization: Bearer applb_…` (or `?app_token=` on the
///   shell route only), which carries its own scope, and
/// - a bearer the Heyo auth service has already resolved to a grant
///   (`req.federated`), which is confined to the namespaces it names.
///
/// `auth: None` means no gate is configured and everything is permitted.
fn decide_access(
    auth: Option<&DashboardAuth>,
    tokens: &crate::tokens::TokenStore,
    req: &Presented<'_>,
    want: crate::tokens::AdminScope,
    now: u64,
) -> Verdict {
    let Some(auth) = auth else {
        return Verdict::Allow(Caller::Ungated);
    };

    let caller = if auth.accepts(req.header) {
        Some(Caller::Operator)
    } else {
        bearer(req.header)
            .map(str::to_owned)
            .or_else(|| ws_query_token(req.matched.unwrap_or_default(), req.query))
            .and_then(|raw| tokens.verify(&raw, now))
            .map(Caller::Token)
            .or_else(|| req.federated.clone().map(Caller::Federated))
    };

    let Some(caller) = caller else {
        return Verdict::Unauthorized;
    };

    // A tunnel token registers its tunnels and does nothing else: no other
    // route, and no tier — it holds none, which is what keeps it narrow.
    if let Caller::Token(t) = &caller
        && t.tunnel
    {
        let ns = req.matched.and_then(|m| namespace_tunnel_target(m, req.path));
        return match ns {
            Some(ns) if caller.reaches_namespace(ns) => Verdict::Allow(caller),
            _ => Verdict::Forbidden("a tunnel token can only register its own namespace's tunnels".into()),
        };
    }

    if !caller.satisfies_in(want, req.target_namespace) {
        return Verdict::Forbidden(
            match want {
                crate::tokens::AdminScope::Admin => {
                    "this token's admin scope is not `admin`, which this route requires"
                }
                _ => "this token has no admin scope, so it cannot read the admin API",
            }
            .into(),
        );
    }

    // Deployment scope. Every route is one of four things: about a named
    // deployment, about a namespace, able to narrow itself, or fleet-wide.
    if let Some(matched) = req.matched {
        match deployment_of(matched, req.path) {
            Some(id) if !caller.may_touch(id, req.target_namespace) => {
                return Verdict::Forbidden(out_of_scope(id));
            }
            None if private_networks::target(matched, req.path).is_some() => {
                if !caller.reaches_namespace(private_networks::target(matched, req.path).unwrap_or_default()) {
                    return Verdict::Forbidden("private network namespace is outside this credential's scope".into());
                }
            }
            None if namespace_artifact_target(matched, req.path).is_some() => {
                // The global artifact store, walled the same way: a namespace
                // token reaches its own namespace's artifacts and no other, and
                // the handler keeps every request under `<ns>/`. Writes also
                // need the whole namespace, which the handler checks.
                let ns = namespace_artifact_target(matched, req.path).unwrap_or_default();
                if !caller.reaches_namespace(ns) {
                    return Verdict::Forbidden(format!(
                        "this token cannot reach the \"{ns}\" namespace's artifacts"
                    ));
                }
            }
            None if namespace_tunnel_target(matched, req.path).is_some() => {
                let ns = namespace_tunnel_target(matched, req.path).unwrap_or_default();
                if !caller.reaches_namespace(ns) {
                    return Verdict::Forbidden(format!(
                        "this token cannot reach the \"{ns}\" namespace's tunnels"
                    ));
                }
            }
            None if namespace_plugin_target(matched, req.path).is_some() => {
                // Walled by the namespace in the path, like the feed below: a
                // namespace token reaches its own namespace's plugins and no
                // other, and a deployment-list token reaches none.
                let ns = namespace_plugin_target(matched, req.path).unwrap_or_default();
                if !caller.reaches_namespace(ns) {
                    return Verdict::Forbidden(format!(
                        "this token cannot reach the \"{ns}\" namespace's plugins"
                    ));
                }
            }
            None if matched == "/feeds/:namespace" => {
                // Namespace-scoped rather than fleet-scoped: the handler knows
                // which namespace from the path, and the check lives here so a
                // feed can never be read past a token's namespace wall.
                let ns = req.path.split('/').nth(2).unwrap_or_default();
                let ns = ns.strip_suffix(".xml").unwrap_or(ns);
                if !caller.reaches_namespace(ns) {
                    return Verdict::Forbidden(format!(
                        "this token cannot read the \"{ns}\" namespace feed"
                    ));
                }
            }
            // A namespace token may list and create deployments; the handlers
            // narrow the answer to its namespace (list) or refuse a spec that
            // names another one (create).
            None if matched == "/deployments" && caller.confined() => {}
            // Secrets live behind the same wall as deployments. The handlers
            // check the namespace each request names against the caller's
            // reach — the gate cannot, because for `/secrets` the namespace is
            // in the body or the query, not the path.
            None if is_secret_route(matched) && caller.confined() => {}
            // Auth providers, walled the same way: the `:namespace` is a path
            // parameter the gate does not read (and the body names it on
            // `POST`), so the handler measures the caller's reach against it.
            None if is_auth_provider_route(matched) && caller.confined() => {}
            // The workload rollup and gateway drill-down narrow to a namespace
            // the handler measures against the caller's reach, and then only
            // through gateways that take the caller's own identity.
            None if is_fleet_namespace_route(matched) && caller.confined() => {}
            // A namespace administrator mints and revokes that namespace's
            // tokens; the handlers keep every token they touch inside it.
            None if is_token_route(matched) && caller.confined() => {}
            // A job a namespace caller started (a pull, a build) is one it must
            // be able to watch. The handler answers 404 for a job whose
            // deployment the caller cannot touch, exactly as for one that
            // never existed; the job list stays fleet-wide.
            None if matched == "/jobs/:job_id" && caller.confined() => {}
            None if !narrows_itself(matched) && !caller.covers_fleet() => {
                // Named by what actually confines the caller: a namespace
                // token told it was "scoped to specific deployments" went
                // looking for a deployment list it never had.
                return Verdict::Forbidden(match caller.sole_namespace() {
                    Some(ns) => format!(
                        "this credential is confined to namespace \"{ns}\", and this route \
                         covers the whole fleet"
                    ),
                    None if caller.confined() => "this credential is confined to its \
                        namespaces, and this route covers the whole fleet"
                        .into(),
                    None => "this token is scoped to specific deployments, so it cannot use a \
                         fleet-wide route — mint one scoped to \"*\" if that is what you want"
                        .into(),
                });
            }
            _ => {}
        }
    }

    Verdict::Allow(caller)
}

/// Gate the protected routes when a credential is configured.
///
/// A `401` carries the `WWW-Authenticate` challenge so a browser shows its
/// native login prompt and caches the credentials for same-origin requests. A
/// bad *scope* is a `403` and says so.
async fn authorize(
    state: AdminState,
    mut req: Request,
    next: Next,
    want: crate::tokens::AdminScope,
) -> Response {
    let matched = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string());
    let browser_auth = match browser_session(&state, req.headers(), req.method()) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let browser_navigation = req.method() == axum::http::Method::GET
        && !req.headers().contains_key(header::AUTHORIZATION)
        && req.headers().get(header::ACCEPT).and_then(|h| h.to_str().ok()).is_some_and(|h| h.contains("text/html"));
    // A page's own `fetch` (Fetch Metadata says `dest: empty`). With browser
    // sessions on, its 401 must not advertise Basic: Chrome would answer with
    // a native password prompt over the page, where the page itself should be
    // saying the session ran out.
    let script_fetch = req.headers().get("sec-fetch-dest").and_then(|h| h.to_str().ok()) == Some("empty");
    let header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned).or(browser_auth);
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_owned);
    // Requires `into_make_service_with_connect_info` on the listener; without it
    // this is always `None` and every alert raised here loses its source.
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());

    // Resolved here rather than in `decide_access` so the decision stays pure.
    // Only consulted for a namespace-confined token, but cheap enough (one
    // lock-free registry read) to do unconditionally.
    let target_namespace = matched
        .as_deref()
        .and_then(|m| deployment_of(m, &path))
        .and_then(|id| state.registry.get(id).map(|d| d.spec.namespace.clone()).or_else(|| {
            // An erasure shard can use an anchor placed on another host. Its
            // namespace still comes from the registry, never the request body.
            (matched.as_deref() == Some("/deployments/:id/erasure"))
                .then(|| state.registry.foreign().get(id).map(|s| s.namespace.clone())).flatten()
        }))
        // A namespace's plugin routes act on the namespace in their path, so
        // a federated grant's tier is measured there — view in one namespace
        // must not post alerts in it because it is admin in another.
        .or_else(|| {
            matched
                .as_deref()
                .and_then(|m| {
                    namespace_plugin_target(m, &path).or_else(|| namespace_artifact_target(m, &path)).or_else(|| namespace_tunnel_target(m, &path)).or_else(|| private_networks::target(m, &path))
                })
                .map(str::to_owned)
        });

    // A foreign bearer is asked about only when federation is on, the gate is
    // on, and the local store does not already know the token — so a local
    // token never costs a round trip and a local token is always preferred.
    // Header only: the `?app_token=` query is for app-lb's own tokens.
    let now = now_secs();
    let federated = federated_grant(&state, header.as_deref(), now).await;

    let verdict = decide_access(
        state.auth.as_deref(),
        &state.tokens,
        &Presented {
            header: header.as_deref(),
            matched: matched.as_deref(),
            path: &path,
            query: query.as_deref(),
            target_namespace: target_namespace.as_deref(),
            federated,
        },
        want,
        now,
    );

    // A rejected credential was invisible before this: the gate answered 401 or
    // 403 and logged nothing, so a password spray against the dashboard left no
    // trace anywhere. The `tracing::warn!` earns its place independently of the
    // SIEM — it works with `APP_LB_SIEM=0`, and `obs::EventLayer` already ships
    // it to app-obs.
    let scheme = crate::siem::AuthScheme::of(header.as_deref());
    match verdict {
        Verdict::Allow(caller) => {
            // A federated caller is somebody else's user acting here; the
            // access log should say who, the way it says which token.
            if let Caller::Federated(g) = &caller {
                tracing::debug!(
                    path = %path,
                    user = %g.subject.user_id,
                    email = ?g.subject.email,
                    account = ?g.subject.account_id,
                    platform_role = ?g.subject.platform_role,
                    fleet = g.fleet,
                    namespaces = g.namespaces.len(),
                    "admin API request admitted for a federated caller",
                );
            }
            let audit = state.security.as_ref().map(|_| {
                (req.method().as_str().to_string(), caller.clone())
            });
            req.extensions_mut().insert(caller);
            let response = next.run(req).await;
            if let (Some(siem), Some((method, caller))) = (&state.security, audit)
                && response.status().is_success()
            {
                siem.observe_admin(crate::siem::AdminObs {
                    ts: crate::obs::now_millis(),
                    client: peer,
                    event: crate::siem::AdminEvent::of(&method, matched.as_deref().unwrap_or("")),
                    actor: Box::from(audit_actor(&caller)),
                    method: Box::from(method.as_str()),
                    path: Box::from(crate::obs::truncate(path.clone(), 256)),
                });
            }
            response
        }
        Verdict::Unauthorized => {
            tracing::warn!(
                path = %path,
                scheme = scheme.as_str(),
                client = ?peer,
                "admin API request rejected: no usable credential",
            );
            observe_auth_failure(&state, peer, &path, AuthAction::AdminRejected, scheme);
            if browser_navigation && state.gate_admin && state.federated.is_some() {
                return axum::response::Redirect::to("/login").into_response();
            }
            if script_fetch && state.gate_admin && state.federated.is_some() {
                return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "unauthorized\n")
                    .into_response();
            }
            unauthorized()
        }
        Verdict::Forbidden(detail) => {
            tracing::warn!(
                path = %path,
                scheme = scheme.as_str(),
                client = ?peer,
                detail = %detail,
                "admin API request rejected: credential is out of scope",
            );
            observe_auth_failure(&state, peer, &path, AuthAction::AdminScope, scheme);
            forbidden(detail)
        }
    }
}

/// Who an admin request was, for the audit rules: never a credential, and
/// clipped, since a token's name is free text.
fn audit_actor(caller: &Caller) -> String {
    let who = match caller {
        Caller::Ungated => "an ungated caller".to_string(),
        Caller::Operator => "the operator".to_string(),
        Caller::Token(t) => format!("token {:?} ({})", t.name, t.id),
        Caller::Federated(g) => match &g.subject.email {
            Some(e) => format!("{e} (federated)"),
            None => format!("user {} (federated)", g.subject.user_id),
        },
    };
    crate::obs::truncate(who, 128)
}

/// Queue one rejected credential for analysis, if the SIEM is running.
///
/// Never carries the credential — not the password, not the token, not a prefix
/// of either. Only the *scheme*, which is what separates token guessing from an
/// unauthenticated probe.
fn observe_auth_failure(
    state: &AdminState,
    peer: Option<std::net::IpAddr>,
    path: &str,
    action: AuthAction,
    scheme: crate::siem::AuthScheme,
) {
    if let Some(siem) = &state.security {
        siem.observe_auth(crate::siem::AuthObs {
            ts: crate::obs::now_millis(),
            client: peer,
            deployment: None,
            path: Box::from(path),
            action,
            scheme,
            subject: None,
        });
    }
}

/// The browser session standing in for an `Authorization` header, when
/// browser sign-in is on. `Err` is a session that is invalid or cross-origin.
#[allow(clippy::result_large_err)]
fn browser_session(state: &AdminState, headers: &axum::http::HeaderMap, method: &axum::http::Method) -> Result<Option<String>, Response> {
    if state.gate_admin && state.federated.is_some() && state.auth.is_some() {
        browser_login::session(headers, method)
            .map_err(|()| forbidden("invalid session or cross-origin session request"))
    } else {
        Ok(None)
    }
}

/// What federation says a bearer this server does not know is. Asked only
/// when federation and the gate are both on, and never for a local token.
async fn federated_grant(state: &AdminState, header: Option<&str>, now: u64) -> Option<Arc<crate::federated::Grant>> {
    match (state.federated.as_ref(), state.auth.as_ref(), bearer(header)) {
        (Some(f), Some(_), Some(raw))
            if !raw.starts_with(crate::federated::LOCAL_TOKEN_PREFIX)
                && state.tokens.verify(raw, now).is_none() =>
        {
            f.resolve(raw).await.map(|g| bind_grant(&state.namespaces, g))
        }
        _ => None,
    }
}

/// Fleet mode: before a call leaves this host (forwarded, or fanned out to
/// every member), it must carry a credential this host recognizes — tokens,
/// sessions and federation are fleet state, so this host can tell. Only "no
/// usable credential" is refused here; tier and scope are the home host's to
/// judge, and it does. Ungated tiers stay open, as they are locally: reads
/// follow `gate_view`, everything else `gate_admin`.
fn fleet_credential_check(state: &AdminState, req: &Request) -> impl std::future::Future<Output = Result<(), Response>> + Send + 'static {
    let state = state.clone();
    let prepared = fleet_credential_inputs(&state, req);
    async move {
        match prepared {
            Ok(None) => Ok(()),
            Ok(Some((header, path, query, peer))) => credential_verdict(&state, header, path, query, peer).await,
            Err(refused) => Err(refused),
        }
    }
}

type CredentialInputs = (Option<String>, String, Option<String>, Option<std::net::IpAddr>);

/// What [`fleet_credential_check`] decides on; `None` when the tier is ungated.
#[allow(clippy::result_large_err)]
fn fleet_credential_inputs(state: &AdminState, req: &Request) -> Result<Option<CredentialInputs>, Response> {
    let read = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    if !(if read { state.gate_view } else { state.gate_admin }) {
        return Ok(None);
    }
    // Everything the decision needs, taken before the first await: a
    // `&Request` held across one would make this middleware's future !Send.
    let header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or(browser_session(state, req.headers(), req.method())?);
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_owned);
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(a)| a.ip());
    Ok(Some((header, path, query, peer)))
}

async fn credential_verdict(
    state: &AdminState,
    header: Option<String>,
    path: String,
    query: Option<String>,
    peer: Option<std::net::IpAddr>,
) -> Result<(), Response> {
    let path = path.as_str();
    let now = now_secs();
    let federated = federated_grant(state, header.as_deref(), now).await;
    let verdict = decide_access(
        state.auth.as_deref(),
        &state.tokens,
        &Presented { header: header.as_deref(), matched: None, path, query: query.as_deref(), target_namespace: None, federated },
        crate::tokens::AdminScope::None,
        now,
    );
    if matches!(verdict, Verdict::Unauthorized) {
        let scheme = crate::siem::AuthScheme::of(header.as_deref());
        tracing::warn!(path = %path, scheme = scheme.as_str(), client = ?peer,
            "admin API request rejected before it left this host: no usable credential");
        observe_auth_failure(state, peer, path, AuthAction::AdminRejected, scheme);
        return Err(unauthorized());
    }
    Ok(())
}

async fn require_view_auth(State(state): State<AdminState>, req: Request, next: Next) -> Response {
    // `gate_view` off means the view tier behaves exactly as if no password
    // were set: the layer still runs (handlers keep their `Caller` extension,
    // now `Ungated`), the challenge never fires. Done by dropping `auth` here
    // rather than by skipping the layer so the two paths cannot drift.
    let state = if state.gate_view {
        state
    } else {
        AdminState { auth: None, ..state }
    };
    authorize(state, req, next, crate::tokens::AdminScope::View).await
}

async fn require_crud_auth(State(state): State<AdminState>, req: Request, next: Next) -> Response {
    authorize(state, req, next, crate::tokens::AdminScope::Admin).await
}

/// The lowest bar there is: a credential this server recognises, and no tier.
///
/// Only `/whoami` uses it, and the tier is `None` rather than `View` on
/// purpose. A token minted with `admin: none` — the shape an application is
/// handed to get past its own deployment's gate — is precisely the one whose
/// holder cannot work out why the admin API refuses them, so it is the one that
/// most needs to be able to ask. Requiring `view` here would leave exactly that
/// caller unable to discover the thing that would explain their 403s.
async fn require_any_credential(
    State(state): State<AdminState>,
    req: Request,
    next: Next,
) -> Response {
    authorize(state, req, next, crate::tokens::AdminScope::None).await
}

#[derive(Serialize)]
struct VmStatus {
    sandbox_id: String,
    addr: String,
    in_flight: usize,
    healthy: bool,
    draining: bool,
}

#[derive(Serialize)]
struct DeploymentStatus {
    rollout_revision: String,
    spec: DeploymentSpec,
    /// `"vm"` (managed pool) or `"static"` (fixed proxy_pass upstreams).
    kind: &'static str,
    desired_replicas: u32,
    ready: usize,
    pending: usize,
    total_in_flight: usize,
    vms: Vec<VmStatus>,
    /// VMs created or resumed but not yet past their health check, oldest
    /// first. A VM an `exec` woke is here, not in `vms`, until it is.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pending_vms: Vec<PendingVmView>,
    /// The deployment's workspace, when the spec declares one: which snapshot
    /// the pool runs from, whether the store has it, and what — if anything —
    /// is holding the pool at zero. See [`crate::workspace`].
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace: Option<crate::workspace::WorkspaceStatus>,
    /// For a site: whether its root on this host can serve anything, and if
    /// not, why. Reported on register and update too, so a spec pointing at a
    /// path that only exists on the caller's machine is noticed at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    site: Option<crate::site::RootStatus>,
    /// The rolling replacement in progress, or the last one. Absent for a
    /// deployment that has never rolled, so older payloads are unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    rollout: Option<RolloutView>,
    /// `scaling.schedules` with each one's next wake and current hold.
    /// Absent for a deployment with none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    schedules: Vec<ScheduleStatus>,
    /// When a manual wake holding the pool runs out (seconds since the
    /// epoch), while one is in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    woken_until: Option<u64>,
}

/// Where a deployment's rolling replacement stands, counted from the live
/// pool. See [`crate::deployment::RolloutProgress`].
#[derive(Serialize)]
struct RolloutView {
    /// The template revision being rolled to (and that new replicas boot).
    revision: String,
    strategy: &'static str,
    /// `progressing`, `paused` or `complete`.
    phase: &'static str,
    /// Why it paused, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// Replicas on the current revision, serving.
    updated: usize,
    /// Replicas of an older revision still taking traffic, or booting.
    stale: usize,
    /// Old replicas drained, finishing their in-flight work.
    draining: usize,
    started_at: u64,
    last_progress_at: u64,
}

fn rollout_view(d: &crate::deployment::Deployment) -> Option<RolloutView> {
    let progress = d.state().rollout_progress.clone()?;
    let backends = d.backends();
    let stale = |r: Option<String>| d.is_stale(r.as_deref());
    Some(RolloutView {
        revision: d.current_revision(),
        strategy: progress.strategy.as_str(),
        phase: progress.phase.as_str(),
        reason: match &progress.phase {
            crate::deployment::RolloutPhase::Paused { reason } => Some(reason.clone()),
            _ => None,
        },
        updated: backends.iter().filter(|b| !b.is_draining() && !stale(b.revision())).count(),
        stale: backends.iter().filter(|b| !b.is_draining() && stale(b.revision())).count()
            + d.pending().iter().filter(|p| stale(p.revision.clone())).count(),
        draining: backends.iter().filter(|b| b.is_draining() && stale(b.revision())).count(),
        started_at: progress.started_at,
        last_progress_at: progress.last_progress_at,
    })
}

fn is_default_namespace_str(ns: &String) -> bool {
    ns == crate::config::DEFAULT_NAMESPACE
}

/// The backend kind of a deployment, as a stable string for the API/dashboard.
fn deployment_kind(d: &crate::deployment::Deployment) -> &'static str {
    match d.spec.backend() {
        crate::config::Backend::Site => "site",
        crate::config::Backend::Upstreams if d.spec.tunnel.is_some() => "tunnel",
        crate::config::Backend::Upstreams => "static",
        crate::config::Backend::Vm => "vm",
    }
}

/// Which `POST` a deployment's code is redeployed with, if any.
///
/// At most one is ever configured, because validation refuses the combinations:
/// a `proxy_pass` upstream has no image to build, a microVM has no host
/// directory to run commands in, and a site takes one of `update`, `artifact`
/// or `build`. So this is one answer rather than three flags.
fn job_kind_of(spec: &DeploymentSpec) -> Option<&'static str> {
    if spec.build.is_some() {
        Some("build")
    } else if spec.artifact.is_some() {
        Some("pull")
    } else if spec.update.is_some() {
        Some("update")
    } else {
        None
    }
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

fn err(code: StatusCode, message: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    (
        code,
        Json(ApiError {
            error: message.into(),
        }),
    )
}

/// Start a mount pull if this deployment could not create a VM without one.
///
/// Registration and edits both call it, because a mount whose tree is not on
/// this host is not a degraded pool — it is *no* pool: the autoscaler refuses
/// the create rather than booting a guest without its data. Leaving that to an
/// operator to notice would make "register a deployment with mounts" a two-call
/// sequence whose second call is only discoverable from an error line.
///
/// Best-effort, and quiet when it does nothing. `AlreadyRunning` is the ordinary
/// outcome of editing a deployment twice while its first pull is still going,
/// and the pull already in flight is fetching the same trees; a real failure to
/// start is logged and shows up as an empty pool with the autoscaler saying
/// exactly why.
fn pull_mounts_if_needed(state: &AdminState, spec: &DeploymentSpec) {
    if !state.jobs.mounts_need_pulling(spec) {
        return;
    }
    match state.jobs.start_mount_pull(&spec.id, false) {
        Ok(record) => tracing::info!(
            deployment = %spec.id,
            job = %record.id,
            "mount pull started: this deployment declares mounts with no tree on this host",
        ),
        // One job per deployment at a time. If that job is itself the mount pull
        // this edit would have started, there is nothing to do; if it is a build,
        // nothing retries afterwards — the autoscaler's refusal to create says so
        // and names the endpoint that fixes it.
        Err(crate::jobs::StartError::AlreadyRunning(_)) => tracing::debug!(
            deployment = %spec.id,
            "another job holds this deployment's slot, so its mounts were not pulled",
        ),
        Err(e) => tracing::warn!(
            deployment = %spec.id,
            error = %e,
            "could not start the mount pull this deployment needs; its pool will stay empty \
             until one runs",
        ),
    }
}

fn status_of(state: &AdminState, d: &Arc<crate::deployment::Deployment>) -> DeploymentStatus {
    let backends = d.backends();
    DeploymentStatus {
        rollout_revision: d.state().rollout_revision.clone(),
        workspace: state.autoscaler.workspaces().status(d),
        site: d.spec.site.as_ref().map(crate::site::root_status),
        spec: d.spec.clone(),
        kind: deployment_kind(d),
        desired_replicas: d.desired_replicas(),
        ready: backends.len(),
        pending: d.pending().len(),
        total_in_flight: d.total_in_flight(),
        vms: backends
            .iter()
            .map(|b| VmStatus {
                sandbox_id: b.sandbox_id.clone(),
                addr: b.peer.clone(),
                in_flight: b.in_flight(),
                healthy: b.is_healthy(),
                draining: b.is_draining(),
            })
            .collect(),
        pending_vms: pending_vms_of(d),
        rollout: rollout_view(d),
        schedules: schedule_status_of(d),
        woken_until: d.demand_lease_until(crate::schedule::MANUAL_LEASE),
    }
}

fn schedule_status_of(d: &crate::deployment::Deployment) -> Vec<ScheduleStatus> {
    let now = now_secs();
    d.spec
        .scaling
        .schedules
        .iter()
        .map(|s| ScheduleStatus {
            name: s.name.clone(),
            cron: s.cron.clone(),
            timezone: s.timezone.clone(),
            awake_for_secs: s.awake_for_secs,
            next_wake_at: crate::schedule::next_wake(s, now as i64),
            holding_until: d.demand_lease_until(&format!("{}{}", crate::schedule::LEASE_PREFIX, s.name)),
        })
        .collect()
}

/// Live pool state for one deployment, as the dashboard shows it. Distinct from
/// the daemon's view: these are the LB's own gauges (in-flight, draining), not
/// anything the daemon reports.
#[derive(Serialize)]
struct PoolStatus {
    desired_replicas: u32,
    /// Total backends in the pool, draining ones included.
    ready: usize,
    /// Backends marked draining (still serving, taking nothing new).
    draining: usize,
    /// Booting VMs not yet routable.
    pending: usize,
    total_in_flight: usize,
    target_concurrency: u32,
    min_replicas: u32,
    max_replicas: u32,
    warm_pool: u32,
    /// Load against capacity: in-flight / (available VMs × target). `None` when
    /// there is no available capacity to divide by (an empty or all-draining
    /// pool), which the dashboard renders as "—" rather than a fake 0%.
    utilization: Option<f64>,
    /// Summed CPU% (percent-of-a-core) and RSS across the pool's VMs, `None`
    /// until the daemon reports usage for at least one of them.
    cpu_percent: Option<f64>,
    memory_bytes: Option<u64>,
    /// How long a booting VM gets before the autoscaler kills it; `0` means it
    /// waits indefinitely. Shown so a pending VM's age can be read against the
    /// deadline it is heading for rather than as a bare number.
    boot_timeout_secs: u64,
    /// How long a request waits on a cold start. The dashboard reads a pending
    /// VM's age against this: past it, the boot has already cost somebody a 503.
    cold_start_timeout_secs: u64,
    /// Failed boots in a row since the last VM that passed its health check.
    /// `0` for a healthy pool.
    boot_failures: u64,
    /// Seconds until the autoscaler may create a VM again, while the
    /// boot-failure backoff holds it off; `None` when it may create one now.
    /// Without this, a pool held off for most of an hour reads as `pending: 0,
    /// ready: 0` — indistinguishable from a platform that cannot boot at all.
    /// Any spec write (even a scaling patch that changes nothing) clears it.
    boot_backoff_secs: Option<u64>,
    /// The last failed boot's reason, in the daemon's words — a missing
    /// image, a guest that never answered health — until a VM passes its
    /// health check. Absent for a pool with nothing failing.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_boot_error: Option<BootErrorView>,
    /// Last 20 boot/create failures on this host, oldest first. Survives
    /// recovery, spec edits and restarts; independent of feed opt-in.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    boot_failure_history: Vec<crate::deployment::BootFailure>,
    /// What the pool waits on before it can create a VM: its image being
    /// pulled from the namespace's hub copy or built on this host.
    #[serde(skip_serializing_if = "Option::is_none")]
    image_wait: Option<String>,
    /// `scaling.schedules`, each with its next wake and the hold it has in
    /// force now. Absent for a deployment with no schedules.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    schedules: Vec<ScheduleStatus>,
    /// When a manual wake (`POST /deployments/:id/wake`) holding the pool
    /// runs out, seconds since the epoch; absent when none is in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    woken_until: Option<u64>,
}

/// One schedule's state, in [`PoolStatus::schedules`].
#[derive(Serialize)]
struct ScheduleStatus {
    name: String,
    cron: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
    awake_for_secs: u64,
    /// When the pool is next woken for it (seconds since the epoch: the next
    /// cron time less `lead_secs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    next_wake_at: Option<i64>,
    /// When the hold in force on this host ends, if one is.
    #[serde(skip_serializing_if = "Option::is_none")]
    holding_until: Option<u64>,
}

/// A VM that has been created but has not joined the pool.
///
/// Reported because a booting VM is otherwise a *count* only, and a count cannot
/// distinguish "a VM is 3 seconds into a normal boot" from "a VM has been failing
/// its health check for six minutes" — which is the difference between waiting and
/// having a broken guest.
#[derive(Serialize)]
struct PendingVmView {
    sandbox_id: String,
    /// Seconds since the daemon accepted the create call.
    age_secs: u64,
    /// The daemon's last reported status, absent before the first observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<heyo_sdk::SandboxStatus>,
}

#[derive(Serialize)]
struct VmView {
    sandbox_id: String,
    addr: String,
    in_flight: usize,
    healthy: bool,
    draining: bool,
    uptime_secs: u64,
    /// Latest per-VM sample from the daemon, `None` if not yet reported.
    cpu_percent: Option<f64>,
    memory_bytes: Option<u64>,
    /// The daemon-side proxy bind of this VM's port, when the deployment has
    /// `ingress.cloud` and the bind is in place: the subdomain the cloud's
    /// deployment URL fans out to. Absent otherwise, so the payload is
    /// unchanged for a deployment with no cloud URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    subdomain: Option<String>,
}

#[derive(Serialize)]
struct DeploymentView {
    id: String,
    /// The namespace the deployment belongs to. Omitted for `"default"`, so
    /// the payload is unchanged for a fleet that never uses namespaces.
    #[serde(skip_serializing_if = "is_default_namespace_str")]
    namespace: String,
    /// The heyo account this deployment's VMs are metered to, when app-lb
    /// knows it (see `DeploymentSpec::account_id`). Absent on a self-hosted
    /// app-lb, so the payload is unchanged there.
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    /// `"vm"` (managed pool) or `"static"` (proxy_pass). The dashboard renders
    /// the two differently — a static deployment hides scaling controls.
    kind: &'static str,
    /// For a static deployment, the configured upstream addresses; empty for a
    /// managed one.
    upstreams: Vec<String>,
    /// Whether any data-plane route points at this deployment. Agent sandboxes
    /// may be intentionally registered without a route and must not count as
    /// unavailable serving capacity in fleet status.
    routed: bool,
    /// Exact hostnames this deployment is routed on — `host` rules only, since a
    /// `host_suffix` names no single certificate subject and a `path_prefix` names
    /// no hostname at all. Reported so the dashboard can say which routed names
    /// have no certificate yet, which is otherwise a join nobody can make from
    /// `/certs` alone.
    hosts: Vec<String>,
    /// The same routes as URLs a browser can be sent to, scheme and non-default
    /// port included. Built here rather than in the page because the dashboard
    /// is served from the *admin* listener and knows nothing about the data
    /// plane's scheme or port — it would guess `http://host` for an app-lb
    /// serving HTTPS on 6189.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    urls: Vec<String>,
    /// For a site, the directory it serves and whether unmatched paths fall back
    /// to the index. Absent for every other kind, so the dashboard can tell the
    /// three apart from the payload alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    site_root: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    site_spa: bool,
    /// The deploy job this deployment accepts — `"build"` for a managed one with a
    /// `build` block, `"update"` for a static one with an `update` block, `None`
    /// when neither is configured and there is nothing to trigger.
    #[serde(skip_serializing_if = "Option::is_none")]
    job_kind: Option<&'static str>,
    pool: PoolStatus,
    vms: Vec<VmView>,
    /// Booting VMs, oldest first — the ones holding a cold start open.
    pending_vms: Vec<PendingVmView>,
    metrics: DeploymentMetricsSnapshot,
    /// See [`DeploymentStatus::rollout`].
    #[serde(skip_serializing_if = "Option::is_none")]
    rollout: Option<RolloutView>,
}

/// A rollup of pool gauges across every deployment, for the top-of-dashboard
/// totals.
#[derive(Serialize)]
struct FleetPool {
    deployments: usize,
    ready: usize,
    draining: usize,
    pending: usize,
    total_in_flight: usize,
}

#[derive(Serialize)]
struct MetricsResponse {
    generated_at: u64,
    uptime_secs: u64,
    /// Whole-host CPU/memory from the daemon.
    host: HostUsageSnapshot,
    fleet: FleetPool,
    /// All deployments' metrics merged. Includes history from deregistered
    /// deployments, so totals don't drop when one is removed.
    global: DeploymentMetricsSnapshot,
    /// Log-shipping counters, absent when it is off. Here because the pipeline
    /// drops rather than blocks by design, and a drop is only visible if
    /// somebody counts it — asking app-obs "are my logs arriving?" cannot
    /// distinguish a quiet deployment from a full queue.
    #[serde(skip_serializing_if = "Option::is_none")]
    obs: Option<crate::obs::ObsSnapshot>,
    /// Detection-engine counters and a live alert tally, absent when
    /// `APP_LB_SIEM=0`. On the *fast* poll rather than only on `/security` so an
    /// alert reaches the dashboard's stat tiles within two seconds, and so a
    /// dropping queue is visible next to `obs.dropped`, which fails the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    security: Option<SecuritySummary>,
    /// Whether app-lb can reach the VM daemon, and what it said if not.
    ///
    /// Fleet-wide and unconditional, unlike `obs`/`security`, because this one
    /// gates everything: `Autoscaler::reconcile` abandons the tick when the
    /// sandbox listing fails, so an unreachable daemon stops the entire control
    /// plane while every per-deployment number stays exactly where it was.
    daemon: crate::metrics::DaemonSnapshot,
    /// The slice of deployments this response carries. Scoped by the query
    /// parameters on `MetricsQuery` — at fleet scale the full list is megabytes,
    /// and the dashboard polls it every few seconds.
    deployments: Vec<DeploymentView>,
    /// How many deployments matched before `limit`/`offset`, so a client can
    /// page without guessing.
    matched: usize,
    /// How many deployments currently hold their own counters. Normally equal
    /// to the number registered; a number that climbs past it means retirement
    /// is not keeping up, which is the leak this used to have.
    tracked_deployments: usize,
    /// Sandboxes on the daemon's host that no deployment owns — created
    /// through the heyvm CLI, the cloud API or the desktop rather than by
    /// app-lb. They share the host's CPU and memory with every pool above, so
    /// a host that reads loaded against a half-empty pool table is explained
    /// here. Scoped like `deployments` (a namespace caller sees the ones
    /// billed to its own accounts), emptied by `summary=true` like the per-VM
    /// rows, and never paged: a host holds at most a few hundred.
    host_sandboxes: Vec<HostSandboxView>,
}

/// The three numbers the dashboard's alert tile needs, without the alert list.
///
/// Separate from [`SecurityResponse`] so the two-second metrics poll does not
/// carry a few hundred alerts it is not going to render.
#[derive(Serialize)]
struct SecuritySummary {
    /// Alerts currently held in the ring.
    open: usize,
    /// How many of those are high or critical — what the tile colours on.
    urgent: u64,
    /// Observations refused because the queue was full. Non-zero means detection
    /// is sampling rather than complete.
    dropped: u64,
    /// Whether the per-client table is full, which means the same thing for
    /// sources rather than for events.
    clients_at_capacity: bool,
    /// Block rules in force, and how many requests they have refused. On the
    /// summary because "we are blocking traffic" belongs next to "we are seeing
    /// attacks" — an operator who forgot a rule exists should trip over it here.
    rules: usize,
    blocked: u64,
}

/// `GET /security`.
///
/// Behind the same gate as `/metrics`, and deliberately: it enumerates attacker
/// addresses and the exact probes that reached the fleet.
#[derive(Serialize)]
struct SecurityResponse {
    generated_at: u64,
    /// `false` with an empty list when `APP_LB_SIEM=0`, rather than a 404. The
    /// dashboard has to be able to render "off"; a 404 is indistinguishable from
    /// an app-lb too old to have this route.
    enabled: bool,
    window_secs: u64,
    /// Newest first, which is the order the dashboard renders. Each carries its
    /// own `response` — the runbook and the ready-to-post rules — so the console
    /// never has to derive "and now what?" from the rule name in JavaScript.
    alerts: Vec<crate::siem::AlertView>,
    totals: crate::siem::SeverityTotals,
    /// The block rules in force. Served here rather than from a route of their
    /// own so the console renders findings and interventions from one fetch, and
    /// cannot show a stale rule list beside fresh alerts.
    rules: Vec<crate::guard::RuleView>,
    guard: crate::guard::GuardStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<crate::siem::SiemSnapshot>,
    /// Automated traffic — AI agents, AI labs' crawlers, search engines,
    /// scripts — per deployment, with whether each claim checked out against
    /// the operator's published ranges. Absent when `APP_LB_BOTS=0`.
    #[serde(skip_serializing_if = "Option::is_none")]
    bots: Option<crate::siem::BotTrafficView>,
}

/// Query parameters for `GET /security`.
#[derive(Debug, Default, Deserialize)]
struct SecurityQuery {
    /// Only alerts at or above this severity.
    severity: Option<String>,
    /// Only this rule, e.g. `auth.brute-force`.
    rule: Option<String>,
    /// Only alerts attributed to this deployment.
    deployment: Option<String>,
    /// Only alerts attributed to a deployment *in* this namespace.
    ///
    /// Resolved against the registry rather than read off the alert, because an
    /// alert records the deployment it was attributed to and nothing else — a
    /// namespace stamped at detection time would be a copy that goes stale the
    /// moment a deployment moves. This is a filter, never a widening: it can
    /// only narrow what the caller's own scope already admits.
    namespace: Option<String>,
    /// Only automated traffic of this class (`ai-crawler`, `ai-agent`, …):
    /// narrows the bot rows, and the alerts to the `bot.*` findings about it.
    class: Option<String>,
    limit: Option<usize>,
}

/// Query parameters for `GET /metrics`.
///
/// The unfiltered response used to be the only response. That is fine for a few
/// dozen services and untenable for thousands of sandboxes, where every poll
/// serialises every VM and every histogram. All fields are optional and the
/// defaults reproduce the old behaviour for small fleets.
#[derive(Debug, Default, Deserialize)]
struct MetricsQuery {
    /// Restrict to one deployment by id. The cheap path for "how is this one
    /// sandbox doing", which is the common question about a fleet.
    deployment: Option<String>,
    /// Restrict to deployments whose id starts with this. Sandbox ids are
    /// generated with a common prefix, so this is how a tenant is scoped.
    prefix: Option<String>,
    /// Restrict to one namespace. The customer-shaped filter: `prefix` is a
    /// convention, this is the wall.
    namespace: Option<String>,
    /// Drop the per-VM detail, keeping pool counts and metrics. The largest
    /// single saving: VM rows dominate the payload for a fleet at rest.
    #[serde(default)]
    summary: bool,
    /// Page size. Absent means no limit, which is what the dashboard sends for
    /// a small fleet.
    limit: Option<usize>,
    #[serde(default)]
    offset: usize,
}

fn pool_status_of(d: &Arc<crate::deployment::Deployment>) -> PoolStatus {
    let backends = d.backends();
    let draining = backends.iter().filter(|b| b.is_draining()).count();
    let available = backends.iter().filter(|b| b.is_available()).count();
    let total_in_flight = d.total_in_flight();
    let target = d.spec.scaling.target_concurrency.max(1) as usize;
    let capacity = available * target;
    let utilization = (capacity > 0).then(|| total_in_flight as f64 / capacity as f64);

    // Aggregate resource usage over the VMs the daemon has reported. `None` if
    // none have a sample yet, so the dashboard can distinguish "no data" from 0.
    let samples: Vec<(f64, u64)> = backends.iter().filter_map(|b| b.usage()).collect();
    let (cpu_percent, memory_bytes) = if samples.is_empty() {
        (None, None)
    } else {
        (
            Some(samples.iter().map(|(c, _)| c).sum()),
            Some(samples.iter().map(|(_, m)| m).sum()),
        )
    };

    PoolStatus {
        desired_replicas: d.desired_replicas(),
        ready: backends.len(),
        draining,
        pending: d.pending().len(),
        total_in_flight,
        target_concurrency: d.spec.scaling.target_concurrency,
        min_replicas: d.spec.scaling.min_replicas,
        max_replicas: d.spec.scaling.max_replicas,
        warm_pool: d.spec.scaling.warm_pool,
        utilization,
        cpu_percent,
        memory_bytes,
        boot_timeout_secs: d.spec.scaling.boot_timeout_secs,
        cold_start_timeout_secs: d.spec.scaling.cold_start_timeout_secs,
        boot_failures: d.boot_failure_streak(),
        boot_backoff_secs: d.boot_backoff_remaining(now_secs()),
        last_boot_error: d.last_boot_error().map(|(at, error)| BootErrorView { at, error }),
        boot_failure_history: d.state().boot_failure_history.clone(),
        image_wait: d.image_wait(),
        schedules: schedule_status_of(d),
        woken_until: d.demand_lease_until(crate::schedule::MANUAL_LEASE),
    }
}

#[derive(Debug, Serialize)]
struct BootErrorView {
    /// Seconds since the epoch.
    at: u64,
    error: String,
}

/// The booting VMs of a deployment, oldest first.
fn pending_vms_of(d: &Arc<crate::deployment::Deployment>) -> Vec<PendingVmView> {
    let mut views: Vec<PendingVmView> = d
        .pending()
        .iter()
        .map(|p| PendingVmView {
            sandbox_id: p.sandbox_id.clone(),
            age_secs: p.age_secs(),
            status: p.status.clone(),
        })
        .collect();
    // Oldest first: the one closest to its boot timeout is the one to look at.
    views.sort_by(|a, b| b.age_secs.cmp(&a.age_secs));
    views
}

/// The dashboard's data source: live pool gauges joined with accumulated
/// metrics, per deployment plus a global rollup.
async fn metrics_snapshot(
    State(state): State<AdminState>,
    Query(q): Query<MetricsQuery>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let deployments = state.registry.deployments();

    // A deployment-scoped token gets a *narrowed* answer rather than a 403: a
    // token minted to drive one sandbox should be able to watch that sandbox.
    // `None` means unscoped, which is the operator credential and the ungated
    // case both.
    let scope = visible_ids(&state, caller.as_ref().map(|c| &c.0));
    let scope = scope.as_deref();
    let in_scope = |id: &str| scope.is_none_or(|s| s.iter().any(|d| d == id));

    // The fleet rollup covers the whole registry, never the filter or the page.
    // It sits under "Host & fleet" alongside the global metrics, and a number
    // there that moved when somebody typed in the table's search box would be
    // describing the query rather than the system.
    //
    // "The whole registry" still means the whole *visible* registry: a scoped
    // token must not learn the size of the fleet from a total it can't itemise.
    //
    // A namespace is the one filter the rollup does follow. It is not a search
    // but which room the page is about — the dashboard opened on one namespace
    // shows that namespace's totals, not the host's.
    let in_namespace = |d: &crate::deployment::Deployment| q.namespace.as_ref().is_none_or(|ns| &d.spec.namespace == ns);
    let mut fleet = FleetPool {
        deployments: 0,
        ready: 0,
        draining: 0,
        pending: 0,
        total_in_flight: 0,
    };
    for d in deployments.values().filter(|d| in_scope(&d.spec.id) && in_namespace(d)) {
        let pool = pool_status_of(d);
        fleet.deployments += 1;
        fleet.ready += pool.ready;
        fleet.draining += pool.draining;
        fleet.pending += pool.pending;
        fleet.total_in_flight += pool.total_in_flight;
    }

    // Filter and page *before* building views: a view snapshots every VM and
    // every histogram, so the work skipped here is the work that made this
    // endpoint expensive.
    let mut selected: Vec<_> = deployments
        .values()
        .filter(|d| in_scope(&d.spec.id))
        .filter(|d| q.deployment.as_ref().is_none_or(|id| &d.spec.id == id))
        .filter(|d| q.prefix.as_ref().is_none_or(|p| d.spec.id.starts_with(p)))
        .filter(|d| q.namespace.as_ref().is_none_or(|ns| &d.spec.namespace == ns))
        .collect();
    selected.sort_by(|a, b| a.spec.id.cmp(&b.spec.id));

    let matched = selected.len();
    let page = selected
        .into_iter()
        .skip(q.offset)
        .take(q.limit.unwrap_or(usize::MAX));

    let views: Vec<DeploymentView> = page
        .map(|d| {
            let backends = d.backends();
            DeploymentView {
                id: d.spec.id.clone(),
                namespace: d.spec.namespace.clone(),
                account_id: d.spec.account_id.clone(),
                kind: deployment_kind(d),
                upstreams: d.spec.upstreams.clone(),
                routed: !d.spec.routes.is_empty(),
                hosts: d
                    .spec
                    .routes
                    .iter()
                    .filter_map(|r| r.host.clone())
                    .collect(),
                urls: d
                    .spec
                    .routes
                    .iter()
                    .filter_map(|r| state.public_url.of(r))
                    .collect(),
                site_root: d.spec.site.as_ref().map(|s| s.root.clone()),
                site_spa: d.spec.site.as_ref().is_some_and(|s| s.spa),
                job_kind: job_kind_of(&d.spec),
                pool: pool_status_of(d),
                // Skipped under `summary`: one row per VM is what makes this
                // response large, and the pool counts above already say how
                // many there are.
                vms: if q.summary {
                    Vec::new()
                } else {
                    backends
                        .iter()
                        .map(|b| {
                            let usage = b.usage();
                            VmView {
                                sandbox_id: b.sandbox_id.clone(),
                                addr: b.peer.clone(),
                                in_flight: b.in_flight(),
                                healthy: b.is_healthy(),
                                draining: b.is_draining(),
                                uptime_secs: b.uptime_secs(),
                                cpu_percent: usage.map(|(c, _)| c),
                                memory_bytes: usage.map(|(_, m)| m),
                                subdomain: b.bind(),
                            }
                        })
                        .collect()
                },
                pending_vms: if q.summary { Vec::new() } else { pending_vms_of(d) },
                metrics: state.metrics.deployment_snapshot(&d.spec.id),
                rollout: rollout_view(d),
            }
        })
        .collect();

    let now = now_secs();
    // For a scoped token the rollup is over what it can see, not over the fleet.
    // `global_snapshot` also folds in *retired* deployments' counters, which a
    // scoped caller has no business receiving.
    //
    // A caller behind a namespace wall sees its deployments and nothing about
    // the machines under them: not host CPU and memory, not the daemon's
    // health, not the collector's counters. A namespace is the product; which
    // server, and how many, is the platform's business. A deployment-list
    // token without a namespace keeps them, as before.
    let confined_caller = caller.as_ref().is_some_and(|c| c.0.confined());
    let (global, tracked) = match (scope, q.namespace.as_ref()) {
        (None, None) => (
            state.metrics.global_snapshot(),
            state.metrics.tracked_deployments(),
        ),
        // One namespace: its live deployments' counters, within what the
        // caller may see. Retired deployments' counters are the host's.
        (_, Some(_)) => {
            let mut merged = crate::metrics::DeploymentMetricsSnapshot::empty();
            let mut n = 0;
            for d in deployments.values().filter(|d| in_scope(&d.spec.id) && in_namespace(d)) {
                merged.merge(&state.metrics.deployment_snapshot(&d.spec.id));
                n += 1;
            }
            (merged, n)
        }
        (Some(ids), None) => {
            let mut merged = crate::metrics::DeploymentMetricsSnapshot::empty();
            for id in ids {
                merged.merge(&state.metrics.deployment_snapshot(id));
            }
            (merged, ids.len())
        }
    };
    Json(MetricsResponse {
        generated_at: now,
        uptime_secs: now.saturating_sub(state.started_at),
        host: if confined_caller { Default::default() } else { state.metrics.host_snapshot() },
        fleet,
        global,
        obs: if confined_caller { None } else { state.obs.as_ref().map(|o| o.snapshot()) },
        security: security_summary(&state, scope, q.namespace.as_deref()),
        daemon: if confined_caller { Default::default() } else { state.metrics.daemon_snapshot() },
        deployments: views,
        matched,
        tracked_deployments: tracked,
        host_sandboxes: if q.summary {
            Vec::new()
        } else {
            visible_host_sandboxes(
                &state.metrics.host_sandboxes(),
                caller.as_ref().map(|c| &c.0),
                q.namespace.as_deref(),
            )
        },
    })
}

/// The unowned sandboxes on the host that `caller` may see.
///
/// A host sandbox lives in no namespace, so the wall that scopes deployments
/// has nothing to place it by. What it has is an *account* — the one the
/// daemon bills it to — and that is what a federated caller is narrowed by:
/// the accounts behind the namespaces they hold, or behind the one namespace
/// a `namespace=` query names (which is how every request through the cloud
/// door arrives). A deployment- or namespace-scoped app-token sees none: a
/// key minted to drive one deployment has no claim on the host's other
/// tenants. Everyone unconfined sees the whole host, which is the operator's
/// dashboard.
fn visible_host_sandboxes(
    all: &[HostSandboxView],
    caller: Option<&Caller>,
    namespace: Option<&str>,
) -> Vec<HostSandboxView> {
    // `None` is "no narrowing"; `Some(set)` keeps sandboxes billed to a
    // listed account and drops the unattributed rest.
    let accounts: Option<std::collections::BTreeSet<&str>> = match caller {
        None | Some(Caller::Ungated) | Some(Caller::Operator) => None,
        Some(Caller::Token(t)) if t.covers_fleet() => None,
        Some(Caller::Token(_)) => return Vec::new(),
        Some(Caller::Federated(g)) => match namespace {
            // A fleet grant is not confined; the query narrows it only when
            // the auth service said who owns that namespace.
            Some(ns) if g.fleet => g.accounts.get(ns).map(|a| [a.as_str()].into()),
            Some(ns) if g.namespaces.contains_key(ns) => {
                Some(g.account_for(ns).into_iter().collect())
            }
            // A namespace they do not hold: nothing, not everything.
            Some(_) => return Vec::new(),
            None if g.fleet => None,
            None => Some(
                g.accounts
                    .values()
                    .map(String::as_str)
                    .chain(g.subject.account_id.as_deref())
                    .collect(),
            ),
        },
    };
    all.iter()
        .filter(|s| {
            accounts.as_ref().is_none_or(|allowed| {
                s.account_id.as_deref().is_some_and(|a| allowed.contains(a))
            })
        })
        .cloned()
        .collect()
}

/// The alert tile's numbers. Fleet-wide regardless of a search filter, as
/// `host`/`fleet`/`global` are — a filter narrows the table, not the system.
///
/// But not regardless of who is asking or which namespace the page is about.
/// The tile has to count what the Security card beside it lists, which is
/// `/security` narrowed to the caller's `scope` and to `namespace`; otherwise a
/// brand-new namespace's dashboard shows the fleet's alert count over an empty
/// list, and a namespace admin learns how much the rest of the fleet is being
/// attacked. Narrowed the same way: an alert counts only when it names a
/// deployment in both, so an unattributed alert is nobody's but the operator's.
/// A scoped caller also gets no pipeline counters, as `/security` withholds
/// `stats`, and only the block rules it may see.
fn security_summary(
    state: &AdminState,
    scope: Option<&[String]>,
    namespace: Option<&str>,
) -> Option<SecuritySummary> {
    let (ring, stats) = (state.alerts.as_ref()?, state.siem.as_ref()?);
    let now = now_secs();
    let g = state.guard.stats(now);
    if scope.is_none() && namespace.is_none() {
        let totals = ring.totals();
        let s = stats.snapshot();
        return Some(SecuritySummary {
            open: ring.len(),
            urgent: totals.high + totals.critical,
            dropped: s.dropped,
            clients_at_capacity: s.clients_at_capacity,
            rules: g.rules,
            blocked: g.blocked,
        });
    }
    let ns_ids: Option<Vec<String>> = namespace.map(|ns| {
        state
            .registry
            .deployments()
            .values()
            .filter(|d| d.spec.namespace == ns)
            .map(|d| d.spec.id.clone())
            .collect()
    });
    let (open, urgent) = count_visible_alerts(&ring.recent(usize::MAX), scope, ns_ids.as_deref());
    let (dropped, clients_at_capacity, rules, blocked) = if scope.is_some() {
        (0, false, visible_rules(state, scope, now).len(), 0)
    } else {
        let s = stats.snapshot();
        (s.dropped, s.clients_at_capacity, g.rules, g.blocked)
    };
    Some(SecuritySummary { open, urgent, dropped, clients_at_capacity, rules, blocked })
}

/// `(open, urgent)` over the alerts that name a deployment in both `scope` and
/// `ns_ids` (`None` is no limit); urgent is high or critical.
fn count_visible_alerts(
    alerts: &[crate::siem::Alert],
    scope: Option<&[String]>,
    ns_ids: Option<&[String]>,
) -> (usize, u64) {
    let within = |ids: Option<&[String]>, d: &str| ids.is_none_or(|ids| ids.iter().any(|id| id == d));
    let (mut open, mut urgent) = (0, 0);
    for a in alerts {
        let Some(d) = a.deployment.as_deref() else { continue };
        if within(scope, d) && within(ns_ids, d) {
            open += 1;
            if a.severity >= crate::siem::Severity::High {
                urgent += 1;
            }
        }
    }
    (open, urgent)
}

/// The rules a caller may see.
///
/// Narrowed the same way alerts are: a deployment-scoped token sees the rules
/// that name its own deployment and nothing else. A fleet-wide block is fleet
/// information — it says which addresses are considered hostile, which is the
/// same disclosure the alert list is gated for.
fn visible_rules(
    state: &AdminState,
    scope: Option<&[String]>,
    now: u64,
) -> Vec<crate::guard::RuleView> {
    let enforcing = state.guard.enforcing();
    state
        .guard
        .list()
        .into_iter()
        .filter(|r| match scope {
            None => true,
            Some(ids) => r
                .deployment()
                .is_some_and(|d| ids.iter().any(|id| id == d)),
        })
        // `report`, not `view`: the console charts each rule's recent hits, and
        // that series is what answers "is this rule still doing anything, or am
        // I paying for a branch on every request for nothing?".
        .map(|r| r.report(enforcing, now))
        .collect()
}

/// `GET /security` — the findings, newest first.
///
/// Narrowed for a deployment-scoped token exactly as `/metrics` is, with one
/// extra rule: alerts carrying no deployment are dropped for such a caller.
/// Those are the admin-plane and unrouted-traffic findings, and the set of
/// addresses attacking the LB itself is fleet information a sandbox-scoped token
/// has no business reading.
async fn security_snapshot(
    State(state): State<AdminState>,
    Query(q): Query<SecurityQuery>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let now = now_secs();
    let scope = visible_ids(&state, caller.as_ref().map(|c| &c.0));
    let scope = scope.as_deref();

    // Drop rules that have run out on the way past. Expiry is already enforced
    // in `Guard::decide`, so this is tidying rather than correctness — but a
    // console listing rules that stopped doing anything yesterday is a console
    // nobody trusts. Not persisted here: a `GET` that writes to disk is a
    // surprise, and the next mutation or restart rewrites the file anyway.
    state.guard.sweep(now);

    let Some(ring) = state.alerts.as_ref() else {
        // Enabled:false rather than 404 — see `SecurityResponse::enabled`. The
        // rules still come back: enforcement does not depend on detection, and a
        // console that hid the active blocks whenever `APP_LB_SIEM=0` would hide
        // the one thing still affecting traffic.
        return Json(SecurityResponse {
            generated_at: now,
            enabled: false,
            window_secs: 0,
            alerts: Vec::new(),
            totals: crate::siem::SeverityTotals {
                info: 0,
                low: 0,
                medium: 0,
                high: 0,
                critical: 0,
            },
            rules: visible_rules(&state, scope, now),
            guard: state.guard.stats(now),
            stats: None,
            bots: None,
        });
    };
    let class = q.class.as_deref().and_then(crate::bots::BotClass::parse);

    let min = q.severity.as_deref().and_then(crate::siem::Severity::parse);
    let limit = q.limit.unwrap_or(200).min(1000);

    // Resolve the namespace to the ids in it once, rather than asking the
    // registry per alert: the ring holds a few hundred entries and this is one
    // pass over the registry either way.
    let ns_ids: Option<Vec<String>> = q.namespace.as_deref().map(|ns| {
        state
            .registry
            .deployments()
            .values()
            .filter(|d| d.spec.namespace == ns)
            .map(|d| d.spec.id.clone())
            .collect()
    });

    // Read the whole ring and filter, rather than filtering inside it: the ring
    // is a few hundred entries and this keeps the lock hold to one clone.
    let alerts = ring
        .recent(usize::MAX)
        .into_iter()
        .filter(|a| match scope {
            None => true,
            Some(ids) => a
                .deployment
                .as_deref()
                .is_some_and(|d| ids.iter().any(|id| id == d)),
        })
        .filter(|a| match ns_ids.as_deref() {
            None => true,
            // An alert app-lb could not attribute to a deployment has no
            // namespace either, so it is not in the one being asked about.
            // Dropping it is what makes "namespace: sam" mean sam's events
            // rather than sam's events plus everything unattributed.
            Some(ids) => a
                .deployment
                .as_deref()
                .is_some_and(|d| ids.iter().any(|id| id == d)),
        })
        .filter(|a| min.is_none_or(|m| a.severity >= m))
        .filter(|a| class.is_none_or(|c| a.bot.is_some_and(|b| b.class == c)))
        .filter(|a| q.rule.as_deref().is_none_or(|r| a.rule == r))
        .filter(|a| {
            q.deployment
                .as_deref()
                .is_none_or(|d| a.deployment.as_deref() == Some(d))
        })
        .take(limit)
        .map(crate::siem::AlertView::from)
        .collect();

    // The bot rows go through the same scope, namespace and deployment filters
    // as the alerts: a row is traffic to a deployment, and naming who crawls a
    // deployment is as much that deployment's business as its alerts are.
    let in_ids = |d: Option<&str>, ids: Option<&[String]>| match ids {
        None => true,
        Some(ids) => d.is_some_and(|d| ids.iter().any(|id| id == d)),
    };
    let bots = ring.bot_traffic(crate::obs::now_millis()).map(|mut view| {
        view.rows.retain(|r| {
            in_ids(r.deployment.as_deref(), scope)
                && in_ids(r.deployment.as_deref(), ns_ids.as_deref())
                && q.deployment.as_deref().is_none_or(|d| r.deployment.as_deref() == Some(d))
                && class.is_none_or(|c| r.bot.class == c)
        });
        view.rows.truncate(limit);
        if scope.is_some() {
            // Fleet-wide, like `stats`.
            view.at_capacity = false;
        }
        view
    });

    Json(SecurityResponse {
        generated_at: now,
        enabled: true,
        window_secs: ring.window_secs(),
        alerts,
        totals: ring.totals(),
        rules: visible_rules(&state, scope, now),
        guard: state.guard.stats(now),
        // Fleet-wide counters: withheld from a scoped caller, for whom they
        // would describe traffic they cannot see.
        stats: scope
            .is_none()
            .then(|| state.siem.as_ref().map(|s| s.snapshot()))
            .flatten(),
        bots,
    })
}

// ---- guard rules ----------------------------------------------------------

/// Map a guard rejection onto a status. Everything a caller can get wrong is a
/// 400 except the cap, which is a 409 — that one is about the server's state
/// rather than about the request, and retrying the identical body after
/// deleting a rule is the correct next move.
fn guard_error(e: crate::guard::GuardError) -> Response {
    use crate::guard::GuardError as E;
    let code = match &e {
        E::EmptyMatch | E::BadClient(_) | E::TooLong(_) => StatusCode::BAD_REQUEST,
        E::Full => StatusCode::CONFLICT,
        E::NoRule(_) => StatusCode::NOT_FOUND,
        E::Io(_) | E::Json(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(code, e.to_string()).into_response()
}

/// `POST /security/rules` — start refusing something.
///
/// CRUD tier, not view. This is the only route on the admin API that can stop
/// traffic reaching a deployment, so it sits behind the same credentials as
/// editing the spec — a dashboard-only token may read the console and may not
/// arm it.
async fn create_rule(
    State(state): State<AdminState>,
    Json(spec): Json<crate::guard::RuleSpec>,
) -> Response {
    let now = now_secs();
    let rule = match state.guard.insert(spec, now) {
        Ok(r) => r,
        Err(e) => return guard_error(e),
    };
    // Persist before answering. A 200 for a rule that a crash would lose is the
    // wrong way round for a control somebody just used to stop an attack.
    if let Err(e) = state.guard.persist() {
        // The rule is live in memory either way, so undoing it here would be
        // worse than saying what happened: report the failure and leave the
        // block in force.
        tracing::error!(error = %e, path = %state.guard.path().display(), "guard rules not saved");
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "the rule is in force but could not be written to {}: {e} — it will not \
                 survive a restart",
                state.guard.path().display()
            ),
        )
        .into_response();
    }
    tracing::warn!(
        rule = %rule.id,
        action = ?rule.action,
        matched = %rule.describe(),
        expires_at = ?rule.expires_at,
        "guard rule created",
    );
    (StatusCode::CREATED, Json(rule.view(state.guard.enforcing()))).into_response()
}

#[derive(Debug, Deserialize)]
struct RuleExpiryBody {
    /// Seconds from now, or `null` for a rule that never expires. Required —
    /// absent is refused rather than read as "forever", because making a block
    /// permanent by omission is exactly the accident this field exists to
    /// prevent.
    #[serde(default, deserialize_with = "double_option")]
    expires_in_secs: Option<Option<u64>>,
}

/// `PATCH /security/rules/:id` — change when a rule expires, including never.
///
/// The counterpart to the bounded lifetime every suggested action carries. That
/// default is right for a rule authored mid-incident, and wrong once an operator
/// has decided an address is simply not welcome; re-posting the rule to make it
/// permanent would work but would reset its hit history, which is the evidence
/// the decision rests on.
async fn patch_rule(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<RuleExpiryBody>,
) -> Response {
    let Some(expires_in_secs) = body.expires_in_secs else {
        return err(
            StatusCode::BAD_REQUEST,
            "expires_in_secs is required: a number of seconds, or null to keep the rule \
             indefinitely",
        )
        .into_response();
    };
    let now = now_secs();
    match state.guard.set_expiry(&id, expires_in_secs, now) {
        Ok(view) => {
            if let Err(e) = state.guard.persist() {
                tracing::error!(error = %e, "guard rules not saved after expiry change");
            }
            match expires_in_secs {
                None => tracing::warn!(
                    rule = %id,
                    summary = %view.summary,
                    "guard rule made permanent; it will now outlive the incident that created it",
                ),
                Some(secs) => tracing::info!(rule = %id, secs, "guard rule expiry extended"),
            }
            Json(view).into_response()
        }
        Err(e) => guard_error(e),
    }
}

/// `DELETE /security/rules/:id` — stop refusing it.
async fn delete_rule(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    let now = now_secs();
    if let Err(e) = state.guard.remove(&id, now) {
        return guard_error(e);
    }
    if let Err(e) = state.guard.persist() {
        tracing::error!(error = %e, "guard rules not saved after delete");
    }
    tracing::warn!(rule = %id, "guard rule removed");
    StatusCode::NO_CONTENT.into_response()
}

// ---- the SIEM console -----------------------------------------------------

/// `GET /siem` — the security console.
///
/// Its own page rather than a bigger card on `/dashboard`, because the two are
/// read at different moments and at different depths. The dashboard answers "is
/// the fleet healthy" in a glance and must stay glanceable; this answers "what
/// is attacking us and what do I do about it", which needs the full alert list,
/// the ECS fields behind each one, and the buttons that change what the data
/// plane does. The dashboard card links here and keeps its summary.
async fn siem_console(
    State(state): State<AdminState>,
    Query(q): Query<PageQuery>,
    headers: axum::http::HeaderMap,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let caller = caller.map(|axum::Extension(c)| c);
    let namespace = page_namespace(q.namespace.as_deref(), caller.as_ref());
    let bar = render_topbar(
        &state,
        &headers,
        caller.as_ref(),
        namespace.as_deref(),
        crate::topbar::Page::Security,
        "",
        "",
    );
    Html(render_page(
        &state,
        &state.siem_html.replace("{{TOPBAR}}", &bar),
        &headers,
    ))
}

// ---- disks ----------------------------------------------------------------

/// The store, or the 503 that explains why there isn't one.
///
/// Disk management is the one subsystem that can be *absent* rather than merely
/// idle: without a resolvable daemon data directory there is nothing to
/// inventory. Saying so with the fix in it beats a 404 on a route the page is
/// hard-coded to call.
fn disks_off() -> Response {
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "disk management is off: app-lb could not work out where heyvmd keeps its \
         per-sandbox disks. Set APP_LB_VM_DATA_DIR to the daemon's data directory \
         (MVM_DATA_DIR, or ~/.heyo) and restart",
    )
    .into_response()
}

fn disk_error(e: crate::disks::DiskError) -> Response {
    use crate::disks::DiskError as E;
    let code = match &e {
        E::BadId(_) => StatusCode::BAD_REQUEST,
        E::NotFound(_) => StatusCode::NOT_FOUND,
        // 409, not 403: the request was permitted, the disk's state refuses it,
        // and the caller can change that state.
        E::Held { .. } | E::AlreadyArchiving(_) | E::NothingToArchive(_) => StatusCode::CONFLICT,
        E::NoArchiveTarget => StatusCode::NOT_IMPLEMENTED,
        // 500, not 409: nothing about the disk's state refuses this and no
        // `force=1` gets past it. Something on the host — almost always the
        // ownership of the daemon's data directory — stopped app-lb deleting
        // files it was told to delete, and that is the server's problem to fix.
        E::PurgeFailed { .. } | E::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(code, e.to_string()).into_response()
}

/// `GET /disks` — every per-sandbox disk on this host.
///
/// Scoped callers see only disks identified by their deployments' recorded VM
/// IDs, never by a sandbox's name. Unattributed residue remains operator-only.
async fn disks(State(state): State<AdminState>, caller: Option<axum::Extension<Caller>>) -> Response {
    let Some(store) = state.disks.as_ref() else {
        return disks_off();
    };
    let inventory = store.inventory().await;
    let Some(caller) = caller.as_ref().map(|c| &c.0).filter(|c| !c.covers_fleet()) else {
        return Json(inventory).into_response();
    };
    let deployments = state.registry.deployments();
    let mut totals = crate::disks::Totals::default();
    let disks: Vec<_> = inventory.disks.iter().filter_map(|disk| {
        let d = deployments.values().find(|d| caller.may_view(&d.spec.id, &d.spec.namespace)
            && caller.satisfies_in(crate::tokens::AdminScope::View, Some(&d.spec.namespace))
            && !state.registry.company_deletions.blocks(&d.spec)
            && crate::disks::DiskStore::owns_disk(d, &disk.sandbox_id))?;
        totals.disks += 1;
        totals.bytes += disk.bytes;
        totals.apparent_bytes += disk.apparent_bytes;
        match disk.state {
            crate::disks::DiskState::Running => totals.running += 1,
            crate::disks::DiskState::Stopped => totals.stopped += 1,
            crate::disks::DiskState::Orphan => totals.orphan += 1,
            crate::disks::DiskState::Unknown => {}
        }
        totals.retained += usize::from(disk.retain);
        if disk.expired(now_secs(), inventory.ttl_secs, inventory.orphan_ttl_secs) {
            totals.expiring_now += 1;
            totals.reclaimable_bytes += disk.bytes;
        }
        Some(serde_json::json!({
            "sandbox_id": disk.sandbox_id, "deployment": d.spec.id, "namespace": d.spec.namespace,
            "state": disk.state, "claimed": disk.claimed, "retain": disk.retain,
            "bytes": disk.bytes, "apparent_bytes": disk.apparent_bytes,
            "modified_at": disk.modified_at, "expires_at": disk.expires_at, "held_by": disk.held_by,
        }))
    }).collect();
    Json(serde_json::json!({
        "complete": inventory.complete,
        "incomplete_reason": (!inventory.complete).then_some("disk inventory is unavailable or incomplete"),
        "ttl_secs": inventory.ttl_secs, "sweep_secs": inventory.sweep_secs,
        "orphan_ttl_secs": inventory.orphan_ttl_secs,
        "scope": "recorded deployment VMs only; unattributed disks require an operator",
        "totals": totals,
        "disks": disks,
    })).into_response()
}

async fn disk_tombstone_status(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path((id, sandbox)): Path<(String, String)>) -> Response {
    disk_tombstone_call(state, caller, id, sandbox, None).await
}

async fn admit_disk_tombstone(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path((id, sandbox)): Path<(String, String)>, Json(request): Json<crate::disk_tombstone::Request>) -> Response {
    disk_tombstone_call(state, caller, id, sandbox, Some(request)).await
}

async fn disk_tombstone_call(state: AdminState, caller: Caller, id: String, sandbox: String,
    request: Option<crate::disk_tombstone::Request>) -> Response {
    use crate::disk_tombstone as journal;
    let _retirement = state.registry.retirement_gate.write().await;
    let _rollout = state.autoscaler.rollout_guard().await;
    let _change = state.registry.change_guard().await;
    let _creates = state.autoscaler.workspace_recovery_guard().await;
    let _workspace = state.autoscaler.workspaces().lifecycle_guard().await;
    let Some(d) = state.registry.get(&id).filter(|d| recovery_authorized(&caller, &d.spec)) else {
        return err(StatusCode::NOT_FOUND, "disk not found in this deployment").into_response();
    };
    if !crate::disks::valid_sandbox_id(&sandbox) {
        return err(StatusCode::BAD_REQUEST, "invalid sandbox identity").into_response();
    }
    let saved = journal::get(&state.registry, &sandbox);
    if saved.as_ref().ok().and_then(|r| r.as_ref()).is_some_and(|r| !journal::matches(r, &d.spec))
        || (matches!(saved, Ok(None)) && !crate::disks::DiskStore::owns_disk(&d, &sandbox)) {
        return err(StatusCode::NOT_FOUND, "disk not found in this deployment").into_response();
    }
    let blocked = |reason: String| (StatusCode::CONFLICT, Json(serde_json::json!({
        "state": "blocked", "reason": reason, "scope": journal::SCOPE, "limitation": journal::LIMITATION,
        "excluded": journal::excluded(&state.registry, &sandbox),
        "request": journal::get(&state.registry, &sandbox).ok().flatten().map(|r| r.request),
    }))).into_response();
    if let Err(reason) = &saved { return blocked(reason.clone()); }
    let Some(store) = state.disks.as_ref() else { return blocked("disk store unavailable".into()); };
    if state.autoscaler.workspaces().disk_tombstone_uncertain() && matches!(saved, Ok(None)) {
        return blocked("workspace ownership/recovery history is unsupported for disk tombstones".into());
    }
    match store.tombstone(&d, &sandbox, request).await {
        Ok(native) => Json(serde_json::json!({"state": native["state"], "native": native,
            "scope": journal::SCOPE, "limitation": journal::LIMITATION})).into_response(),
        Err(reason) => blocked(reason),
    }
}

/// Explicit disk deletion never means deleting published images or backups.
async fn purge_deployment_disk(
    State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path((id, sandbox_id)): Path<(String, String)>,
) -> Response {
    let Some(d) = state.registry.get(&id).filter(|d| recovery_authorized(&caller, &d.spec)
        && crate::disks::DiskStore::owns_disk(d, &sandbox_id)) else {
        return err(StatusCode::NOT_FOUND, "disk not found in this deployment").into_response();
    };
    let Some(store) = state.disks.as_ref() else { return disks_off(); };
    match store.purge_deployment_disk(&id, &d.spec.namespace, &sandbox_id).await {
        Ok(outcome) => (if outcome.failed.is_empty() { StatusCode::OK } else { StatusCode::INTERNAL_SERVER_ERROR },
            Json(serde_json::json!({"sandbox_id": sandbox_id, "complete": outcome.failed.is_empty(),
                "bytes": outcome.bytes, "failed_paths": outcome.failed.len(),
                "scope": "local sandbox disks only; published images and backups are not deleted"}))).into_response(),
        Err(crate::disks::DiskError::Held { reason, .. }) => err(StatusCode::CONFLICT, reason).into_response(),
        Err(crate::disks::DiskError::NotFound(_)) => err(StatusCode::NOT_FOUND, "disk not found in this deployment").into_response(),
        Err(e) => {
            tracing::warn!(deployment = %id, sandbox = %sandbox_id, error = %e, "disk deletion incomplete");
            err(StatusCode::INTERNAL_SERVER_ERROR, "disk deletion incomplete; retry or contact an operator").into_response()
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompanyErasureRequest {
    confirm_company_deletion: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_identity: Option<crate::erasure::CompanyIdentity>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompanyErasureQuery {
    scope: Option<String>,
    #[serde(default)]
    process: bool,
    #[serde(default)]
    backups: bool,
}

/// Select every company role within the anchor's account and namespace.
/// Ordinary deployment deletion and retention never invoke this operation.
async fn erase_company(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>,
    Query(query): Query<CompanyErasureQuery>,
    headers: HeaderMap,
    Json(request): Json<CompanyErasureRequest>,
) -> Response {
    let host_only = query.scope.as_deref() == Some("host");
    if query.scope.is_some() && !host_only {
        return err(StatusCode::BAD_REQUEST, "unknown erasure scope").into_response();
    }
    if host_only && !state.fleet_admin.as_ref().is_some_and(|fleet|
        matches!(fleet.inbound(&headers), crate::fleet_hop::Inbound::Valid { .. })) {
        return forbidden("host-local erasure requires an authenticated fleet hop");
    }
    if query.backups && (!host_only || !query.process) {
        return forbidden("backup cleanup requires an authenticated fleet cleanup phase");
    }
    if query.process && (!caller.covers_fleet() || matches!(caller, Caller::Ungated)) {
        return forbidden("permanent cleanup is restricted to the service worker");
    }
    let Some(d) = state
        .registry
        .get(&id)
        .or_else(|| (host_only || query.process).then(|| state.registry.foreign().get(&id)
            .map(|spec| Arc::new(Deployment::new((**spec).clone())))).flatten())
        .filter(|d| recovery_authorized(&caller, &d.spec))
    else {
        return err(StatusCode::NOT_FOUND, "deployment not found").into_response();
    };
    if request.confirm_company_deletion != id {
        return err(
            StatusCode::BAD_REQUEST,
            "explicit company-deletion confirmation must match the deployment ID",
        )
        .into_response();
    }
    let Some(store) = &state.disks else {
        return disks_off();
    };
    let _coordination = if host_only { None } else { Some(store.coordination_gate.lock().await) };
    let _erasure = store.erasure_gate.lock().await;
    let Some(account) = d
        .spec
        .account_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    else {
        return err(
            StatusCode::CONFLICT,
            "company deletion requires a recorded account identity",
        )
        .into_response();
    };
    let Some(company) = d
        .spec
        .vm
        .as_ref()
        .and_then(|vm| vm.company_policy.as_ref())
        .map(|policy| policy.company.as_str())
        .filter(|s| !s.trim().is_empty())
    else {
        return err(
            StatusCode::CONFLICT,
            "company deletion requires a recorded company identity",
        )
        .into_response();
    };
    if state.registry.require_complete_load().is_err() {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "company role inventory is incomplete",
        )
        .into_response();
    }
    let identity = crate::erasure::CompanyIdentity {
        account_id: account.to_string(), namespace: d.spec.namespace.clone(), company: company.to_string(),
    };
    if (host_only && request.expected_identity.is_none())
        || request.expected_identity.as_ref().is_some_and(|expected| expected != &identity) {
        return err(StatusCode::CONFLICT, "company identity differs from the erasure request").into_response();
    }
    let mut roles: Vec<_> = state
        .registry
        .all_specs()
        .into_iter()
        .filter(|spec| {
            spec.namespace == d.spec.namespace
                && spec.account_id.as_deref() == Some(account)
                && spec
                    .vm
                    .as_ref()
                    .and_then(|vm| vm.company_policy.as_ref())
                    .is_some_and(|policy| policy.company == company)
        })
        .collect();
    roles.sort_by(|a, b| a.id.cmp(&b.id));
    if roles.iter().any(|spec| !recovery_authorized(&caller, spec)) {
        return forbidden("company deletion requires admin access to every company role");
    }
    if !roles.iter().any(|spec| **spec == d.spec) {
        return err(
            StatusCode::CONFLICT,
            "company identity changed; retry with the current deployment",
        )
        .into_response();
    }
    let backups = match store.company_backups(&identity) {
        Ok(backups) => backups,
        Err(reason) => return err(StatusCode::SERVICE_UNAVAILABLE, reason).into_response(),
    };
    // Historical roles can have disappeared from the registry. Their recorded
    // namespace still confines access; a current-role-only token cannot reach them.
    if backups.iter().any(|backup| !caller.may_touch(&backup.deployment, Some(&identity.namespace))) {
        return forbidden("company deletion requires admin access to historical company roles");
    }
    // Compatibility only: finish durable requests accepted before resource
    // tagging replaced company-wide admission. A host hop may materialize an
    // existing coordinator request on a peer that has not acknowledged it yet.
    if !host_only {
        match state.registry.company_deletions.get(&identity) {
            Ok(Some(_)) => {}
            Ok(None) => return err(StatusCode::GONE,
                "company-wide deletion has been retired; select tagged resources and use their individual lifecycle APIs").into_response(),
            Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
        }
    }
    let operation = match state.registry.company_deletions.begin_authorized(identity.clone(), id.clone(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
        |deployment| caller.may_touch(deployment, Some(&identity.namespace))) {
        Ok(operation) => operation,
        Err(error) if error == crate::company_deletion::ROLE_ACCESS_REQUIRED => return forbidden(&error),
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
    };
    let owned_resources = match state.registry.company_deletions.resources(&identity) {
        Ok(resources) => resources,
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
    };
    let mut soft_blockers = soft_delete_company_local(&state, &roles, operation.requested_at).await;
    if let Err(error) = state.autoscaler.workspaces().revoke_company_publications(&identity).await {
        soft_blockers.push(format!("workspace publication revocation remains unconfirmed: {error}"));
    }
    let artifact_store = state.artifact_store.current();
    let artifact_owner = crate::company_deletion::Store::key(&identity);
    if let Some(authority) = &artifact_store {
        if let Err(error) = authority.company_cleanup(&artifact_owner, false).await {
            soft_blockers.push(format!("artifact access revocation remains unconfirmed: {error}"));
        }
    }
    for artifact in owned_resources.values().flat_map(|resource| &resource.artifacts) {
        if artifact_store.as_ref().is_none_or(|authority| !authority.is_this(&artifact.store)) {
            soft_blockers.push(format!("historical artifact store {} requires its own cleanup authority", artifact.store));
        }
    }
    if let Err(error) = store.preserve_backup_consumers(&identity) {
        soft_blockers.push(format!("existing backup consumers could not be reconciled: {error}"));
    }
    for (resource_id, resource) in &owned_resources {
        if !resource.writer_finished {
            soft_blockers.push(format!("{}: resource writer {resource_id} remains unconfirmed", resource.deployment));
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut deployment_ids: std::collections::BTreeSet<String> = roles.iter().map(|spec| spec.id.clone()).collect();
    deployment_ids.extend(backups.iter().map(|backup| backup.deployment.clone()));
    deployment_ids.extend(owned_resources.values().map(|resource| resource.deployment.clone()));
    let local_host = state.fleet_admin.as_ref().map_or("local", |fleet| fleet.host());
    let mut peers = Vec::new();
    if !host_only && let Some(fleet) = &state.fleet_admin {
        peers = match fleet.erasure_peers() {
            Ok(peers) => peers,
            Err(reason) => return err(StatusCode::SERVICE_UNAVAILABLE, reason).into_response(),
        };
    }
    if !host_only {
        peers.extend(owned_resources.values().map(|resource| resource.host.clone()).filter(|host| host != local_host));
        peers.sort(); peers.dedup();
    }
    // The worker first freezes every current and historical host. Only that
    // complete durable phase can authorize destructive shared-storage effects.
    let backup_cleanup_allowed = if host_only { query.backups && soft_blockers.is_empty() } else {
        match crate::erasure::Journal::inspect(store.config(), &identity,
            state.fleet_store.as_ref().map(|fleet| fleet.pg())) {
            Ok(receipts) => soft_blockers.is_empty() && peers.iter().map(String::as_str)
                .chain(std::iter::once(local_host)).chain(receipts.keys().map(String::as_str)).all(|host|
                    receipts.get(host).is_some_and(|receipt| receipt.confirmed && receipt.receipt.as_ref().is_some_and(|report|
                        report["state"] == "retained_pending_purge" && report["account_id"] == account
                        && report["namespace"] == identity.namespace && report["company"] == identity.company
                        && report["requested_at"] == operation.requested_at
                        && report["blockers"].as_array().is_some_and(|blockers| blockers.is_empty())))),
            Err(_) => false,
        }
    };
    let mut journal = if host_only { None } else {
        let mut targets = peers.clone(); targets.push(local_host.to_string());
        match crate::erasure::Journal::begin(store.config(), identity.clone(), targets,
            state.fleet_store.as_ref().map(|fleet| fleet.pg())) {
            Ok(journal) => {
                // Membership changes must not erase a previously attempted host.
                peers = journal.hosts().keys().filter(|host| host.as_str() != local_host).cloned().collect();
                Some(journal)
            }
            Err(e) => {
                tracing::warn!(error = %e, "company erasure dispatch journal unavailable");
                return err(StatusCode::SERVICE_UNAVAILABLE, "company erasure journal unavailable; no deletion attempted").into_response();
            }
        }
    };
    if !query.process || now < operation.purge_after {
        // Never hold the host mutation gate across fleet calls: simultaneous
        // coordinators must be able to enter each other's host-local phase.
        drop(_erasure);
        let mut hosts = Vec::new();
        if let Some(fleet) = state.fleet_admin.as_ref().filter(|_| !host_only) {
            let body = serde_json::to_vec(&CompanyErasureRequest {
                confirm_company_deletion: id.clone(), expected_identity: Some(identity.clone()),
            }).expect("company request serializes");
            let mut url = url::Url::parse("http://fleet.invalid").unwrap();
            url.path_segments_mut().unwrap().extend(["deployments", &id, "erasure"]);
            for host in &peers {
                let mut request = Request::builder().method("POST").uri(format!("{}?scope=host", url.path()))
                    .header(header::CONTENT_TYPE,"application/json")
                    .body(axum::body::Body::from(body.clone())).unwrap();
                for name in [header::AUTHORIZATION, header::COOKIE, header::HOST] {
                    if let Some(value) = headers.get(&name) { request.headers_mut().insert(name,value.clone()); }
                }
                let report = tokio::time::timeout(std::time::Duration::from_secs(60), async {
                    let response = fleet.forward(host, request).await;
                    if response.status() != StatusCode::ACCEPTED { return None; }
                    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.ok()?;
                    serde_json::from_slice::<serde_json::Value>(&bytes).ok()
                }).await.ok().flatten().filter(|v| v["host_local"] == true && v["serving_host"] == *host
                    && v["deployment"] == id && v["account_id"] == account
                    && v["namespace"] == identity.namespace && v["company"] == identity.company);
                match report {
                    Some(report) => {
                        if let Some(journal) = &mut journal {
                            if let Err(error) = journal.record(host, report.clone()) {
                                soft_blockers.push(format!("{host}: receipt persistence failed: {error}"));
                            }
                        }
                        if report["state"] != "retained_pending_purge" {
                            soft_blockers.push(format!("{host}: company workloads remain unconfirmed"));
                        }
                        hosts.push(report);
                    }
                    None => soft_blockers.push(format!("{host}: company deletion has not been acknowledged")),
                }
            }
        } else if !host_only && !peers.is_empty() {
            soft_blockers.push("historical hosts require fleet reconciliation".into());
        }
        let report = serde_json::json!({
            "deployment":id,"account_id":account,"namespace":identity.namespace,"company":identity.company,
            "host_local":host_only,"serving_host":local_host,
            "state":if soft_blockers.is_empty() {"retained_pending_purge"} else {"quiescing"},
            "requested_at":operation.requested_at,"purge_after":operation.purge_after,
            "company_erasure_complete":false,"blockers":soft_blockers,"hosts":hosts,
            "scope":"company deployment routes and admission revoked; shared resources and external copies require reconciliation"
        });
        if let Some(journal) = &mut journal {
            if let Err(error) = journal.record(local_host, report.clone()) {
                return err(StatusCode::SERVICE_UNAVAILABLE,error).into_response();
            }
        }
        return (StatusCode::ACCEPTED, Json(report)).into_response();
    }
    let inventory = store.inventory().await;
    if !inventory.complete {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "erasure requires complete disk inventory",
        )
        .into_response();
    }
    let backup_results = store.erase_company_backups(&identity, backup_cleanup_allowed).await;
    let backups = match store.company_backups(&identity) {
        Ok(backups) => backups,
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
    };
    let mut results: Vec<serde_json::Value> = backups.iter().map(|backup| serde_json::json!({
        "kind":"disk_backup","deployment":backup.deployment,"sandbox_id":backup.sandbox_id,
        "objects":backup.objects,"status":"blocked",
        "reason":"recorded source identity is not exclusive ownership; cross-host backup references require reconciliation",
    })).collect();
    results.extend(backup_results);
    if let Some(authority) = &artifact_store {
        if backup_cleanup_allowed {
            match authority.company_cleanup(&artifact_owner, true).await {
                Ok(receipt) => {
                    let rows = receipt["resources"].as_array().expect("validated artifact receipt");
                    for resource in owned_resources.values() {
                        for artifact in &resource.artifacts {
                            if authority.is_this(&artifact.store) && !rows.iter().any(|row| row["digest"] == artifact.digest) {
                                results.push(serde_json::json!({"kind":"published_artifact","deployment":resource.deployment,
                                    "digest":artifact.digest,"status":"blocked","reason":"artifact authority omitted recorded bytes; ownership requires reconciliation"}));
                            }
                        }
                    }
                    for mut row in rows.clone() {
                        row["kind"] = serde_json::json!("published_artifact");
                        row["store"] = serde_json::json!(authority.base());
                        results.push(row);
                    }
                }
                Err(error) => results.push(serde_json::json!({"kind":"artifact_store","status":"blocked","reason":error})),
            }
        } else {
            results.push(serde_json::json!({"kind":"artifact_store","status":"blocked",
                "reason":"current and historical hosts must acknowledge writer freeze before artifact erasure"}));
        }
    }
    let owned_images: std::collections::BTreeSet<_> = owned_resources.values()
        .filter(|resource| resource.kind == "local_image" && resource.host == local_host)
        .filter_map(|resource| resource.locations.first().cloned()).collect();
    let owned_directories: std::collections::BTreeSet<_> = owned_resources.values()
        .filter(|resource| resource.kind == "workspace_directory" && resource.host == local_host)
        .map(|resource| resource.deployment.clone()).collect();
    let archive_receipt = match state.registry.company_deletions.archive_receipt(&identity) {
        Ok(receipt) => receipt,
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
    };
    if let Some(receipt) = &archive_receipt {
        results.push(serde_json::json!({"kind":"cloud_archives",
            "status":if receipt["archive_erasure_complete"] == true {"erased"} else {"blocked"},
            "resource_count":receipt["resources"].as_array().map(Vec::len),
            "reason":if receipt["archive_erasure_complete"] == true {None}
                else {Some("Cloud archives remain retained, shared, or unconfirmed; operator reconciliation required")}}));
    }
    let mut plans = Vec::new();
    for spec in &roles {
        let Some(role) = state
            .registry
            .get(&spec.id)
            .filter(|role| role.spec == **spec)
        else {
            if !host_only && state.fleet_admin.is_none() {
                results.push(serde_json::json!({"kind":"deployment","deployment":spec.id,"status":"blocked",
                    "reason":"role is remote or changed during inventory; no fleet coordinator is configured"}));
            } else if state.registry.get(&spec.id).is_some() {
                results.push(serde_json::json!({"kind":"deployment","deployment":spec.id,"status":"blocked",
                    "reason":"role changed during inventory; retry with current ownership"}));
            }
            continue;
        };
        let previous = match store.erasure_records(spec) {
            Ok(records) => records,
            Err(e) => return err(StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
        };
        let mut targets: std::collections::BTreeSet<String> = previous.keys().cloned().collect();
        targets.extend(
            inventory
                .disks
                .iter()
                .filter(|disk| crate::disks::DiskStore::references_disk(&role, &disk.sandbox_id))
                .map(|disk| disk.sandbox_id.clone()),
        );
        targets.extend(
            inventory
                .archive_objects
                .keys()
                .filter(|sandbox| crate::disks::DiskStore::references_disk(&role, sandbox))
                .cloned(),
        );
        plans.push((role, previous, targets));
    }
    // Save the entire target set before the first effect. Purge removes live
    // claims, so rediscovering targets after a restart would omit completed work.
    for (role, previous, targets) in &plans {
        for sandbox in targets
            .iter()
            .filter(|sandbox| !previous.contains_key(*sandbox))
        {
            if let Err(e) = store.record_erasure(&role.spec, sandbox, "pending", None) {
                return err(StatusCode::SERVICE_UNAVAILABLE, e).into_response();
            }
        }
    }
    for (d, previous, targets) in plans {
        let id = &d.spec.id;
        for sandbox in targets {
            if let Some(record) = previous.get(&sandbox).filter(|r| r.status == "erased") {
                let remains = inventory
                    .disks
                    .iter()
                    .any(|disk| disk.sandbox_id == sandbox)
                    || inventory.archive_objects.contains_key(&sandbox);
                results.push(serde_json::json!({"deployment":id,"sandbox_id":sandbox,
                "status":if remains { "blocked" } else { "erased" },
                "reason":if remains { Some("resource reappeared after erasure; reconcile its identity before deleting") } else { record.reason.as_deref() }}));
                continue;
            }
            let outcome = store.erase_deployment_disk(&d.spec, &sandbox).await;
            let (status, reason) = match outcome {
                Ok(o) if o.failed.is_empty() => ("erased", None),
                Ok(_) => ("failed", Some("local cleanup was incomplete")),
                Err(crate::disks::DiskError::Held { reason, .. }) => ("blocked", Some(reason)),
                Err(crate::disks::DiskError::NotFound(_)) => {
                    ("blocked", Some("exclusive ownership is not established"))
                }
                Err(crate::disks::DiskError::AlreadyArchiving(_)) => {
                    ("blocked", Some("backup upload or erasure is in progress"))
                }
                Err(e) => {
                    tracing::warn!(deployment = %id, sandbox = %sandbox, error = %e, "company erasure incomplete");
                    (
                        "failed",
                        Some(
                            "backup or disk erasure could not be verified; retry or request operator review",
                        ),
                    )
                }
            };
            if let Err(e) = store.record_erasure(&d.spec, &sandbox, status, reason) {
                tracing::error!(deployment = %id, error = %e, "erasure result could not be saved");
                return err(StatusCode::SERVICE_UNAVAILABLE,
                "erasure may have performed destructive work, but its result could not be saved; reconcile before retrying").into_response();
            }
            results.push(serde_json::json!({"deployment":id,"sandbox_id":sandbox,"status":status,"reason":reason}));
        }
        // The local registry is not authority for image ownership, other regions,
        // forgotten historical archives or provider backups. Never turn an empty
        // local list into an all-copies deletion certificate.
        if let Some(vm) = &d.spec.vm {
            if let Some(image) = &vm.image && !owned_images.contains(image) {
                let shared = state.registry.deployments().values().any(|other| {
                    other.spec.id != *id
                        && other
                            .spec
                            .vm
                            .as_ref()
                            .is_some_and(|vm| vm.image.as_ref() == Some(image))
                });
                results.push(serde_json::json!({"kind":"image","deployment":id,"image":image,"status":"blocked",
                "reason":if shared { "shared resource: another deployment references this local image" }
                    else { "image ownership, historical versions and cross-host copies are not established" }}));
            }
            if vm.workspace.is_some() && !owned_directories.contains(id) {
                results.push(serde_json::json!({"kind":"workspace_snapshots","deployment":id,"status":"blocked",
                "reason":"historical snapshot ownership and all published copies require reconciliation"}));
            }
            if let Some(archive) = &vm.workspace_archive {
                let erased = archive_receipt.as_ref().is_some_and(|receipt|
                    receipt["archive_erasure_complete"] == true && receipt["resources"].as_array().is_some_and(|rows|
                        rows.iter().any(|row| archive.archive_id.as_deref().is_some_and(|id| row["archive_id"] == id)
                            && row["erased"] == true)));
                results.push(serde_json::json!({"kind":"workspace_archive","deployment":id,"archive_id":archive.archive_id,
                    "status":if erased {"erased"} else {"blocked"},
                    "reason":if erased {None} else {Some("cloud archive authority has not confirmed exclusive erasure")}}));
            }
        }
        for artifact in d
            .spec
            .artifact
            .iter()
            .chain(d.spec.vm.iter().filter_map(|vm| vm.image_artifact.as_ref()))
        {
            if artifact_store.as_ref().is_some_and(|authority| authority.is_this(&artifact.store)
                && results.iter().any(|row| row["kind"] == "published_artifact"
                    && row["store"] == authority.base() && row["digest"] == artifact.artifact_ref
                    && row["status"] == "erased")) {
                continue;
            }
            results.push(serde_json::json!({"kind":"published_artifact","deployment":id,"ref":artifact.artifact_ref,"status":"blocked",
            "reason":"a reference is not exclusive ownership; shared blobs and historical versions require store-wide reconciliation"}));
        }
    }
    for image in owned_images {
        let outcome = if !backup_cleanup_allowed {
            Err("current and historical hosts must acknowledge writer freeze before image erasure".to_string())
        } else if let Some(images) = &state.images {
            images.erase_company_image(&identity, &image).await
        } else { Err("image inventory is unavailable".to_string()) };
        results.push(serde_json::json!({"kind":"image","image":image,
            "status":if outcome.is_ok() {"erased"} else {"blocked"},"reason":outcome.err()}));
    }
    // Seeds can still be attached to retained disks. Do not delete their backing
    // trees until all local disk cleanup succeeded and every host froze writers.
    let workspace_cleanup_allowed = backup_cleanup_allowed && results.iter()
        .filter(|row| row.get("sandbox_id").is_some())
        .all(|row| row["status"] == "erased");
    let seeds: std::collections::BTreeSet<_> = owned_resources.values()
        .filter(|resource| resource.kind == "workspace_seed" && resource.host == local_host)
        .filter_map(|resource| resource.locations.first().cloned()).collect();
    for seed in seeds {
        let outcome = if workspace_cleanup_allowed {
            state.autoscaler.workspaces().erase_company_seed(&identity, &seed).await
        } else { Err("workspace cleanup requires host freeze and confirmed disk erasure".to_string()) };
        results.push(serde_json::json!({"kind":"workspace_seed","seed":seed,
            "status":if outcome.is_ok() {"erased"} else {"blocked"},"reason":outcome.err()}));
    }
    for deployment in &owned_directories {
        let outcome = if workspace_cleanup_allowed {
            state.autoscaler.workspaces().erase_company_directory(&identity, deployment).await
        } else { Err("workspace cleanup requires host freeze and confirmed disk erasure".to_string()) };
        results.push(serde_json::json!({"kind":"workspace_directory","deployment":deployment,
            "status":if outcome.is_ok() {"erased"} else {"blocked"},"reason":outcome.err()}));
    }
    let mut remaining: Vec<_> = owned_resources.iter().filter(|(_, resource)|
        !matches!(resource.kind.as_str(), "disk_backup" | "local_image" | "workspace_directory" | "workspace_seed")
            && resource.host == local_host).collect();
    let owned_job = |kind: &str| matches!(kind, "build_owned" | "pull_owned" | "mounts_owned" | "candidate_materialization_owned");
    // An enclosing job gets its receipt only after its individual copies.
    remaining.sort_by_key(|(_, resource)| owned_job(&resource.kind));
    for (resource_id, resource) in remaining {
        if matches!(resource.kind.as_str(), "private_materialization" | "build_cache" | "mount_directory" | "mount_materialization_owned") {
            let outcome = if workspace_cleanup_allowed {
                state.jobs.erase_company_copy(&crate::company_deletion::Reservation {
                    identity: identity.clone(), id: resource_id.clone(),
                }).await
            } else { Err("copy cleanup requires host freeze and confirmed disk erasure".into()) };
            results.push(serde_json::json!({"kind":resource.kind,"resource_id":resource_id,
                "deployment":resource.deployment,"status":if outcome.is_ok() {"erased"} else {"blocked"},"reason":outcome.err()}));
            continue;
        }
        if resource.workspace.is_some() {
            let outcome = if backup_cleanup_allowed {
                state.autoscaler.workspaces().erase_company_publication(&crate::company_deletion::Reservation {
                    identity: identity.clone(), id: resource_id.clone(),
                }).await
            } else { Err("workspace publication cleanup requires every host to freeze writers".into()) };
            results.push(serde_json::json!({"kind":"workspace_publication","resource_id":resource_id,
                "deployment":resource.deployment,"status":if outcome.is_ok() {"erased"} else {"blocked"},"reason":outcome.err()}));
            continue;
        }
        // These producers write only inside the owned app-lb directory. A
        // publication is deliberately excluded: deleting its source is not a
        // receipt for the remote archive or for a runtime seed copy.
        let directory_erased = matches!(resource.kind.as_str(), "workspace_snapshot" | "workspace_restore" | "workspace_seed_local")
            && results.iter().any(|row| row["kind"] == "workspace_directory"
                && row["deployment"] == resource.deployment && row["status"] == "erased");
        // Host-image publication streams an existing source without creating a
        // local copy. Its outputs are precisely the recorded artifact digests.
        let publication_erased = resource.kind == "image_publication" && !resource.artifacts.is_empty()
            && resource.artifacts.iter().all(|artifact| results.iter().any(|row|
                row["kind"] == "published_artifact" && row["store"] == artifact.store
                    && row["digest"] == artifact.digest && row["status"] == "erased"));
        let job_erased = owned_job(&resource.kind)
            && state.registry.company_deletions.resources(&identity).is_ok_and(|current| {
                let copies: Vec<_> = current.values().filter(|copy| copy.deployment == resource.deployment
                    && copy.host == local_host && matches!(copy.kind.as_str(), "private_materialization" | "build_cache"
                        | "mount_directory" | "mount_materialization_owned" | "local_image")).collect();
                !copies.is_empty() && copies.iter().all(|copy| copy.erased)
            })
            && resource.artifacts.iter().all(|artifact| results.iter().any(|row|
                row["kind"] == "published_artifact" && row["store"] == artifact.store
                    && row["digest"] == artifact.digest && row["status"] == "erased"));
        let covered = resource.writer_finished && resource.shared_with.is_empty()
            && (directory_erased || publication_erased || job_erased);
        let outcome = if covered {
            state.registry.company_deletions.record_erased(&crate::company_deletion::Reservation {
                identity: identity.clone(), id: resource_id.clone(),
            })
        } else { Err(if resource.writer_finished {
            "company ownership recorded; shared-store references and copies require reconciliation".to_string()
        } else { "resource writer has not confirmed completion; retained for reconciliation".to_string() }) };
        results.push(serde_json::json!({"kind":resource.kind,"resource_id":resource_id,
            "deployment":resource.deployment,"owner_recorded":true,"writer_finished":resource.writer_finished,
            "producer_host":resource.host,"status":if outcome.is_ok() {"erased"} else {"blocked"},"reason":outcome.err()}));
    }
    // Do not hold this host's deletion gate while calling peers. Two concurrent
    // coordinators would otherwise each wait for the other host's gate.
    let local_complete = backup_cleanup_allowed && soft_blockers.is_empty()
        && results.iter().all(|resource| resource["status"] == "erased");
    if let Some(journal) = &mut journal {
        if let Err(e) = journal.record(local_host, serde_json::json!({"resources":results,
            "recorded_resources_erased":local_complete,"company_erasure_complete":false,
            "scope":"recorded managed resources on this host; not an all-copies certificate"})) {
            tracing::error!(error = %e, "company erasure local receipt could not be saved");
            return err(StatusCode::SERVICE_UNAVAILABLE, "deletion may have occurred; local receipt could not be saved").into_response();
        }
    }
    drop(_erasure);
    let mut hosts = Vec::new();
    if !host_only && let Some(fleet) = &state.fleet_admin {
        for resource in &mut results { resource["host"] = serde_json::json!(fleet.host()); }
        let mut url = url::Url::parse("http://fleet.invalid").expect("static URL");
        url.path_segments_mut().expect("HTTP URL").extend(["deployments", &id, "erasure"]);
        let path = format!("{}?scope=host&process=true&backups={backup_cleanup_allowed}", url.path());
        let body = serde_json::to_vec(&CompanyErasureRequest {
            confirm_company_deletion: id.clone(), expected_identity: Some(identity.clone()),
        }).expect("erasure request is serializable");
        for host in peers {
            let mut req = Request::builder().method("POST").uri(&path)
                .body(axum::body::Body::from(body.clone())).expect("encoded erasure URI");
            // The peer verifies the caller too; the fleet token is not a tenant credential.
            for name in [header::AUTHORIZATION, header::COOKIE, header::HOST] {
                if let Some(value) = headers.get(&name) { req.headers_mut().insert(name, value.clone()); }
            }
            req.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
            let response = tokio::time::timeout(std::time::Duration::from_secs(60), async {
                let response = fleet.forward(&host, req).await;
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.ok()?;
                let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
                Some((status, value))
            }).await;
            match response {
                Ok(Some((status, value))) if matches!(status, StatusCode::OK | StatusCode::CONFLICT)
                    && value["host_local"] == true
                    && value["serving_host"] == host && value["deployment"] == id
                    && value["account_id"] == account && value["namespace"] == d.spec.namespace
                    && value["company"] == company
                    && value["resources"].as_array().is_some_and(|rows| rows.iter().all(|r| r.is_object())) => {
                    if let Some(journal) = &mut journal {
                        if let Err(e) = journal.record(&host, value.clone()) {
                            tracing::error!(error = %e, host = %host, "company erasure peer receipt could not be saved");
                            return err(StatusCode::SERVICE_UNAVAILABLE, "deletion may have occurred; peer receipt could not be saved").into_response();
                        }
                    }
                    for mut resource in value["resources"].as_array().unwrap().clone() {
                        if let Some(deployment) = resource["deployment"].as_str() {
                            deployment_ids.insert(deployment.to_string());
                        }
                        resource["host"] = serde_json::json!(host);
                        results.push(resource);
                    }
                    hosts.push(serde_json::json!({"host":host,"status":"reported",
                        "recorded_resources_erased":value["recorded_resources_erased"] == true}));
                }
                _ => hosts.push(serde_json::json!({"host":host,"status":"unconfirmed",
                    "reason":"host did not return a valid receipt; deletion may have occurred, retry to reconcile"})),
            }
        }
    } else if !host_only {
        for host in peers {
            hosts.push(serde_json::json!({"host":host,"status":"unconfirmed",
                "reason":"previously targeted host remains unresolved; fleet forwarding is not configured"}));
        }
    }
    let recorded_complete = local_complete && hosts.iter().all(|host|
        host["status"] == "reported" && host["recorded_resources_erased"] == true)
        && results.iter().all(|resource| resource["status"] == "erased");
    let mut blockers = soft_blockers.clone();
    if !backup_cleanup_allowed {
        blockers.push("current and historical hosts have not all acknowledged writer freeze".into());
    }
    if results.iter().any(|resource| resource["status"] != "erased") {
        blockers.push("recorded resources remain blocked or failed; inspect resource receipts".into());
    }
    if hosts.iter().any(|host| host["recorded_resources_erased"] != true) {
        blockers.push("peer cleanup remains incomplete or unconfirmed".into());
    }
    (if recorded_complete { StatusCode::OK } else { StatusCode::CONFLICT }, Json(serde_json::json!({
        "deployment":id,"company_erasure_complete":false,
        "recorded_resources_erased":recorded_complete,
        "company":company,"account_id":account,"namespace":d.spec.namespace,
        "host_local":host_only,"serving_host":local_host,"hosts":hosts,
        "deployments":deployment_ids,
        "scope":"recorded managed resources across current and historical hosts; not an all-copies certificate",
        "resources":results,"blockers":blockers,
        "quiescence_blockers":soft_blockers,"purge_after":operation.purge_after,
    }))).into_response()
}

/// Freeze controller effects and stop only exclusively tracked VMs. Persist
/// their identities before stopping; a restart must still find retained disks.
async fn soft_delete_company_local(state: &AdminState, roles: &[Arc<DeploymentSpec>], at: u64) -> Vec<String> {
    let _retirement = state.registry.retirement_gate.write().await;
    let _change = state.registry.change_guard().await;
    let mut blockers = Vec::new();
    for spec in roles {
        let Some(d) = state.registry.get(&spec.id) else { continue; };
        if d.spec != **spec {
            blockers.push(format!("{}: ownership changed before host freeze", spec.id));
            continue;
        }
        d.mutate_state(|s| s.company_deleted_at = Some(at));
        for backend in d.backends().iter() { backend.set_draining(true); }
        if let Err(error) = state.registry.persist_one(&spec.id) {
            blockers.push(format!("{}: could not persist host freeze: {error}", spec.id));
            continue;
        }
        if !d.state().adopted.is_empty() || !d.state().rollouts.is_empty()
            || d.state().create_attempts.iter().any(|a| a.sandbox_id.is_none() || a.allocation.is_some() && !a.runtime_observed) {
            blockers.push(format!("{}: shared, rollout or unresolved allocation requires reconciliation", spec.id));
            continue;
        }
        let targets: std::collections::BTreeSet<_> = d.backends().iter().map(|b| b.sandbox_id.clone())
            .chain(d.pending().iter().map(|p| p.sandbox_id.clone()))
            .chain(d.state().suspended.iter().cloned()).collect();
        for sandbox in targets {
            if state.registry.deployments().values().any(|other| other.spec.id != spec.id
                && crate::disks::DiskStore::references_disk(other, &sandbox)) {
                blockers.push(format!("{}: shared sandbox {sandbox}", spec.id));
                continue;
            }
            d.mutate_state(|s| { if !s.suspended.contains(&sandbox) { s.suspended.push(sandbox.clone()); } });
            if state.registry.persist_one(&spec.id).is_err() {
                blockers.push(format!("{}: retained target could not be saved", spec.id));
                continue;
            }
            match state.autoscaler.vms().suspend(&sandbox).await {
                Ok(()) => {
                    d.set_backends(d.backends().iter().filter(|b| b.sandbox_id != sandbox).cloned().collect());
                    d.set_pending(d.pending().iter().filter(|p| p.sandbox_id != sandbox).cloned().collect());
                }
                Err(error) => blockers.push(format!("{}: stop {sandbox} remains unconfirmed: {error}", spec.id)),
            }
        }
        if state.registry.persist_one(&spec.id).is_err() {
            blockers.push(format!("{}: stop result could not be saved", spec.id));
        }
    }
    blockers
}

async fn company_deletion_status(State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>, Path(id): Path<String>) -> Response {
    let Some(d) = state.registry.get(&id).filter(|d| recovery_authorized(&caller, &d.spec)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(identity) = crate::company_deletion::Store::identity(&d.spec) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if state.registry.all_specs().iter().any(|spec| crate::company_deletion::Store::identity(spec).as_ref() == Some(&identity)
        && !recovery_authorized(&caller, spec)) {
        return forbidden("deletion status requires admin access to every company role");
    }
    let operation = match state.registry.company_deletions.get(&identity) {
        Ok(Some(operation)) => operation,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
    };
    match state.registry.company_deletions.resources(&identity) {
        Ok(resources) if resources.values().any(|resource|
            !caller.may_touch(&resource.deployment, Some(&identity.namespace))) =>
            return forbidden("deletion status requires admin access to historical company roles"),
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
        _ => {}
    }
    let Some(disks) = &state.disks else { return disks_off(); };
    match disks.company_backups(&identity) {
        Ok(backups) if backups.iter().any(|backup| !caller.may_touch(&backup.deployment, Some(&identity.namespace))) =>
            return forbidden("deletion status requires admin access to historical company roles"),
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE,error).into_response(),
        _ => {}
    }
    match crate::erasure::Journal::inspect(disks.config(), &identity, state.fleet_store.as_ref().map(|fleet| fleet.pg())) {
        Ok(receipts) => Json(serde_json::json!({"operation":operation,
            "recorded_resources_erased":!receipts.is_empty() && receipts.values().all(|receipt|
                receipt.confirmed && receipt.receipt.as_ref().is_some_and(|report|
                    report["recorded_resources_erased"] == true && report["resources"].as_array()
                        .is_some_and(|resources| resources.iter().all(|resource| resource["status"] == "erased")))),
            "hosts":receipts,
            "company_erasure_complete":false,"scope":"last observed cleanup receipts; unverified copies remain blocked"})).into_response(),
        Err(error) => err(StatusCode::SERVICE_UNAVAILABLE,error).into_response(),
    }
}

async fn record_company_archive_receipt(State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>, Json(receipt): Json<serde_json::Value>) -> Response {
    if !caller.covers_fleet() || matches!(caller, Caller::Ungated) {
        return forbidden("archive receipts require a fleet service credential");
    }
    let Ok(identity) = serde_json::from_value::<crate::erasure::CompanyIdentity>(serde_json::json!({
        "account_id":receipt["account_id"],"namespace":receipt["namespace"],"company":receipt["company"]
    })) else { return err(StatusCode::BAD_REQUEST, "invalid archive receipt identity").into_response(); };
    match state.registry.company_deletions.record_archive_receipt(&identity, &receipt) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => err(StatusCode::CONFLICT, error).into_response(),
    }
}

/// Cloud's service worker drives existing durable requests. It cannot create
/// a new request or infer a company from a user-supplied resource name.
async fn reconcile_company_deletions(State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>, headers: HeaderMap) -> Response {
    if !caller.covers_fleet() || matches!(caller, Caller::Ungated) {
        return forbidden("company cleanup requires a fleet service credential");
    }
    let operations = match state.registry.company_deletions.list() {
        Ok(operations) => operations,
        Err(error) => return err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
    };
    let mut results = Vec::new();
    for op in operations {
        let freeze = erase_company(State(state.clone()), axum::Extension(caller.clone()), Path(op.deployment.clone()),
            Query(CompanyErasureQuery::default()), headers.clone(),
            Json(CompanyErasureRequest { confirm_company_deletion: op.deployment.clone(), expected_identity: Some(op.identity.clone()) })).await;
        let freeze_status = freeze.status();
        let freeze_receipt = axum::body::to_bytes(freeze.into_body(), 4 << 20).await.ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        let frozen = freeze_status == StatusCode::ACCEPTED && freeze_receipt.as_ref().is_some_and(|receipt|
            receipt["state"] == "retained_pending_purge" && receipt["blockers"].as_array().is_some_and(|rows| rows.is_empty()));
        let archives: std::collections::BTreeSet<_> = state.registry.all_specs().iter()
            .filter(|spec| crate::company_deletion::Store::identity(spec).as_ref() == Some(&op.identity))
            .filter_map(|spec| spec.vm.as_ref()?.workspace_archive.as_ref()?.archive_id.clone()).collect();
        let archive_request = serde_json::json!({"identity":op.identity,"requested_at":op.requested_at,
            "purge_after":op.purge_after,"fleet_frozen":frozen,"storage_writers_quiesced":false,
            "referenced_archives":archives});
        if !frozen {
            results.push(serde_json::json!({"deployment":op.deployment,"status":freeze_status.as_u16(),"receipt":freeze_receipt,
                "archive_request":archive_request}));
            continue;
        }
        let response = erase_company(State(state.clone()), axum::Extension(caller.clone()), Path(op.deployment.clone()),
            Query(CompanyErasureQuery { scope: None, process: true, backups: false }), headers.clone(),
            Json(CompanyErasureRequest { confirm_company_deletion: op.deployment.clone(), expected_identity: Some(op.identity) })).await;
        let status = response.status();
        let receipt = axum::body::to_bytes(response.into_body(),4 << 20).await.ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        results.push(serde_json::json!({"deployment":op.deployment,"status":status.as_u16(),"receipt":receipt,
            "archive_request":archive_request}));
    }
    Json(serde_json::json!({"operations":results})).into_response()
}

/// `GET /storage` — the disk console.
async fn storage_console(
    State(state): State<AdminState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    Html(render_page(&state, &state.disks_html, &headers))
}

// ---- images ---------------------------------------------------------------

#[allow(clippy::result_large_err)]
fn images_of(state: &AdminState) -> Result<&Arc<crate::images::ImageCatalog>, Response> {
    state.images.as_ref().ok_or_else(|| {
        err(StatusCode::SERVICE_UNAVAILABLE, "the image inventory is not running").into_response()
    })
}

fn image_error(e: crate::images::ImageError) -> Response {
    use crate::images::ImageError as E;
    let status = match &e {
        E::NotFound(_) => StatusCode::NOT_FOUND,
        E::InUse(..) | E::NotEligible(..) => StatusCode::CONFLICT,
        E::Unclassifiable(_) | E::Unsupported => StatusCode::SERVICE_UNAVAILABLE,
        E::Unverified(..) | E::Failed(_) => StatusCode::BAD_GATEWAY,
    };
    let mut body = serde_json::json!({ "error": e.to_string() });
    if let E::InUse(_, refs, sandboxes) = &e {
        body["references"] = serde_json::to_value(refs).unwrap_or_default();
        if !sandboxes.is_empty() {
            body["sandboxes"] = serde_json::to_value(sandboxes).unwrap_or_default();
        }
    }
    (status, Json(body)).into_response()
}

fn bad_image_name(name: &str) -> Option<Response> {
    (!crate::images::is_catalog_name(name)).then(|| {
        err(StatusCode::BAD_REQUEST, format!("{name:?} is not an image name")).into_response()
    })
}

/// `GET /images` — heyvm's catalog, what references each image, and what the
/// offload pacer would do with it. Fleet-wide: images are shared across
/// namespaces now that they are named by content.
async fn list_images(State(state): State<AdminState>) -> Response {
    match images_of(&state) {
        Ok(images) => Json(images.inventory().await).into_response(),
        Err(r) => r,
    }
}

/// `POST /images/sweep` — one offload pass now.
async fn sweep_images(State(state): State<AdminState>) -> Response {
    match images_of(&state) {
        Ok(images) => Json(images.sweep().await).into_response(),
        Err(r) => r,
    }
}

/// `POST /images/:name/offload` — verify the remote copy, then delete it from
/// heyvm. Skips the idle age, and nothing else.
async fn offload_image(State(state): State<AdminState>, Path(name): Path<String>) -> Response {
    if let Some(r) = bad_image_name(&name) {
        return r;
    }
    let images = match images_of(&state) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match images.offload(&name, true).await {
        Ok(()) => Json(images.store().get(&name)).into_response(),
        Err(e) => image_error(e),
    }
}

/// `DELETE /images/:name` — remove an unreferenced image outright.
async fn delete_image(State(state): State<AdminState>, Path(name): Path<String>) -> Response {
    if let Some(r) = bad_image_name(&name) {
        return r;
    }
    let images = match images_of(&state) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match images.delete(&name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => image_error(e),
    }
}

#[derive(Debug, Deserialize)]
struct PatchImage {
    pinned: bool,
}

/// `PATCH /images/:name` — `{pinned}`. A pin is a reference: a pinned image
/// is never offloaded or deleted.
async fn patch_image(
    State(state): State<AdminState>,
    Path(name): Path<String>,
    Json(body): Json<PatchImage>,
) -> Response {
    if let Some(r) = bad_image_name(&name) {
        return r;
    }
    let images = match images_of(&state) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match images.set_pinned(&name, body.pinned) {
        Ok(record) => Json(record).into_response(),
        Err(e) => image_error(e),
    }
}

// ---- plugins --------------------------------------------------------------

/// `GET /plugins` — the plugin console.
async fn plugins_console(
    State(state): State<AdminState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    Html(render_page(&state, &state.plugins_html, &headers))
}

/// `GET /api/plugins` — every built-in plugin, its record and its live status.
///
/// View tier: the console renders it. A plugin's configuration never holds a
/// credential (those are secret references), so there is nothing here the
/// view tier should not read.
async fn list_plugins(State(state): State<AdminState>) -> Response {
    Json(state.plugins.list().await).into_response()
}

/// `GET /api/plugins/:id`
async fn get_plugin(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    match state.plugins.get(&id).await {
        Some(view) => Json(view).into_response(),
        None => err(StatusCode::NOT_FOUND, format!("no plugin named {id:?}")).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct PutPlugin {
    enabled: bool,
    /// Omitted keeps the stored configuration.
    #[serde(default)]
    config: Option<serde_json::Value>,
}

/// `PUT /api/plugins/:id` — `{enabled, config?}`.
async fn put_plugin(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<PutPlugin>,
) -> Response {
    set_plugin(&state, &id, body.enabled, body.config).await
}

/// `POST /api/plugins/:id/enable`
async fn enable_plugin(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    set_plugin(&state, &id, true, None).await
}

/// `POST /api/plugins/:id/disable`
async fn disable_plugin(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    set_plugin(&state, &id, false, None).await
}

async fn set_plugin(
    state: &AdminState,
    id: &str,
    enabled: bool,
    config: Option<serde_json::Value>,
) -> Response {
    match state.plugins.set(id, enabled, config).await {
        Ok(view) => {
            // Switching an auto-installing plugin on reaches every namespace
            // that already exists, not only the ones created afterwards.
            if view.enabled && view.per_namespace {
                for ns in known_namespaces(state) {
                    state.plugins.auto_install(&ns, None).await;
                }
            }
            match state.plugins.get(id).await {
                Some(fresh) => Json(fresh).into_response(),
                None => Json(view).into_response(),
            }
        }
        Err(e) => plugin_set_error(e),
    }
}

/// Every namespace app-lb knows: declared ones and any a deployment names.
fn known_namespaces(state: &AdminState) -> std::collections::BTreeSet<String> {
    state
        .namespaces
        .list()
        .iter()
        .map(|n| n.name.clone())
        .chain(state.registry.deployments().values().map(|d| d.spec.namespace.clone()))
        .collect()
}

async fn auto_install_plugins(state: &AdminState, ns: &str, caller: Option<&Caller>) {
    let by = caller.and_then(Caller::principal).or_else(|| Some("auto".into()));
    let installed = state.plugins.auto_install(ns, by).await;
    if !installed.is_empty() {
        tracing::info!(namespace = ns, plugins = ?installed, "installed plugins in namespace automatically");
    }
}

fn plugin_set_error(e: crate::plugins::SetError) -> Response {
    use crate::plugins::SetError;
    match e {
        e @ SetError::NotFound => err(StatusCode::NOT_FOUND, e.to_string()).into_response(),
        e @ SetError::Invalid(_) => err(StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        e @ SetError::Io(_) => {
            err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
        e @ SetError::Disabled(_) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": e.to_string(), "code": "plugin_disabled" })),
        )
            .into_response(),
        e @ SetError::Conflict(_) => err(StatusCode::CONFLICT, e.to_string()).into_response(),
        e @ SetError::Elsewhere { .. } => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": e.to_string(), "code": "plugin_elsewhere" })),
        )
            .into_response(),
    }
}

/// `GET /api/plugins/:id/installs` — the namespaces that installed a
/// per-namespace plugin. Fleet-wide: it is what app-obs reads, with the
/// operator credential, to learn what to collect.
async fn plugin_installs(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    match state.plugins.installs(&id) {
        Some(view) => Json(view).into_response(),
        None => err(
            StatusCode::NOT_FOUND,
            format!("no plugin named {id:?} can be installed in a namespace"),
        )
        .into_response(),
    }
}

/// The namespace a `/namespaces/:name/plugins…` route acts on, read
/// positionally off the real path the way [`deployment_of`] reads an id.
fn namespace_plugin_target<'a>(matched: &str, path: &'a str) -> Option<&'a str> {
    // `plugin-console` is not a `plugins` prefix: it is named on its own.
    if !matched.starts_with("/namespaces/:name/plugins")
        && !matched.starts_with("/namespaces/:name/plugin-console")
    {
        return None;
    }
    path.split('/').nth(2).filter(|s| !s.is_empty())
}

/// The namespace a `/namespaces/:name/tunnels…` route acts on.
fn namespace_tunnel_target<'a>(matched: &str, path: &'a str) -> Option<&'a str> {
    if !matched.starts_with("/namespaces/:name/tunnels") {
        return None;
    }
    path.split('/').nth(2).filter(|s| !s.is_empty())
}

/// The namespace a `/namespaces/:name/artifacts…` route acts on.
fn namespace_artifact_target<'a>(matched: &str, path: &'a str) -> Option<&'a str> {
    if matched != "/namespaces/:name/artifacts" && !matched.starts_with("/namespaces/:name/artifacts/") {
        return None;
    }
    path.split('/').nth(2).filter(|s| !s.is_empty())
}

/// `GET /namespaces/:name/artifacts` — see [`crate::store_gateway::describe`].
/// The same API is the `artifacts` plugin's namespace surface; this path
/// stays for the clients that predate it.
async fn namespace_artifacts(State(state): State<AdminState>, Path(ns): Path<String>) -> Response {
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    crate::store_gateway::describe(&ns, state.artifact_store.current().as_deref())
}

/// `GET|HEAD /namespaces/:name/artifacts/*rest` — a read of the namespace's
/// tags, manifests, blobs or repositories. The gate checked reach and tier.
async fn read_namespace_artifact(
    State(state): State<AdminState>,
    Path((ns, rest)): Path<(String, String)>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> Response {
    forward_namespace_artifact(&state, &ns, &rest, method, headers, None).await
}

/// `PUT|DELETE /namespaces/:name/artifacts/*rest` — publish a blob, manifest,
/// tag or repository setting, or remove a tag. Changing what a namespace's
/// deployments will pull is the namespace administrator's call, so a token
/// narrowed to a few of its deployments is read-only here.
async fn write_namespace_artifact(
    State(state): State<AdminState>,
    Path((ns, rest)): Path<(String, String)>,
    method: axum::http::Method,
    caller: Option<axum::Extension<Caller>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    if let Some(c) = caller.as_deref()
        && !c.administers_namespace(&ns)
    {
        return err(
            StatusCode::FORBIDDEN,
            format!("publishing artifacts needs an admin credential for all of namespace \"{ns}\""),
        )
        .into_response();
    }
    forward_namespace_artifact(&state, &ns, &rest, method, headers, Some(body)).await
}

async fn forward_namespace_artifact(
    state: &AdminState,
    ns: &str,
    rest: &str,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Option<axum::body::Body>,
) -> Response {
    if let Some(r) = bad_namespace(ns) {
        return r;
    }
    let Ok(method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return err(StatusCode::METHOD_NOT_ALLOWED, "unsupported method").into_response();
    };
    crate::store_gateway::serve(state.artifact_store.current(), ns, rest, method, &headers, body).await
}

fn bad_namespace(ns: &str) -> Option<Response> {
    (!crate::config::is_valid_namespace(ns)).then(|| {
        err(StatusCode::BAD_REQUEST, format!("{ns:?} is not a valid namespace name")).into_response()
    })
}

// ---- namespace tunnels ----------------------------------------------------
//
// An app-lb behind NAT registers itself here as a `tunnel` deployment in a
// namespace (`docs/design/app-lb-namespace-tunnels.md`). The deployment is an
// ordinary one — routes, certificates, the auth gate — whose backend this
// host's tunnel dialer bridges to the registering node.

/// The most hostnames one tunnel may claim.
const MAX_TUNNEL_HOSTS: usize = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TunnelRegistration {
    node_id: String,
    #[serde(default)]
    relay_url: Option<String>,
    hostnames: Vec<String>,
    #[serde(default)]
    lease_secs: Option<u64>,
    /// The node's incarnation; see `TunnelSpec::epoch`.
    #[serde(default)]
    epoch: Option<String>,
    proof: TunnelProof,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TunnelProof {
    ts: u64,
    sig: String,
}

#[derive(Serialize)]
struct TunnelRegistered {
    deployment: String,
    namespace: String,
    urls: Vec<String>,
    /// The endpoint ids that will dial the node: the only ones it should let in.
    dialer_ids: Vec<String>,
    lease_secs: u64,
}

/// A tunnel's name is its deployment id: one DNS-safe label.
fn valid_tunnel_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The host this request was addressed to, as a proof names it.
fn request_host(headers: &HeaderMap) -> String {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let host = host
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(h, _)| h);
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// May `caller` register or release tunnel `name` in `ns`? The gate has
/// already confined it to `ns`.
fn may_register_tunnel(caller: Option<&Caller>, ns: &str, name: &str) -> bool {
    match caller {
        None | Some(Caller::Operator | Caller::Ungated) => true,
        Some(Caller::Token(t)) if t.tunnel => t.deployments.is_empty() || t.allows(name),
        Some(c) => c.administers_namespace(ns),
    }
}

/// `GET /namespaces/:name/tunnels` — the namespace's tunnels and whether each
/// is live.
async fn namespace_tunnels(State(state): State<AdminState>, Path(ns): Path<String>) -> Response {
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    let now = now_secs();
    let mut rows: Vec<serde_json::Value> = state
        .registry
        .deployments()
        .values()
        .filter(|d| d.spec.namespace == ns)
        .filter_map(|d| {
            let t = d.spec.tunnel.as_ref()?;
            Some(serde_json::json!({
                "name": d.spec.id,
                "hostnames": d.spec.routes.iter().filter_map(|r| r.host.clone()).collect::<Vec<_>>(),
                "node_id": t.node_id,
                "live": t.live(now),
                "healthy": d.backends().iter().any(|b| b.is_available()),
                "renewed_at": t.renewed_at,
                "lease_secs": t.lease_secs,
            }))
        })
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Json(rows).into_response()
}

/// `PUT /namespaces/:name/tunnels/:tunnel` — register, or refresh, a tunnel.
async fn register_tunnel(
    State(state): State<AdminState>,
    Path((ns, name)): Path<(String, String)>,
    caller: Option<axum::Extension<Caller>>,
    headers: HeaderMap,
    Json(body): Json<TunnelRegistration>,
) -> Response {
    let caller = caller.as_deref();
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    let Some(dialer) = state.tunnels.clone() else {
        return err(StatusCode::NOT_IMPLEMENTED, "this app-lb does not serve tunnels").into_response();
    };
    if !valid_tunnel_name(&name) {
        return err(StatusCode::BAD_REQUEST, "a tunnel name is one lowercase DNS label").into_response();
    }
    if !may_register_tunnel(caller, &ns, &name) {
        return err(StatusCode::FORBIDDEN, out_of_scope(&name)).into_response();
    }

    // The node proves it is the node: otherwise a namespace could point its
    // hostname at somebody else's app-lb.
    let now = now_secs();
    if body.proof.ts.abs_diff(now) > crate::tunnel_dialer::PROOF_SKEW_SECS {
        return err(StatusCode::BAD_REQUEST, "proof.ts is too far from this app-lb's clock").into_response();
    }
    let message = crate::tunnel_dialer::proof_message(&ns, &name, &body.node_id, body.proof.ts, &request_host(&headers));
    if let Err(why) = crate::tunnel_dialer::verify_proof(&body.node_id, &message, &body.proof.sig) {
        return err(StatusCode::FORBIDDEN, why).into_response();
    }

    // Which hostnames: the operator's policy for the namespace, else one label
    // under the deploy base ending `--<namespace>`.
    let mut hosts: Vec<String> = body.hostnames.iter().map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()).collect();
    hosts.sort();
    hosts.dedup();
    if hosts.is_empty() || hosts.len() > MAX_TUNNEL_HOSTS {
        return err(StatusCode::BAD_REQUEST, format!("a tunnel claims 1 to {MAX_TUNNEL_HOSTS} hostnames")).into_response();
    }
    let declared = state.namespaces.get(&ns).map(|n| n.hosts.clone()).unwrap_or_default();
    let policy = if declared.is_empty() {
        crate::config::default_tunnel_hosts(&ns, state.deploy_base_domain.as_deref())
    } else {
        Some(declared)
    };
    let Some(policy) = policy else {
        return err(
            StatusCode::CONFLICT,
            format!("namespace {ns:?} has no hostnames for tunnels: the operator declares its `hosts`"),
        )
        .into_response();
    };
    if let Some(bad) = hosts.iter().find(|h| !crate::config::host_allowed(&policy, h)) {
        return err(
            StatusCode::FORBIDDEN,
            format!("{bad:?} is outside the hostnames namespace {ns:?} may claim ({})", policy.join(", ")),
        )
        .into_response();
    }

    let _change = state.registry.change_guard().await;
    let existing = state.registry.get(&name);
    if let Some(old) = &existing {
        if old.spec.namespace != ns {
            return err(StatusCode::FORBIDDEN, out_of_scope(&name)).into_response();
        }
        if old.spec.tunnel.is_none() {
            return err(StatusCode::CONFLICT, format!("{name:?} is a deployment, not a tunnel")).into_response();
        }
    }
    if state.registry.foreign().contains_key(&name) {
        return err(StatusCode::CONFLICT, format!("{name:?} is placed on another fleet host")).into_response();
    }
    if existing.is_none() {
        let local = state.registry.deployments();
        let foreign = state.registry.foreign();
        let held = local.values().map(|d| &d.spec).chain(foreign.values().map(|s| &**s))
            .filter(|s| s.namespace == ns && s.tunnel.is_some())
            .count();
        if held >= state.tunnels_per_namespace {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                format!("namespace {ns:?} already holds {held} tunnels, its limit; release one first"),
            )
            .into_response();
        }
    }

    let tunnel = crate::config::TunnelSpec {
        node_id: body.node_id.to_ascii_lowercase(),
        relay_url: body.relay_url.filter(|r| !r.is_empty()),
        lease_secs: body.lease_secs.unwrap_or(300),
        renewed_at: now,
        epoch: body.epoch.filter(|e| !e.is_empty() && e.len() <= 64),
    };
    let routes: Vec<crate::config::RouteRule> = hosts
        .iter()
        .map(|h| serde_json::from_value(serde_json::json!({ "host": h })).expect("a host route"))
        .collect();
    // A refresh keeps everything the namespace set since (an auth gate,
    // maintenance): only where the node is, and what it claims, are the
    // node's to say.
    let same_pool = existing.as_ref().is_some_and(|old| {
        old.spec.tunnel.as_ref().is_some_and(|t| t.node_id == tunnel.node_id && t.relay_url == tunnel.relay_url && t.epoch == tunnel.epoch)
            && old.spec.routes == routes
    });
    let mut spec = match &existing {
        Some(old) => old.spec.clone(),
        None => match serde_json::from_value::<DeploymentSpec>(serde_json::json!({
            "id": name, "namespace": ns, "routes": [], "tunnel": tunnel,
        })) {
            Ok(spec) => spec,
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        },
    };
    spec.routes = routes;
    spec.tunnel = Some(tunnel);
    spec.health.path = Some(crate::proxy::TUNNEL_HEALTH_PATH.into());
    if spec.placement.is_none()
        && let Some(host) = state.registry.fleet_host()
    {
        spec.placement = Some(crate::config::Placement::pinned(host));
    }
    stamp_owner(&mut spec, caller, &state.namespaces);
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Some(host) = unclaimable_host(&state, &spec) {
        return err(StatusCode::CONFLICT, format!("host {host:?} is routed by another namespace")).into_response();
    }
    let lease_secs = spec.tunnel.as_ref().map_or(300, |t| t.lease_secs);
    let urls = hosts.iter().map(|h| format!("https://{h}")).collect();
    if same_pool {
        state.registry.update(spec);
    } else {
        state.registry.upsert(spec);
    }
    if let Err(e) = state.registry.persist_one(&name) {
        tracing::error!(tunnel = %name, error = %e, "tunnel registration was not persisted");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not persist the tunnel").into_response();
    }
    dialer.sync();
    if !same_pool {
        tracing::info!(namespace = %ns, tunnel = %name, hosts = ?hosts, "tunnel registered");
    }
    Json(TunnelRegistered { deployment: name, namespace: ns, urls, dialer_ids: dialer.ids(), lease_secs }).into_response()
}

/// `DELETE /namespaces/:name/tunnels/:tunnel` — release one.
async fn release_namespace_tunnel(
    State(state): State<AdminState>,
    Path((ns, name)): Path<(String, String)>,
    caller: Option<axum::Extension<Caller>>,
) -> Response {
    let caller = caller.as_deref();
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    if !may_register_tunnel(caller, &ns, &name) {
        return err(StatusCode::FORBIDDEN, out_of_scope(&name)).into_response();
    }
    let _change = state.registry.change_guard().await;
    match state.registry.get(&name) {
        Some(d) if d.spec.namespace == ns && d.spec.tunnel.is_some() => {}
        _ => return err(StatusCode::NOT_FOUND, format!("no tunnel {name:?} in {ns:?}")).into_response(),
    }
    if state.registry.remove(&name).is_none() {
        return err(StatusCode::CONFLICT, format!("{name:?} cannot be removed while work is pending on it")).into_response();
    }
    if let Err(e) = state.registry.persist_one(&name) {
        tracing::error!(tunnel = %name, error = %e, "tunnel release was not persisted");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not persist the release").into_response();
    }
    if let Some(dialer) = &state.tunnels {
        dialer.sync();
    }
    tracing::info!(namespace = %ns, tunnel = %name, "tunnel released");
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /namespaces/:name/plugins` — what this namespace may install and
/// whether it has. The gate has checked the caller reaches the namespace.
async fn namespace_plugins(State(state): State<AdminState>, Path(ns): Path<String>) -> Response {
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    Json(state.plugins.namespace_plugins(&ns)).into_response()
}

/// `GET /namespaces/:name/plugins/:id`
async fn namespace_plugin(
    State(state): State<AdminState>,
    Path((ns, id)): Path<(String, String)>,
) -> Response {
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    match state.plugins.namespace_plugins(&ns).into_iter().find(|p| p.id == id) {
        Some(view) => Json(view).into_response(),
        None => err(
            StatusCode::NOT_FOUND,
            format!("no plugin named {id:?} can be installed in a namespace"),
        )
        .into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct InstallPlugin {
    #[serde(default)]
    config: Option<serde_json::Value>,
}

/// Installing changes what the namespace's apps send to a shared collector,
/// so it is the namespace administrator's call: a token narrowed to a few of
/// the namespace's deployments does not get to decide it for the rest.
fn refuse_unless_administers(caller: Option<&Caller>, ns: &str) -> Option<Response> {
    match caller {
        Some(c) if !c.administers_namespace(ns) => Some(
            err(
                StatusCode::FORBIDDEN,
                format!(
                    "installing a plugin needs an admin credential for all of namespace \"{ns}\""
                ),
            )
            .into_response(),
        ),
        _ => None,
    }
}

/// `PUT /namespaces/:name/plugins/:id` — `{config?}`.
async fn install_namespace_plugin(
    State(state): State<AdminState>,
    Path((ns, id)): Path<(String, String)>,
    caller: Option<axum::Extension<Caller>>,
    body: Option<Json<InstallPlugin>>,
) -> Response {
    let caller = caller.as_deref();
    if let Some(r) = bad_namespace(&ns).or_else(|| refuse_unless_administers(caller, &ns)) {
        return r;
    }
    let config = body
        .and_then(|Json(b)| b.config)
        .unwrap_or_else(|| serde_json::json!({}));
    let by = caller.and_then(Caller::principal);
    match state.plugins.install(&id, &ns, config, by).await {
        Ok(view) => Json(view).into_response(),
        Err(e) => plugin_set_error(e),
    }
}

/// `DELETE /namespaces/:name/plugins/:id`
async fn uninstall_namespace_plugin(
    State(state): State<AdminState>,
    Path((ns, id)): Path<(String, String)>,
    caller: Option<axum::Extension<Caller>>,
) -> Response {
    if let Some(r) = bad_namespace(&ns).or_else(|| refuse_unless_administers(caller.as_deref(), &ns)) {
        return r;
    }
    match state.plugins.uninstall(&id, &ns).await {
        Ok(view) => Json(view).into_response(),
        Err(e) => plugin_set_error(e),
    }
}

/// `/namespaces/:name/plugins/:id/*rest` — a plugin's namespace surface. A
/// `GET` arrives here through the view tier and anything else through the
/// CRUD tier; the plugin sees the request relative to its own prefix.
async fn namespace_plugin_surface(
    State(state): State<AdminState>,
    Path((ns, id, _rest)): Path<(String, String, String)>,
    caller: Option<axum::Extension<Caller>>,
    mut req: Request,
) -> Response {
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    // Who is asking, for a plugin whose upstream records it. Ungated (no
    // `Caller`) is the operator's loopback, which administers everything.
    let caller = caller.as_deref();
    req.extensions_mut().insert(crate::plugins::ns_proxy::NamespaceActor {
        principal: caller.and_then(Caller::principal),
        email: caller.and_then(Caller::email),
        admin: caller.is_none_or(|c| c.administers_namespace(&ns)),
    });
    let prefix = format!("/namespaces/{ns}/plugins/{id}");
    let rest = req
        .uri()
        .path()
        .strip_prefix(&prefix)
        .unwrap_or("/")
        .to_string();
    let rest = if rest.is_empty() { "/".to_string() } else { rest };
    let rewritten = match req.uri().query() {
        Some(q) => format!("{rest}?{q}"),
        None => rest,
    };
    match rewritten.parse() {
        Ok(uri) => *req.uri_mut() = uri,
        Err(_) => return err(StatusCode::BAD_REQUEST, "unparseable plugin path").into_response(),
    }
    state.plugins.dispatch_namespace(&id, &ns, req).await
}

/// `GET /namespaces/:name/plugin-console` — the plugins a namespace can
/// install, with an Install button for its administrator and an Open link
/// to each installed plugin's dashboard. Walled by the namespace like the
/// rest of `/namespaces/:name/plugins`.
async fn namespace_plugin_console(
    State(state): State<AdminState>,
    Path(ns): Path<String>,
    headers: axum::http::HeaderMap,
    caller: Option<axum::Extension<Caller>>,
) -> Response {
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    let caller = caller.map(|axum::Extension(c)| c);
    let bar = render_topbar(
        &state,
        &headers,
        caller.as_ref(),
        Some(&ns),
        crate::topbar::Page::NamespacePlugins,
        "",
        "",
    );
    let page = render_page(&state, &state.namespace_plugins_html, &headers)
        .replace("{{NAMESPACE}}", &html_escape(&ns))
        .replace("{{TOPBAR}}", &bar);
    ([(axum::http::header::CACHE_CONTROL, "no-store")], Html(page)).into_response()
}

/// `GET /namespaces/:name/plugin-console/:id` — one plugin's dashboard,
/// framed under app-lb's own bar. The frame's page comes from the plugin's
/// namespace surface, so it is served only where that is: an installed,
/// enabled plugin. The page says which of those is missing.
async fn namespace_plugin_frame(
    State(state): State<AdminState>,
    Path((ns, id)): Path<(String, String)>,
    headers: axum::http::HeaderMap,
    caller: Option<axum::Extension<Caller>>,
) -> Response {
    if let Some(r) = bad_namespace(&ns) {
        return r;
    }
    let Some(view) = state.plugins.namespace_plugin(&id, &ns) else {
        return err(
            StatusCode::NOT_FOUND,
            format!("no plugin named {id:?} can be installed in a namespace"),
        )
        .into_response();
    };
    let caller = caller.map(|axum::Extension(c)| c);
    let bar = render_topbar(
        &state,
        &headers,
        caller.as_ref(),
        Some(&ns),
        crate::topbar::Page::NamespacePlugins,
        "",
        "",
    );
    let page = render_page(&state, &state.plugin_frame_html, &headers)
        .replace("{{NAMESPACE}}", &html_escape(&ns))
        .replace("{{TOPBAR}}", &bar)
        .replace("{{PLUGIN_ID}}", &html_escape(view.id))
        .replace("{{PLUGIN_NAME}}", &html_escape(view.name));
    ([(axum::http::header::CACHE_CONTROL, "no-store")], Html(page)).into_response()
}

/// `GET /network` — the network topology console.
///
/// A 2D-canvas visualiser of the request path: ingress → hostnames →
/// deployments → VMs, with traffic-flow animation. Reads the same
/// `/metrics?summary=false` and `/ingress` endpoints the dashboard does and
/// polls at the same 2s cadence, so the two never disagree about the fleet.
/// View tier for the same reason the dashboard is: it renders `/metrics`, so
/// it must work with whatever credentials the browser already has.
async fn network_console(
    State(state): State<AdminState>,
    Query(q): Query<PageQuery>,
    headers: axum::http::HeaderMap,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let caller = caller.map(|axum::Extension(c)| c);
    let namespace = page_namespace(q.namespace.as_deref(), caller.as_ref());
    let bar = render_topbar(
        &state,
        &headers,
        caller.as_ref(),
        namespace.as_deref(),
        crate::topbar::Page::Network,
        r#"<a class="btn btn-sm" id="scope-toggle" hidden></a>
      <span class="pill"><span class="dot" id="livedot"></span><span id="updated">connecting…</span></span>"#,
        r#"<button class="btn btn-sm" id="pausebtn">Pause</button>"#,
    );
    Html(render_page(
        &state,
        &state.network_html.replace("{{TOPBAR}}", &bar),
        &headers,
    ))
}

// ---- the event feed -------------------------------------------------------

#[derive(Serialize)]
struct FeedIndexEntry {
    namespace: String,
    events: usize,
}

/// `GET /feeds` — the namespaces that have events, narrowed to what the caller
/// may read. A discovery aid for the dashboard and `heyctl`, not the feed
/// itself.
async fn feeds_index(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let out: Vec<FeedIndexEntry> = state
        .feed
        .namespaces()
        .into_iter()
        .filter(|ns| caller.as_ref().is_none_or(|c| c.0.reaches_namespace(ns)))
        .map(|ns| {
            let events = state.feed.recent(&ns, usize::MAX).len();
            FeedIndexEntry { namespace: ns, events }
        })
        .collect();
    Json(out)
}

/// One row of `GET /namespaces`.
#[derive(Serialize)]
struct NamespaceEntry {
    namespace: String,
    /// Deployments in it that *this caller* may see. A count rather than a list
    /// because the list is `GET /deployments?namespace=…`, which narrows itself
    /// the same way.
    deployments: usize,
    /// Whether a namespace *object* exists, as opposed to the name being one a
    /// deployment happens to mention. Both are real namespaces and behave
    /// identically for scoping; the difference is only whether anything can be
    /// deleted, and whether there is anywhere to hang a description.
    declared: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    /// The operator's hostname policy, when one is declared.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
    /// The account recorded as owning it (see `NamespaceSpec::owner_account`).
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_account: Option<String>,
    /// Pool gauges summed over the deployments counted in `deployments`, only
    /// when asked for with `?stats=true` — the dashboard's namespace directory
    /// reads it so an operator can see which room needs attention before
    /// opening it. This server's own pools, never another gateway's.
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<NamespaceStats>,
}

#[derive(Deserialize, Default)]
struct NamespacesQuery {
    #[serde(default)]
    stats: bool,
}

/// What [`NamespaceEntry::stats`] carries: backends and requests in flight,
/// and how many deployments sit in each serving state.
#[derive(Serialize, Default, Clone, Debug, PartialEq, Eq)]
struct NamespaceStats {
    desired: u64,
    ready: usize,
    pending: usize,
    draining: usize,
    in_flight: usize,
    /// Deployments by serving state (`healthy`, `degraded`, `starting`,
    /// `draining`, `down`, `idle`); a state nothing is in is left out.
    health: BTreeMap<&'static str, usize>,
}

impl NamespaceStats {
    fn add(&mut self, d: &crate::deployment::Deployment) {
        let backends = d.backends();
        let ready = backends.len();
        let draining = backends.iter().filter(|b| b.is_draining()).count();
        let pending = d.pending().len();
        let desired = d.desired_replicas();
        self.desired += u64::from(desired);
        self.ready += ready;
        self.pending += pending;
        self.draining += draining;
        self.in_flight += d.total_in_flight();
        let state = serving_state(deployment_kind(d), ready, draining, pending, desired as usize);
        *self.health.entry(state).or_insert(0) += 1;
    }
}

/// Serving state from pool gauges alone — the rule `fleet::pool_health`
/// applies to a remote gateway's pools, so the namespace directory and the
/// cross-server rollup agree on what "degraded" means.
fn serving_state(kind: &str, ready: usize, draining: usize, pending: usize, desired: usize) -> &'static str {
    if kind == "site" {
        return "healthy";
    }
    let serving = ready.saturating_sub(draining);
    if desired == 0 && serving == 0 {
        return if pending > 0 { "starting" } else { "idle" };
    }
    if serving >= desired {
        "healthy"
    } else if serving > 0 {
        "degraded"
    } else if pending > 0 {
        "starting"
    } else if draining > 0 {
        "draining"
    } else {
        "down"
    }
}

/// The namespaces a caller carries a key to, whether or not anything is in them.
///
/// Only a *confined* caller has any: an operator, an ungated build and a
/// fleet-scoped token are not walled into a room, so naming one for them would
/// be inventing a confinement that does not exist. A deployment-scoped token is
/// not confined either — its wall is a list of ids, and the namespaces those
/// happen to sit in are discovered from the registry rather than carried.
///
/// Split out from the handler because it is the half worth asserting on: it
/// decides what a namespace token sees when its room is empty, which is the one
/// case the registry cannot answer.
fn own_namespaces(caller: Option<&Caller>) -> Vec<String> {
    match caller {
        Some(Caller::Token(t)) => t.namespace.iter().cloned().collect(),
        Some(Caller::Federated(g)) if !g.fleet => g.namespaces.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

/// `GET /namespaces` — the namespaces this caller can see, and how much is in
/// each.
///
/// Derived from [`Caller::may_view`] over the registry rather than from
/// [`Caller::reaches_namespace`], and the difference matters. `reaches_namespace`
/// guards the *event feed*, where "which namespaces exist and what happens in
/// them" is genuinely fleet information an unconfined token should need fleet
/// scope for. This route discloses strictly less: every namespace it names is
/// one the caller can already see a deployment in through `GET /deployments`,
/// so it adds no reach — and a deployment-scoped token gets a picker that works
/// instead of an empty one.
///
/// A confined caller also gets its own namespace back when nothing is in it
/// yet. An empty room whose name the token already carries is not information,
/// and a namespace that vanishes from the picker until its first deployment
/// exists is a worse answer than one that reads zero.
#[derive(Debug, Deserialize)]
struct OnboardingQuery {
    #[serde(default)]
    namespace: Option<String>,
}

/// `GET /onboarding[?namespace=]` — everything the "Get started" card shows a
/// namespace user: whether the namespace is still empty, the MCP endpoint to
/// install, the lifetime cap on a token they mint for it, and a fastcar spec
/// built for this namespace on this fleet. See `onboarding.rs`.
///
/// The namespace defaults to the caller's only one. Everything returned is
/// about a namespace the caller already reaches, and none of it is secret.
async fn onboarding(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Query(q): Query<OnboardingQuery>,
) -> Response {
    use crate::onboarding::{HEYO_PROVIDER, ImageLookup, fastcar_id, fastcar_spec};

    let caller = caller.as_deref();
    let ns = q
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|ns| !ns.is_empty())
        .or_else(|| caller.and_then(Caller::sole_namespace))
        .map(str::to_string);
    let Some(ns) = ns else {
        return err(StatusCode::BAD_REQUEST, "name the namespace: ?namespace=<name>").into_response();
    };
    if !crate::config::is_valid_namespace(&ns) {
        return err(StatusCode::BAD_REQUEST, format!("\"{ns}\" is not a namespace")).into_response();
    }
    if caller.is_some_and(|c| !c.reaches_namespace(&ns)) {
        return err(
            StatusCode::FORBIDDEN,
            format!("this credential cannot reach the \"{ns}\" namespace"),
        )
        .into_response();
    }

    let deployments = state
        .registry
        .deployments()
        .values()
        .filter(|d| d.spec.namespace == ns)
        .count();
    let gated = state.auth_providers.get(&ns, HEYO_PROVIDER).is_some();
    let id = fastcar_id(&ns);
    let host = state.deploy_base_domain.as_deref().map(|base| format!("{id}.{base}"));
    let url = host.as_ref().and_then(|h| {
        state.public_url.of(&crate::config::RouteRule {
            host: Some(h.clone()),
            ..Default::default()
        })
    });

    // The hub, when one is configured, is the source; the catalog otherwise.
    let ob = &state.onboarding;
    let hub_store = ob.hub_store();
    let (source, image_status, image_note, lookup) = match &hub_store {
        Some(_) => {
            let (status, note) = ob.hub_fastcar().await.status(&ob.fastcar_ref);
            ("hub", status, note, None)
        }
        None => {
            let lookup = ob.fastcar_image().await;
            let (status, note) = lookup.status();
            ("catalog", status, note, Some(lookup))
        }
    };
    let image = match &lookup {
        Some(ImageLookup::Found(i)) => Some(i),
        _ => None,
    };
    let hub = hub_store.as_deref().map(|store| (store, ob.fastcar_ref.as_str()));
    let spec = fastcar_spec(&ns, &ob.fastcar_image, image, hub, host.as_deref(), gated);

    Json(serde_json::json!({
        "namespace": ns,
        "deployments": deployments,
        "can_mint": caller.is_none_or(|c| c.administers_namespace(&ns)),
        "mcp": {
            "name": state.onboarding.mcp_name,
            "url": state.onboarding.mcp_url,
        },
        "token": {
            "max_ttl_secs": state.onboarding.tenant_token_max_ttl_secs,
        },
        "hub": {
            "url": state.onboarding.hub_page(),
        },
        "fastcar": {
            "id": id,
            "url": url,
            "gated": gated,
            "source": source,
            "ref": hub_store.as_ref().map(|_| state.onboarding.fastcar_ref.clone()),
            "image": image_status,
            "note": image_note,
            "spec": spec,
        },
    }))
    .into_response()
}

async fn namespaces(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    q: Option<Query<NamespacesQuery>>,
) -> impl IntoResponse {
    let caller = caller.as_ref().map(|c| &c.0);
    let want_stats = q.is_some_and(|q| q.stats);

    // BTreeMap so the order is the namespace order and not the registry's.
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut stats: BTreeMap<String, NamespaceStats> = BTreeMap::new();
    for d in state.registry.deployments().values() {
        let ns = &d.spec.namespace;
        if caller.is_none_or(|c| c.may_view(&d.spec.id, ns)) {
            *counts.entry(ns.clone()).or_insert(0) += 1;
            if want_stats {
                stats.entry(ns.clone()).or_default().add(d);
            }
        }
    }

    for ns in own_namespaces(caller) {
        counts.entry(ns).or_insert(0);
    }

    // Declared namespaces, whether or not anything is in them — that is the
    // point of declaring one.
    //
    // A *stronger* predicate than the counts above, and deliberately: a
    // namespace holding a deployment the caller can see is already implied by
    // `GET /deployments`, so listing it discloses nothing new. An empty declared
    // one is not implied by anything, so it takes `reaches_namespace` — the same
    // bar the event feed uses for "which namespaces exist is fleet information".
    for ns in state.namespaces.list() {
        if caller.is_none_or(|c| c.reaches_namespace(&ns.name)) {
            counts.entry(ns.name.clone()).or_insert(0);
        }
    }

    Json(
        counts
            .into_iter()
            .map(|(namespace, deployments)| {
                let declared = state.namespaces.get(&namespace);
                NamespaceEntry {
                    deployments,
                    declared: declared.is_some(),
                    description: declared.as_ref().and_then(|d| d.description.clone()),
                    hosts: declared.as_ref().map(|d| d.hosts.clone()).unwrap_or_default(),
                    created_at: declared.as_ref().map(|d| d.created_at),
                    owner_account: declared.as_ref().and_then(|d| d.owner_account.clone()),
                    stats: want_stats.then(|| stats.remove(&namespace).unwrap_or_default()),
                    namespace,
                }
            })
            .collect::<Vec<_>>(),
    )
}

/// `POST /namespaces` — declare one.
///
/// Fleet-scoped and `admin`, deliberately: a namespace is the wall other scopes
/// are defined against, so minting rooms is not something a credential confined
/// to one room may do. `covers_fleet` is checked here rather than at the gate
/// because `/namespaces` is a route that *narrows itself* on `GET` — the gate
/// cannot tell the two methods apart, so the write side states its own rule.
async fn create_namespace(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Json(mut spec): Json<crate::config::NamespaceSpec>,
) -> Response {
    if let Some(c) = caller.as_ref().map(|c| &c.0)
        && !c.covers_fleet()
    {
        return err(
            StatusCode::FORBIDDEN,
            "declaring a namespace is a fleet-wide act, so it needs a fleet-scoped admin \
             credential — a token confined to a namespace cannot create another",
        )
        .into_response();
    }
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    // The hostname policy is the operator's alone: it decides which public
    // names a namespace's narrow tokens may claim, so a fleet-scoped token
    // re-declaring the namespace keeps whatever the operator set.
    let operator = matches!(caller.as_ref().map(|c| &c.0), None | Some(Caller::Operator | Caller::Ungated));
    if !operator {
        let existing = state.namespaces.get(&spec.name).map(|e| e.hosts.clone()).unwrap_or_default();
        if !spec.hosts.is_empty() && spec.hosts != existing {
            return err(
                StatusCode::FORBIDDEN,
                "a namespace's hosts are set by the operator (the Basic admin credential) alone",
            )
            .into_response();
        }
        spec.hosts = existing;
    }
    // Stamped here, never taken from the body: a client-supplied creation time
    // is a client-supplied claim. Re-declaring keeps the original, so `apply`
    // is idempotent and does not reset the clock on every run.
    spec.created_at = match state.namespaces.get(&spec.name) {
        Some(existing) => existing.created_at,
        None => now_secs(),
    };
    // The owner likewise: a re-declare keeps it, and only the operator may
    // name one up front. Changing or clearing it is `PUT …/owner`, on purpose
    // a separate act, so editing a description can never release a namespace.
    let existing_owner = state.namespaces.get(&spec.name).and_then(|e| e.owner_account.clone());
    if existing_owner.is_some() || !operator {
        spec.owner_account = existing_owner;
    }
    let existed = state.namespaces.contains(&spec.name);
    match state.namespaces.upsert(spec) {
        Ok(ns) => {
            auto_install_plugins(&state, &ns.name, caller.as_deref()).await;
            (
                if existed { StatusCode::OK } else { StatusCode::CREATED },
                Json(ns),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "namespace write failed");
            err(StatusCode::INTERNAL_SERVER_ERROR, "could not persist the namespace").into_response()
        }
    }
}

#[derive(Deserialize)]
struct NamespaceOwnerBody {
    /// `null` clears it, releasing the namespace to the next account the auth
    /// service names for it.
    owner_account: Option<String>,
}

/// `PUT /namespaces/:name/owner` — set or clear the account recorded as
/// owning a namespace.
///
/// Fleet-scoped admin only. This is how an operator transfers a namespace, or
/// releases one whose name the auth service has legitimately given to a new
/// account *after* cleaning out what the old one left. Declares the namespace
/// when nothing had, so an occupied but undeclared one can be pinned before
/// anyone signs in to it.
async fn set_namespace_owner(
    State(state): State<AdminState>,
    Path(name): Path<String>,
    caller: Option<axum::Extension<Caller>>,
    Json(body): Json<NamespaceOwnerBody>,
) -> Response {
    if let Some(c) = caller.as_ref().map(|c| &c.0)
        && !c.covers_fleet()
    {
        return err(
            StatusCode::FORBIDDEN,
            "a namespace's owner is set fleet-wide, so it needs a fleet-scoped admin credential",
        )
        .into_response();
    }
    if state.namespaces.get(&name).and_then(|n| n.owner_account.clone()) != body.owner_account {
        if let Err(response) = private_networks::require_empty(&state, &name).await {
            return response;
        }
    }
    let spec = match state.namespaces.get(&name) {
        Some(existing) => crate::config::NamespaceSpec { owner_account: body.owner_account, ..(*existing).clone() },
        None => crate::config::NamespaceSpec {
            name: name.clone(),
            description: None,
            created_at: now_secs(),
            hosts: Vec::new(),
            owner_account: body.owner_account,
        },
    };
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    match state.namespaces.upsert(spec) {
        Ok(ns) => {
            tracing::info!(namespace = %ns.name, owner = ?ns.owner_account, "namespace owner set by an operator");
            Json(ns).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "namespace write failed");
            err(StatusCode::INTERNAL_SERVER_ERROR, "could not persist the namespace").into_response()
        }
    }
}

/// `DELETE /namespaces/:name` — undeclare one.
///
/// Refuses while deployments are still in it. Removing the object would
/// otherwise "succeed" and change nothing observable — the namespace would stay
/// alive as an undeclared one, still scoping every token pointed at it — which
/// is the kind of success that gets read as "it is gone".
async fn delete_namespace(
    State(state): State<AdminState>,
    Path(name): Path<String>,
    caller: Option<axum::Extension<Caller>>,
) -> Response {
    if let Some(c) = caller.as_ref().map(|c| &c.0)
        && !c.covers_fleet()
    {
        return err(
            StatusCode::FORBIDDEN,
            "removing a namespace is a fleet-wide act, so it needs a fleet-scoped admin \
             credential",
        )
        .into_response();
    }
    let occupied = state
        .registry
        .deployments()
        .values()
        .filter(|d| d.spec.namespace == name)
        .count();
    if occupied > 0 {
        return err(
            StatusCode::CONFLICT,
            format!(
                "namespace {name:?} still holds {occupied} deployment(s); move or delete them \
                 first — undeclaring it would leave them exactly where they are"
            ),
        )
        .into_response();
    }
    if let Err(response) = private_networks::require_empty(&state, &name).await {
        return response;
    }
    match state.namespaces.remove(&name) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => err(StatusCode::NOT_FOUND, format!("no declared namespace {name:?}"))
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "namespace delete failed");
            err(StatusCode::INTERNAL_SERVER_ERROR, "could not remove the namespace").into_response()
        }
    }
}

// ---- auth providers -----------------------------------------------------

/// Whether `caller` may read (`admin == false`) or change (`admin == true`) the
/// auth providers of `ns`. Walled exactly as secrets are: an ungated or operator
/// caller may do anything; a confined credential is measured against its reach.
fn may_use_auth_providers(caller: Option<&Caller>, ns: &str, admin: bool) -> Result<(), Response> {
    let Some(caller) = caller else {
        return Ok(());
    };
    if !caller.reaches_namespace(ns) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("this credential cannot reach the \"{ns}\" namespace's auth providers"),
        )
        .into_response());
    }
    if admin && !caller.satisfies_in(crate::tokens::AdminScope::Admin, Some(ns)) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!(
                "this credential may only view the \"{ns}\" namespace, not change its auth providers"
            ),
        )
        .into_response());
    }
    Ok(())
}

/// Deployments in `ns` whose sign-in gate inherits the provider `name`. Used to
/// keep a delete from pulling a provider out from under a live gate — which,
/// because resolution fails closed, would take those deployments offline.
fn auth_provider_users(state: &AdminState, ns: &str, name: &str) -> Vec<String> {
    let mut users: Vec<String> = state
        .registry
        .deployments()
        .values()
        .filter(|d| {
            d.spec.namespace == ns
                && d.spec.auth.as_ref().and_then(|g| g.provider_ref.as_deref()) == Some(name)
        })
        .map(|d| d.spec.id.clone())
        .collect();
    users.sort();
    users
}

/// The body of `POST /auth-providers`: an [`AuthProviderSpec`] plus three
/// request-only conveniences that never reach the store.
///
/// `preset` expands a known template, so "gate this on Heyo sign-in" is one
/// POST rather than a dozen fields nobody should have to know:
///
/// | preset | verifies | needs |
/// | --- | --- | --- |
/// | `heyo-jwks` | gate tokens, `RS256`, against the published key set | nothing, or `jwks_url` |
/// | `heyo` | access tokens, `HS256` | `secret` |
///
/// Prefer `heyo-jwks`. `heyo` needs the auth service's *signing* key, so the
/// fleet that holds it can mint identities as well as check them — acceptable
/// where we run everything, and not something to put behind a wall somebody
/// else administers.
#[derive(Deserialize)]
struct CreateProviderBody {
    #[serde(flatten)]
    spec: crate::config::AuthProviderSpec,
    /// Expand a provider template before validation. Request-only.
    #[serde(default)]
    preset: Option<String>,
    /// The signing secret the `heyo` preset needs. Request-only.
    #[serde(default)]
    secret: Option<crate::secrets::SecretRef>,
    /// Where the issuer publishes its key set, for `heyo-jwks`. Request-only,
    /// and optional: with federated auth configured app-lb already knows the
    /// auth service's address and derives it.
    #[serde(default)]
    jwks_url: Option<String>,
    /// Request-only tweaks laid over the resulting `jwt` policy — above all
    /// over a preset's, which is otherwise replaced wholesale. They make
    /// "Heyo sign-in, for this account only, with a browser redirect" one POST
    /// instead of a preset followed by an edit.
    #[serde(default)]
    require: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    cookie: Option<String>,
    #[serde(default)]
    login_url: Option<String>,
    #[serde(default)]
    login_redirect_param: Option<String>,
    /// Scoped sign-in endpoints, laid over the policy like the fields above.
    /// See [`crate::config::JwtSpec::authorize_url`].
    #[serde(default)]
    authorize_url: Option<String>,
    #[serde(default)]
    token_url: Option<String>,
}

impl CreateProviderBody {
    fn has_jwt_tweaks(&self) -> bool {
        self.require.is_some()
            || self.cookie.is_some()
            || self.login_url.is_some()
            || self.login_redirect_param.is_some()
            || self.authorize_url.is_some()
            || self.token_url.is_some()
    }
}

/// The request-only fields [`apply_jwt_tweaks`] lays over a JWT policy.
struct JwtTweaks {
    require: Option<BTreeMap<String, serde_json::Value>>,
    cookie: Option<String>,
    login_url: Option<String>,
    login_redirect_param: Option<String>,
    authorize_url: Option<String>,
    token_url: Option<String>,
}

/// Lay the request-only tweaks over a materialised JWT policy. `require` is
/// merged claim by claim, so a preset's `role` check survives an added
/// `accountId`.
fn apply_jwt_tweaks(jwt: &mut crate::config::JwtSpec, tweaks: JwtTweaks) {
    let JwtTweaks { require, cookie, login_url, login_redirect_param, authorize_url, token_url } = tweaks;
    if let Some(require) = require {
        jwt.require.extend(require);
    }
    if cookie.is_some() {
        jwt.cookie = cookie;
    }
    if login_url.is_some() {
        jwt.login_url = login_url;
    }
    if login_redirect_param.is_some() {
        jwt.login_redirect_param = login_redirect_param;
    }
    if authorize_url.is_some() {
        jwt.authorize_url = authorize_url;
    }
    if token_url.is_some() {
        jwt.token_url = token_url;
    }
}

/// `GET /auth-providers[?namespace=]` — the providers this caller may see.
///
/// View tier, and it narrows itself: with a namespace it answers only that one
/// (refusing a caller that cannot reach it), and without, only the namespaces
/// the caller reaches — the same shape as `list_secrets`.
async fn list_auth_providers(
    State(state): State<AdminState>,
    Query(q): Query<SecretQuery>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let caller = caller.as_deref();
    if let Some(ns) = q.namespace.as_deref().map(str::trim).filter(|ns| !ns.is_empty()) {
        if let Err(refused) = may_use_auth_providers(caller, ns, false) {
            return refused;
        }
        return Json(state.auth_providers.list(ns)).into_response();
    }
    let visible: Vec<_> = state
        .auth_providers
        .list_all()
        .into_iter()
        .filter(|p| caller.is_none_or(|c| c.reaches_namespace(&p.namespace)))
        .collect();
    Json(visible).into_response()
}

/// `POST /auth-providers` — declare or replace one in the namespace the body
/// names (`default` when it names none). A confined caller must reach that
/// namespace as an admin, exactly as it must to write a secret there.
async fn create_auth_provider(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Json(body): Json<CreateProviderBody>,
) -> Response {
    let has_tweaks = body.has_jwt_tweaks();
    let tweaks = JwtTweaks {
        require: body.require,
        cookie: body.cookie,
        login_url: body.login_url,
        login_redirect_param: body.login_redirect_param,
        authorize_url: body.authorize_url,
        token_url: body.token_url,
    };
    let mut spec = body.spec;

    // Apply the preset before validation, so what is stored and what is checked
    // are the fully materialised provider — no preset expansion lives on the hot
    // path or in the state file.
    if let Some(preset) = body.preset.as_deref() {
        match preset {
            "heyo-jwks" => {
                // Either the caller named the key set, or app-lb derives it from
                // the auth service it already federates to — which is the whole
                // provisioning story: declaring a customer's provider takes a
                // namespace and a name, and nothing else.
                let jwks_url = match body.jwks_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                    Some(url) => url.to_string(),
                    None => {
                        let Some(base) = state.federated.as_ref().map(|f| f.base_url().to_string())
                        else {
                            return err(
                                StatusCode::BAD_REQUEST,
                                "the \"heyo-jwks\" preset needs `jwks_url`, because this app-lb \
                                 has no auth service configured to derive it from (set \
                                 APP_LB_AUTH_URL, or send \
                                 {\"jwks_url\": \"https://auth.example.com/.well-known/jwks.json\"})",
                            )
                            .into_response();
                        };
                        format!("{}/.well-known/jwks.json", base.trim_end_matches('/'))
                    }
                };
                spec.provider = crate::config::Providers::one(crate::config::AuthProvider::Jwt);
                spec.jwt = Some(crate::config::JwtSpec::heyo_jwks(jwks_url));
            }
            "heyo" => {
                let Some(secret) = body.secret else {
                    return err(
                        StatusCode::BAD_REQUEST,
                        "the \"heyo\" preset needs a `secret` reference to the JWT signing key, \
                         e.g. {\"secret\": \"heyo-auth\", \"key\": \"jwt_secret\"} — or use the \
                         \"heyo-jwks\" preset, which verifies against the auth service's \
                         published key set and needs no secret at all",
                    )
                    .into_response();
                };
                spec.provider = crate::config::Providers::one(crate::config::AuthProvider::Jwt);
                spec.jwt = Some(crate::config::JwtSpec::heyo(secret));
            }
            other => {
                return err(
                    StatusCode::BAD_REQUEST,
                    crate::config::SpecError::UnknownAuthPreset(other.to_string()).to_string(),
                )
                .into_response();
            }
        }
    }

    if has_tweaks {
        let Some(jwt) = spec.jwt.as_mut() else {
            return err(
                StatusCode::BAD_REQUEST,
                "`require`, `cookie`, `login_url`, `login_redirect_param`, `authorize_url` and \
                 `token_url` tune a JWT policy, and this provider has none — name a `preset` or \
                 send a `jwt` block",
            )
            .into_response();
        };
        apply_jwt_tweaks(jwt, tweaks);
    }

    // Bind the secret references to this provider's own namespace before
    // anything validates or stores them — the wall a deployment gets from
    // `DeploymentSpec::normalize`, which no other path was giving a provider.
    spec.normalize();

    let ns = spec.namespace.clone();
    if let Err(refused) = may_use_auth_providers(caller.as_deref(), &ns, true) {
        return refused;
    }
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    // Stamped here, never from the body; re-declaring keeps the original clock so
    // `apply` is idempotent.
    let existing = state.auth_providers.get(&ns, &spec.name);
    spec.created_at = match &existing {
        Some(p) => p.created_at,
        None => now_secs(),
    };
    let existed = existing.is_some();
    match state.auth_providers.upsert(spec) {
        Ok(p) => (
            if existed { StatusCode::OK } else { StatusCode::CREATED },
            Json(p),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "auth provider write failed");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not persist the auth provider",
            )
            .into_response()
        }
    }
}

/// `GET /auth-providers/:namespace/:name`. The client secret is a reference,
/// never a value, so the object is safe to echo — the same reason a deployment
/// spec is.
async fn get_auth_provider(
    State(state): State<AdminState>,
    Path((namespace, name)): Path<(String, String)>,
    caller: Option<axum::Extension<Caller>>,
) -> Response {
    if let Err(refused) = may_use_auth_providers(caller.as_deref(), &namespace, false) {
        return refused;
    }
    match state.auth_providers.get(&namespace, &name) {
        Some(p) => Json(p).into_response(),
        None => err(
            StatusCode::NOT_FOUND,
            format!("no auth provider {name:?} in namespace {namespace:?}"),
        )
        .into_response(),
    }
}

/// `DELETE /auth-providers/:namespace/:name`.
///
/// Refused while a deployment's gate still inherits it: resolution fails closed,
/// so removing a referenced provider would take those deployments offline. The
/// message names them, exactly as deleting a still-referenced secret does.
async fn delete_auth_provider(
    State(state): State<AdminState>,
    Path((namespace, name)): Path<(String, String)>,
    caller: Option<axum::Extension<Caller>>,
) -> Response {
    if let Err(refused) = may_use_auth_providers(caller.as_deref(), &namespace, true) {
        return refused;
    }
    if state.auth_providers.get(&namespace, &name).is_none() {
        return err(
            StatusCode::NOT_FOUND,
            format!("no auth provider {name:?} in namespace {namespace:?}"),
        )
        .into_response();
    }
    let users = auth_provider_users(&state, &namespace, &name);
    if !users.is_empty() {
        return err(
            StatusCode::CONFLICT,
            format!(
                "auth provider {name:?} is inherited by deployment(s) {}; their sign-in gates \
                 would fail closed. Repoint or remove them first",
                users.join(", ")
            ),
        )
        .into_response();
    }
    match state.auth_providers.remove(&namespace, &name) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => err(
            StatusCode::NOT_FOUND,
            format!("no auth provider {name:?} in namespace {namespace:?}"),
        )
        .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "auth provider delete failed");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not remove the auth provider",
            )
            .into_response()
        }
    }
}

/// If `spec`'s gate inherits an auth provider, resolve it against the store now
/// and validate the merged deployment — so a reference to a missing or
/// incompatible provider is refused at registration (400) with the provider
/// named, rather than surfacing as a 500 on the first gated request.
fn check_provider_ref(state: &AdminState, spec: &DeploymentSpec) -> Result<(), Response> {
    let Some(name) = spec.auth.as_ref().and_then(|g| g.provider_ref.as_deref()) else {
        return Ok(());
    };
    let Some(provider) = state.auth_providers.get(&spec.namespace, name) else {
        return Err(err(
            StatusCode::BAD_REQUEST,
            crate::config::SpecError::UnknownAuthProvider {
                namespace: spec.namespace.clone(),
                name: name.to_string(),
            }
            .to_string(),
        )
        .into_response());
    };
    // Validate the deployment as though the inherited identity had been written
    // inline: the resolved gate goes through the same `DeploymentSpec::validate`,
    // so an incompatible provider is caught here with the gate error named.
    let mut resolved = spec.clone();
    resolved.auth = Some(provider.resolve(spec.auth.as_ref().expect("gate present")));
    resolved.validate().map_err(|e| {
        err(
            StatusCode::BAD_REQUEST,
            format!("auth.provider_ref {name:?} resolves to a provider this deployment cannot use: {e}"),
        )
        .into_response()
    })
}

#[derive(Deserialize)]
struct FeedQuery {
    /// `json` returns the events as structured data instead of RSS — what
    /// `heyctl feed` and the dashboard read; a feed reader takes the
    /// default.
    #[serde(default)]
    format: Option<String>,
}

/// `GET /feeds/:namespace` — the namespace's feed as RSS. `:namespace` may
/// carry a `.xml` suffix, because half the feed readers ever written assume
/// one. Access was already decided by the gate (see `decide_access`), which
/// checks the same spelling.
async fn feed_rss(
    State(state): State<AdminState>,
    Path(namespace): Path<String>,
    Query(q): Query<FeedQuery>,
) -> Response {
    let ns = namespace.strip_suffix(".xml").unwrap_or(&namespace);
    let events = state.feed.recent(ns, crate::proxy::FEED_PAGE);
    if q.format.as_deref() == Some("json") {
        return Json(events).into_response();
    }
    let doc = crate::feed::rss(ns, &format!("/feeds/{ns}"), &events);
    (
        [(header::CONTENT_TYPE, "application/rss+xml; charset=utf-8")],
        doc,
    )
        .into_response()
}

/// What a lifecycle feed entry says about the deployment: where it serves, so
/// a subscriber can go look at it. Falls back to the backend kind for the
/// unrouted (exec-only) shape.
fn lifecycle_detail(state: &AdminState, spec: &DeploymentSpec) -> String {
    let urls: Vec<String> = spec.routes.iter().filter_map(|r| state.public_url.of(r)).collect();
    if urls.is_empty() {
        let kind = match spec.backend() {
            crate::config::Backend::Vm => "vm",
            crate::config::Backend::Upstreams if spec.tunnel.is_some() => "tunnel",
            crate::config::Backend::Upstreams => "static",
            crate::config::Backend::Site => "site",
        };
        format!("a {kind} deployment with no public routes")
    } else {
        format!("serving at {}", urls.join(", "))
    }
}

#[derive(Debug, Deserialize)]
struct DiskPolicyBody {
    /// Absent leaves the flag alone, so a note can be edited without touching
    /// retention and vice versa.
    #[serde(default)]
    retain: Option<bool>,
    /// `null` clears the note; absent leaves it.
    #[serde(default, deserialize_with = "double_option")]
    note: Option<Option<String>>,
}

/// Distinguish "absent" from "present and null" in a JSON body.
fn double_option<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// `PATCH /disks/:id` — pin a disk against expiry, or annotate it.
async fn patch_disk(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<DiskPolicyBody>,
) -> Response {
    let Some(store) = state.disks.as_ref() else {
        return disks_off();
    };
    let _retention = state.autoscaler.workspaces().lifecycle_guard().await;
    if let Err(e) = store.set_policy(&id, body.retain, body.note) {
        return disk_error(e);
    }
    if let Some(retain) = body.retain {
        tracing::info!(sandbox = %id, retain, "disk retention changed");
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Debug, Default, Deserialize)]
struct ForceQuery {
    #[serde(default)]
    force: Option<String>,
}

impl ForceQuery {
    fn on(&self) -> bool {
        matches!(
            self.force.as_deref().map(str::trim),
            Some("1" | "true" | "yes" | "on")
        )
    }
}

/// `DELETE /disks/:id` — reclaim a sandbox's disks.
///
/// CRUD tier, and the most destructive route app-lb has: it deletes gigabytes
/// with no undo. `?force=1` overrides the "a deployment expects to resume it"
/// and "the daemon is unreachable" guards; it does *not* override the running
/// check, which has no legitimate override.
async fn purge_disk(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<ForceQuery>,
) -> Response {
    let Some(store) = state.disks.as_ref() else {
        return disks_off();
    };
    match store.purge(&id, q.on()).await {
        Ok(outcome) => (if outcome.failed.is_empty() { StatusCode::OK } else { StatusCode::INTERNAL_SERVER_ERROR }, Json(outcome)).into_response(),
        Err(e) => disk_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ArchiveBody {
    /// Reclaim the disks once the upload succeeds. Never on failure.
    #[serde(default)]
    purge: bool,
}

/// `POST /disks/:id/archive` — stream a sandbox's disks to S3.
///
/// Answers as soon as the upload starts; progress arrives on `GET /disks`
/// alongside the inventory, which is what the console polls anyway.
async fn archive_disk(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: Option<Json<ArchiveBody>>,
) -> Response {
    let Some(store) = state.disks.as_ref() else {
        return disks_off();
    };
    let purge = body.map(|Json(b)| b.purge).unwrap_or(false);
    match store.archive(&id, purge).await {
        Ok(view) => (StatusCode::ACCEPTED, Json(view)).into_response(),
        Err(e) => disk_error(e),
    }
}

/// `POST /disks/sweep` — run the expiry sweep now instead of at the next tick.
async fn sweep_disks(State(state): State<AdminState>) -> Response {
    let Some(store) = state.disks.as_ref() else {
        return disks_off();
    };
    Json(store.sweep().await).into_response()
}

/// `POST /disks/purge-orphans` — reclaim every orphaned disk, at any age.
///
/// The sweep's TTL does not apply here; the holds do. A claimed or retained
/// orphan is skipped and counted, and the outcome says so.
async fn purge_orphan_disks(State(state): State<AdminState>) -> Response {
    let Some(store) = state.disks.as_ref() else {
        return disks_off();
    };
    Json(store.purge_orphans().await).into_response()
}

// ---- the directory page -------------------------------------------------

/// One clickable destination.
///
/// A card per *URL* rather than per deployment: a deployment with three
/// hostnames genuinely offers three places to go, and this page exists to be
/// clicked.
struct DirectoryEntry {
    url: String,
    deployment: String,
    kind: &'static str,
    state: EntryState,
    /// What is behind it, in a few words — "2 of 3 VMs ready", "serving /srv/www".
    detail: String,
    /// Behind a sign-in gate. Worth saying before the click rather than after:
    /// following one of these can bounce through the provider, and knowing which
    /// cards will do that is the difference between "slow" and "broken".
    gated: bool,
}

/// Whether following the link right now would reach anything.
#[derive(PartialEq)]
enum EntryState {
    Ready,
    /// Nothing available yet, but a VM is booting — a cold start, not an outage.
    Starting,
    /// Registered and routable with nothing healthy behind it.
    Down,
    /// A site: files on this host, so there is no backend to be up or down.
    Files,
}

impl EntryState {
    fn dot(&self) -> &'static str {
        match self {
            Self::Ready | Self::Files => "ready",
            Self::Starting => "starting",
            Self::Down => "down",
        }
    }
}

/// Collect what the directory shows, narrowed to what this caller may see.
///
/// Returns the linkable entries and, separately, the ids of deployments that are
/// registered but have no URL a browser could be sent to. Those are reported
/// rather than silently omitted: a directory that quietly drops things is worse
/// than one that explains the gap, and "why isn't my deployment listed" has
/// exactly one cause here.
fn directory_entries(
    state: &AdminState,
    scope: Option<&[String]>,
) -> (Vec<DirectoryEntry>, Vec<String>) {
    let deployments = state.registry.deployments();
    let mut entries = Vec::new();
    let mut unlinkable = Vec::new();

    for d in deployments.values() {
        // Both operands are pure reads, so collapsing these is safe.
        if let Some(ids) = scope
            && !ids.iter().any(|id| id.as_str() == d.spec.id.as_str())
        {
            continue;
        }

        let urls: Vec<String> = d
            .spec
            .routes
            .iter()
            .filter_map(|r| state.public_url.of(r))
            .collect();
        if urls.is_empty() {
            unlinkable.push(d.spec.id.clone());
            continue;
        }

        let kind = deployment_kind(d);
        let (entry_state, detail) = match d.spec.backend() {
            // No backend by construction — app-lb answers these itself, so there
            // is nothing that can be down.
            crate::config::Backend::Site => (
                EntryState::Files,
                match d.spec.site.as_ref() {
                    Some(s) => format!("serving {}", s.root),
                    None => "static files".to_string(),
                },
            ),
            crate::config::Backend::Upstreams => {
                let backends = d.backends();
                let up = backends.iter().filter(|b| b.is_available()).count();
                let total = backends.len().max(d.spec.upstreams.len());
                (
                    if up > 0 { EntryState::Ready } else { EntryState::Down },
                    format!("{up} of {total} {} up", plural(total, "upstream")),
                )
            }
            crate::config::Backend::Vm => {
                let backends = d.backends();
                let up = backends.iter().filter(|b| b.is_available()).count();
                let pending = d.pending().len();
                if up > 0 {
                    (
                        EntryState::Ready,
                        format!("{up} {} ready", plural(up, "VM")),
                    )
                } else if pending > 0 {
                    (
                        EntryState::Starting,
                        format!("{pending} {} booting", plural(pending, "VM")),
                    )
                } else if d.spec.scaling.min_replicas == 0 {
                    // Scale-to-zero is the configured state, not a fault: the
                    // first request boots a VM. Saying "down" here would send
                    // somebody debugging a system that is working.
                    (EntryState::Starting, "idle — starts on first request".into())
                } else {
                    (EntryState::Down, "no healthy VMs".into())
                }
            }
        };

        let gated = d.spec.auth.is_some();
        for url in urls {
            entries.push(DirectoryEntry {
                url,
                deployment: d.spec.id.clone(),
                kind,
                state: match entry_state {
                    EntryState::Ready => EntryState::Ready,
                    EntryState::Starting => EntryState::Starting,
                    EntryState::Down => EntryState::Down,
                    EntryState::Files => EntryState::Files,
                },
                detail: detail.clone(),
                gated,
            });
        }
    }

    // Stable order, so a reload does not reshuffle the page under a cursor.
    entries.sort_by(|a, b| a.deployment.cmp(&b.deployment).then(a.url.cmp(&b.url)));
    unlinkable.sort();
    (entries, unlinkable)
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        word.to_string()
    } else {
        format!("{word}s")
    }
}

/// The cards, as HTML.
///
/// Pure, so the escaping and the empty states are testable without a listener.
/// Every interpolation goes through [`html_escape`] — a deployment id and a
/// hostname are operator-supplied rather than attacker-supplied, but they reach
/// this page from a JSON body over the admin API, which is close enough to
/// untrusted that the distinction is not worth relying on.
fn render_directory_cards(entries: &[DirectoryEntry], unlinkable: &[String]) -> String {
    let note = if unlinkable.is_empty() {
        String::new()
    } else {
        let ids = unlinkable
            .iter()
            .map(|id| format!("<code>{}</code>", html_escape(id)))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "<div class=\"note\">Not shown: {ids} — a route with only a \
             <code>host_suffix</code> or a <code>path_prefix</code> names no single \
             hostname to link to.</div>"
        )
    };

    if entries.is_empty() {
        let body = if unlinkable.is_empty() {
            "Nothing is registered yet. <code>POST /deployments</code>, or \
             <code>heyctl apply</code>, and it appears here."
        } else {
            "No deployment has a linkable hostname."
        };
        return format!("<div class=\"empty\">{body}</div>{note}");
    }

    let cards = entries
        .iter()
        .map(|e| {
            format!(
                "<a class=\"card\" href=\"{url}\">\
                   <div class=\"card-head\">\
                     <span class=\"id\">{id}</span>\
                     {gate}\
                     <span class=\"tag {kind}\">{kind}</span>\
                   </div>\
                   <div class=\"url\">{url}</div>\
                   <div class=\"meta\"><span class=\"dot {dot}\"></span>{detail}</div>\
                 </a>",
                url = html_escape(&e.url),
                id = html_escape(&e.deployment),
                kind = e.kind,
                dot = e.state.dot(),
                detail = html_escape(&e.detail),
                gate = if e.gated {
                    "<span class=\"tag gated\" title=\"Google sign-in required\">sign-in</span>"
                } else {
                    ""
                },
            )
        })
        .collect::<String>();

    format!("<div class=\"grid\">{cards}</div>{note}")
}

/// One line under the title: what this page is showing.
fn directory_lede(entries: &[DirectoryEntry]) -> String {
    if entries.is_empty() {
        return "No deployments are routable yet.".into();
    }
    // Only the deployments these URLs actually came from. Counting the
    // unlinkable ones here would claim URLs across deployments that contributed
    // none; they get their own line under the cards instead.
    let deployments = {
        let mut ids: Vec<&str> = entries.iter().map(|e| e.deployment.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.len()
    };
    let down = entries.iter().filter(|e| e.state == EntryState::Down).count();
    let mut s = format!(
        "{} {} across {} {}.",
        entries.len(),
        plural(entries.len(), "URL"),
        deployments,
        plural(deployments, "deployment"),
    );
    if down > 0 {
        s.push_str(&format!(" {down} with nothing healthy behind {}.",
            if down == 1 { "it" } else { "them" }));
    }
    s
}

/// `GET /` — a directory of everything this app-lb routes.
///
/// Server-rendered, unlike `/dashboard`: it is a landing page that should be
/// complete in its first response, work without JavaScript, and not hold a
/// polling connection open. The cards are built per request because the
/// underlying registry changes; the app name is substituted once at startup.
async fn directory(
    State(state): State<AdminState>,
    headers: axum::http::HeaderMap,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let scope = visible_ids(&state, caller.as_ref().map(|c| &c.0));
    let (entries, unlinkable) = directory_entries(&state, scope.as_deref());
    let html = render_page(&state, &state.directory_html, &headers)
        .replace("{{LEDE}}", &html_escape(&directory_lede(&entries)))
        .replace("{{CARDS}}", &render_directory_cards(&entries, &unlinkable));
    Html(html)
}

async fn dashboard(
    State(state): State<AdminState>,
    Query(q): Query<PageQuery>,
    headers: axum::http::HeaderMap,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    // What the page may show, decided here rather than by the page guessing
    // from its URL: the cross-server sections exist only where a gateway fleet
    // is configured, and a caller behind a namespace wall gets that namespace's
    // view whatever the URL says. The namespace is from a validated alphabet,
    // so it is safe inside the page's JS string literal.
    let multi_server = state
        .views
        .as_ref()
        .is_some_and(|v| v.snapshot().fleet.is_some());
    let confined_caller = caller.as_ref().is_some_and(|c| c.0.confined());
    let scope_ns = caller
        .as_ref()
        .and_then(|c| c.0.sole_namespace())
        .filter(|ns| crate::config::is_valid_namespace(ns))
        .unwrap_or_default()
        .to_string();
    let caller = caller.map(|axum::Extension(c)| c);
    let namespace = page_namespace(q.namespace.as_deref(), caller.as_ref());
    // `uptime`, `livedot` and `updated` keep their ids: the poll loop writes
    // into all three.
    let bar = render_topbar(
        &state,
        &headers,
        caller.as_ref(),
        namespace.as_deref(),
        crate::topbar::Page::Dashboard,
        r#"<span class="sub" id="uptime">—</span>
      <span class="pill"><span class="dot" id="livedot"></span><span id="updated">connecting…</span></span>"#,
        r#"<button class="btn btn-sm" id="pausebtn">Pause</button>"#,
    );
    let html = state
        .dashboard_html
        .replace("{{MULTI_SERVER}}", if multi_server { "true" } else { "false" })
        .replace("{{CONFINED}}", if confined_caller { "true" } else { "false" })
        .replace("{{SCOPE_NAMESPACE}}", &scope_ns)
        .replace("{{TOPBAR}}", &bar);
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(render_page(&state, &html, &headers)),
    )
}

/// Fill the per-request half of a page: the theme, and who is signed in.
///
/// `{{APP_NAME}}` was substituted once at startup — it cannot change — but the
/// theme is a property of the *caller*, and it has to be on the `<html>` tag in
/// the first response or every navigation flashes the wrong palette before
/// script can correct it. One `String` per page render, which is a rounding
/// error next to the JSON these pages then fetch.
fn render_page(state: &AdminState, page: &str, headers: &axum::http::HeaderMap) -> String {
    let cookies = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok());
    // Shown, never trusted. app-lb strips these three before setting them, so
    // behind its own gate they are this process's word — but the admin listener
    // can also be reached directly, so nothing is authorized on them: the
    // dashboard's own gate still decides that.
    let who = crate::heyo_ui::identity_from(|n| headers.get(n).and_then(|v| v.to_str().ok()))
        .map(|i| crate::heyo_ui::escape(i.display()))
        .unwrap_or_default();
    page.replace("{{HTML_ATTRS}}", &state.ui_cookies.attrs(cookies))
        .replace("{{WHO}}", &who)
        .replace("{{HOME_URL}}", &state.home_url.as_deref().map(html_escape).unwrap_or_default())
}

/// `?namespace=` on a console page.
#[derive(Debug, Default, Deserialize)]
struct PageQuery {
    namespace: Option<String>,
}

/// The namespace a console page is about: the one in its URL, or else the one
/// namespace a confined caller has. Validated, because it goes into links.
fn page_namespace(query: Option<&str>, caller: Option<&Caller>) -> Option<String> {
    query
        .filter(|ns| crate::config::is_valid_namespace(ns))
        .or_else(|| caller.and_then(|c| c.sole_namespace()))
        .filter(|ns| crate::config::is_valid_namespace(ns))
        .map(str::to_string)
}

/// Who is signed in, for the bar: a federated grant's email, or else the
/// identity headers app-lb's own gate set. Shown, never trusted.
fn who_for(headers: &axum::http::HeaderMap, caller: Option<&Caller>) -> String {
    if let Some(Caller::Federated(grant)) = caller {
        return grant
            .subject
            .email
            .clone()
            .unwrap_or_else(|| grant.subject.user_id.clone());
    }
    crate::heyo_ui::identity_from(|n| headers.get(n).and_then(|v| v.to_str().ok()))
        .map(|i| i.display().to_string())
        .unwrap_or_default()
}

/// A console page's top bar ([`crate::topbar`]), the same on every page for
/// the same caller and namespace. `status_html` and `tray_html` are the page's
/// own controls, trusted.
fn render_topbar(
    state: &AdminState,
    headers: &axum::http::HeaderMap,
    caller: Option<&Caller>,
    namespace: Option<&str>,
    page: crate::topbar::Page,
    status_html: &str,
    tray_html: &str,
) -> String {
    let session = if browser_login::session(headers, &axum::http::Method::GET)
        .ok()
        .flatten()
        .is_some()
    {
        "<form method=\"post\" action=\"/logout\"><button class=\"btn btn-sm\">Sign out</button></form>"
    } else {
        ""
    };
    let who = who_for(headers, caller);
    let namespace_plugins = namespace.is_some_and(|ns| {
        state
            .plugins
            .namespace_plugins(ns)
            .iter()
            .any(|p| p.enabled)
    });
    crate::topbar::render(&crate::topbar::Bar {
        app_name: &state.app_name,
        page,
        namespace,
        fleet: caller.is_none_or(|c| c.covers_fleet()),
        namespace_plugins,
        who: &who,
        status_html,
        tray_html,
        session_html: session,
    })
}

/// `GET /__ui/*path` — the platform stylesheet, theme script and fonts.
///
/// Compiled into the binary and served from the same origin as the page: these
/// dashboards are read over SSH tunnels and from networks with no route out,
/// where a CDN would leave them unstyled.
async fn ui_asset(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    match crate::heyo_ui::asset(&path) {
        Some(a) => (
            [
                (axum::http::header::CONTENT_TYPE, a.content_type),
                (
                    axum::http::header::CACHE_CONTROL,
                    crate::heyo_ui::cache_control(&a),
                ),
            ],
            a.bytes,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

/// Log the things a spec is allowed to say but probably didn't mean.
///
/// Not `validate`, because none of these make the spec unservable — refusing
/// them would be app-lb deciding it knows better. Logged at the moment the
/// author can still act on it.
fn warn_about(spec: &DeploymentSpec) {
    let Some(vm) = &spec.vm else { return };
    if spec.scaling.idle_action == crate::config::IdleAction::Retain
        && vm.disk_size_gb.unwrap_or(0) == 0
    {
        tracing::warn!(
            deployment = %spec.id,
            "idle_action is `retain` but the VM has no data disk: the daemon recopies the \
             rootfs from the base image on every boot, so a suspended VM keeps nothing. \
             Set `vm.disk_size_gb` and keep state under /workspace, or this only saves \
             boot time",
        );
    }
}

/// Fill in the namespace a confined caller could have named but didn't.
///
/// A credential that reaches exactly one namespace should not have to repeat it
/// in every spec: an unnamed spec (which serde parses as the `default`
/// namespace) is taken to mean "my namespace". This never widens what a token
/// can reach — it writes only the one namespace the caller could already have
/// named — and it deliberately leaves an *explicit* namespace alone, so a token
/// confined to `team-a` that writes `team-b` is still refused by the scope check
/// downstream rather than silently rewritten. The one case it cannot serve is a
/// confined token that genuinely wants the literal `default` namespace, which is
/// only reachable by a token actually confined to `default` (a no-op here) —
/// every other confined token is walled out of `default` regardless.
///
/// Runs before `normalize`, so secret refs bind to the assumed namespace, and
/// before `stamp_owner`, so a federated grant meters to the right account.
fn assume_namespace(spec: &mut DeploymentSpec, caller: Option<&Caller>) {
    if spec.namespace == crate::config::DEFAULT_NAMESPACE
        && let Some(sole) = caller.and_then(Caller::sole_namespace)
    {
        spec.namespace = sole.to_string();
    }
}

/// Give a deployment that names no host one of its own: `<id>.<base>`.
///
/// So a deployment need not restate the fleet's domain to be reachable: with a
/// base domain configured (an explicit one, else the wildcard zone that already
/// has a certificate and DNS pointing here — see
/// [`LbConfig::deploy_host_base`]), a spec that pins no hostname gets a route to
/// `<id>.<base>`. Ids are globally unique, so the name is too.
///
/// Two shapes are left exactly as written:
/// - one that already pins a `host` or `host_suffix` — there is nothing to
///   assume; and
/// - a *routeless VM*, the intentional headless-sandbox shape reached only
///   through `exec`/`shell`. A VM earns a host only once it exposes a port with
///   a route (even a path-only one); every other backend is unreachable without
///   a route, so a routeless site or static deployment does get one rather than
///   being dead weight.
///
/// Runs before `validate`, so the generated route is checked like any other and
/// an auth callback resolves against it. Off entirely when no base is
/// configured, leaving a hostless deployment to be handled exactly as before.
///
/// [`LbConfig::deploy_host_base`]: crate::config::LbConfig::deploy_host_base
fn assume_host(spec: &mut DeploymentSpec, base: Option<&str>) {
    let Some(base) = base else { return };
    // A pinned hostname is respected; an empty id is left for `validate` to
    // reject rather than baked into a nonsense `.base` name.
    if spec.has_host_route() || spec.id.trim().is_empty() {
        return;
    }
    // A routeless VM is private on purpose. Any other backend, or a VM that has
    // exposed a port with a route, is reached through the proxy and gets a name.
    if spec.routes.is_empty() && spec.vm.is_some() {
        return;
    }
    spec.routes.push(crate::config::RouteRule {
        host: Some(format!("{}.{}", spec.id.trim(), base)),
        ..Default::default()
    });
}

/// A site that names no `root` gets one app-lb manages:
/// `<APP_LB_SITES_DIR>/<namespace>/<id>`. The caller cannot know this host's
/// filesystem, and a root guessed from somewhere else is the mistake that
/// registers and then 404s every request. With no sites dir configured the
/// empty root is left for `validate` to refuse.
fn assume_site_root(spec: &mut DeploymentSpec, sites_dir: Option<&std::path::Path>) {
    let (Some(dir), Some(site)) = (sites_dir, spec.site.as_mut()) else { return };
    if !site.root.trim().is_empty() || spec.id.trim().is_empty() {
        return;
    }
    let ns = if spec.namespace.trim().is_empty() { crate::config::DEFAULT_NAMESPACE } else { spec.namespace.trim() };
    site.root = dir.join(ns).join(spec.id.trim()).display().to_string();
}

/// Confined callers cannot choose a billing identity in the deployment body.
/// Federated grants carry one; namespace tokens use the recorded namespace
/// owner and carry no user identity. An unowned namespace stays unattributed,
/// including on self-hosted installations. Operator credentials and tokens
/// without a namespace wall retain their explicit attribution behavior.
pub(crate) fn stamp_owner(
    spec: &mut DeploymentSpec,
    caller: Option<&Caller>,
    namespaces: &crate::namespaces::NamespaceStore,
) {
    match caller {
        Some(Caller::Federated(g)) => {
            spec.account_id = g.account_for(&spec.namespace).map(str::to_string);
            spec.user_id = Some(g.subject.user_id.clone());
        }
        Some(Caller::Token(t)) if t.namespace.is_some() => {
            spec.account_id = namespaces.get(&spec.namespace).and_then(|ns| ns.owner_account.clone());
            spec.user_id = None;
        }
        _ => {}
    }
}

/// A strong validator for the complete, normalized spec as represented on the
/// wire. Explicitly sort every object: serde_json's `preserve_order` feature
/// can be enabled transitively and must not change the validator protocol.
fn deployment_etag(spec: &DeploymentSpec) -> Result<String, serde_json::Error> {
    let mut value = serde_json::to_value(spec)?;
    value.sort_all_objects();
    let bytes = serde_json::to_vec(&value)?;
    Ok(format!("\"{:x}\"", Sha256::digest(bytes)))
}

/// Accept only the one conditional-update form app-lb implements: one exact,
/// strong tag emitted by `GET`. Lists, wildcards and weak validators have
/// semantics this endpoint does not promise and are rejected rather than
/// approximated.
fn if_match(headers: &axum::http::HeaderMap) -> Result<Option<&str>, Response> {
    let mut values = headers.get_all(header::IF_MATCH).iter();
    let Some(value) = values.next() else { return Ok(None) };
    if values.next().is_some() {
        return Err(err(StatusCode::BAD_REQUEST, "If-Match must contain exactly one strong ETag").into_response());
    }
    let value = value.to_str().map_err(|_| {
        err(StatusCode::BAD_REQUEST, "If-Match is not a valid HTTP header value").into_response()
    })?;
    let valid = value.len() == 66
        && value.starts_with('"')
        && value.ends_with('"')
        && value[1..65].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "If-Match must be one quoted lowercase SHA256 ETag from GET /deployments/:id",
        ).into_response());
    }
    Ok(Some(value))
}

fn check_etag_precondition(expected: Option<&str>, current: &DeploymentSpec) -> Result<(), StatusCode> {
    let Some(expected) = expected else { return Ok(()) };
    let current = deployment_etag(current).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if expected == current {
        Ok(())
    } else {
        Err(StatusCode::PRECONDITION_FAILED)
    }
}

fn discovery_route_conflicts(registry: &Registry, spec: &DeploymentSpec) -> bool {
    spec.routes.iter().any(|new| {
        let Some(host) = new.host.as_deref() else { return true };
        let prefix = new.path_prefix.as_deref().unwrap_or("/");
        registry.deployments().values().any(|d| d.spec.routes.iter().any(|old| {
            let old_prefix = old.path_prefix.as_deref().unwrap_or("/");
            old.matches(Some(host), old_prefix)
                && (prefix.starts_with(old_prefix) || old_prefix.starts_with(prefix))
        }))
    })
}

/// The first route host in `spec` that its namespace may not claim: one
/// another namespace's deployment already routes (here or on another fleet
/// host), or one outside the namespace's declared `hosts`. Applied to confined
/// callers — a namespace's own credentials — and never to the operator, whose
/// deployments may share a host across namespaces on purpose.
fn unclaimable_host(state: &AdminState, spec: &DeploymentSpec) -> Option<String> {
    let policy = state.namespaces.get(&spec.namespace).map(|n| n.hosts.clone()).unwrap_or_default();
    let local = state.registry.deployments();
    let foreign = state.registry.foreign();
    let others = local
        .values()
        .map(|d| &d.spec)
        .chain(foreign.values().map(|s| &**s))
        .filter(|other| other.id != spec.id && other.namespace != spec.namespace);
    let others: Vec<&DeploymentSpec> = others.collect();
    spec.routes.iter().filter_map(|r| r.host.as_deref()).map(str::to_ascii_lowercase).find(|host| {
        (!policy.is_empty() && !crate::config::host_allowed(&policy, host))
            || others.iter().any(|o| {
                o.routes.iter().any(|r| r.host.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(host)))
            })
    })
}

fn refuse_unclaimable(state: &AdminState, caller: Option<&Caller>, spec: &DeploymentSpec) -> Option<Response> {
    caller.filter(|c| c.confined())?;
    let host = unclaimable_host(state, spec)?;
    Some(
        err(
            StatusCode::CONFLICT,
            format!(
                "host {host:?} is not available to namespace {:?}: another namespace routes it, \
                 or it is outside the hosts the operator gave this namespace",
                spec.namespace
            ),
        )
        .into_response(),
    )
}

async fn register(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    headers: axum::http::HeaderMap,
    Json(mut spec): Json<DeploymentSpec>,
) -> impl IntoResponse {
    let create_only = match headers.get(axum::http::header::IF_NONE_MATCH) {
        None => false,
        Some(value) if value == "*" => true,
        Some(_) => return err(StatusCode::BAD_REQUEST, "If-None-Match must be *").into_response(),
    };
    // A namespace token may omit the namespace and have its own filled in.
    // Runs first, so the assumed namespace is what secret refs bind to.
    assume_namespace(&mut spec, caller.as_ref().map(|c| &c.0));
    // A spec that pins no hostname gets `<id>.<base>`, so a route is checked
    // and an auth callback resolves against it below.
    assume_host(&mut spec, state.deploy_base_domain.as_deref());
    assume_site_root(&mut spec, state.jobs.sites_dir());
    // Bind secret references to the spec's namespace before anything reads
    // them; see `DeploymentSpec::normalize`.
    spec.normalize();
    // Policy admission must validate the authoritative owner, not a missing
    // or caller-supplied account that namespace attribution replaces later.
    stamp_owner(&mut spec, caller.as_ref().map(|c| &c.0), &state.namespaces);
    if state.registry.company_deletions.blocks(&spec) {
        return err(StatusCode::CONFLICT, "company is deleted or its deletion state is unavailable").into_response();
    }
    if let Err(response) = private_networks::admit(&state, &mut spec, caller.as_ref().map(|c| &c.0)).await {
        return response;
    }
    // Validation is the gate that keeps unroutable VMs (e.g. libvirt, which has
    // no guest_ip) from ever being booted.
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    // In a fleet, a deployment that says nothing about where it runs runs
    // here: unplaced, it would run on every host that loads it.
    if spec.placement.is_none()
        && let Some(host) = state.registry.fleet_host()
    {
        spec.placement = Some(crate::config::Placement::pinned(host));
    }
    if let Err(refused) = check_placement(&state, &spec) {
        return refused;
    }
    if let Err(refused) = check_provider_ref(&state, &spec) {
        return refused;
    }
    warn_about(&spec);

    let id = spec.id.clone();

    // A namespace token creates inside its own wall or not at all. Checked
    // against the *replaced* deployment too: `POST` with an existing id is a
    // replace, and without that check a namespace token could capture another
    // namespace's deployment by re-registering its id.
    //
    // The two refusals answer identically, and deliberately so — but note what
    // that does and does not buy, because an earlier version of this comment
    // claimed more than was true.
    //
    // `taken_elsewhere` is decided by a deployment the caller cannot see, so its
    // refusal must not describe the caller's *own* namespace: saying "cannot
    // register in sam" to a token confined to sam is both false and a signal
    // that something invisible was consulted. Instead both cases answer with the
    // same 403 the gate gives for any deployment outside the caller's scope
    // (`decide_access`), so `POST`, `PUT`, `GET` and `DELETE` on an id owned by
    // another namespace are byte-for-byte identical, and no route's body says
    // more than the others.
    //
    // What that does NOT close is the status code: a create that is refused is
    // 403 and one that succeeds is 201, so a confined caller can still learn
    // whether a guessed id is taken somewhere in the fleet. That bit is
    // irreducible while deployment ids are globally unique — the same reason a
    // signup form reveals which usernames exist — and closing it means scoping
    // the id space per namespace, not rewording an error. Everything the body
    // could leak is closed here; the rest is a data-model decision.
    if let Some(c) = caller.as_ref().map(|c| &c.0).filter(|c| c.confined()) {
        let taken_elsewhere = state
            .registry
            .get(&id)
            .is_some_and(|old| !c.reaches_namespace(&old.spec.namespace));
        if !c.reaches_namespace(&spec.namespace)
            || !c.satisfies_in(crate::tokens::AdminScope::Admin, Some(&spec.namespace))
            || taken_elsewhere
        {
            return err(StatusCode::FORBIDDEN, out_of_scope(&id)).into_response();
        }
    }
    // Replacing a deployment abandons its old pool; tear it down explicitly so
    // the VMs don't linger until their TTL.
    //
    // For a workspace, first drain the autoscaler's create slots and persist a
    // stale-seed fence. The registry swap still precedes teardown, so the old
    // object cannot create orphan VMs; the fence keeps the newly exposed object
    // from booting until teardown's final old-state capture has published.
    let change = state.registry.change_guard().await;
    let old = state.registry.get(&id);
    if state.registry.retirement_frozen(&id) {
        return err(StatusCode::CONFLICT,"deployment permanently frozen for retirement").into_response();
    }
    if create_only && old.is_some() {
        return err(StatusCode::PRECONDITION_FAILED, "deployment already exists").into_response();
    }
    if create_only && spec.discovery.is_some() && discovery_route_conflicts(&state.registry, &spec) {
        return err(StatusCode::CONFLICT, "discovery bootstrap needs an unclaimed exact-host route").into_response();
    }
    if let Some(refused) = refuse_unclaimable(&state, caller.as_ref().map(|c| &c.0), &spec) {
        return refused;
    }
    if old.as_ref().is_some_and(|d| crate::rollout::reserved(d)) {
        return err(StatusCode::CONFLICT, "candidate rollout reserves this deployment").into_response();
    }
    if let Some(why) = old.as_ref().and_then(|d| adoption_conflict(d, &spec)) {
        return err(StatusCode::CONFLICT, why).into_response();
    }
    if state.autoscaler.workspaces().recovery_active(&id) {
        return err(StatusCode::CONFLICT, "workspace recovery reserves this deployment").into_response();
    }
    let replaced = old.is_some();
    let workspace_replacement = match &old {
        Some(old) => match state.autoscaler.fence_workspace_replacement(old).await {
            Ok(fence) => fence,
            Err(message) => return err(StatusCode::SERVICE_UNAVAILABLE, message).into_response(),
        },
        None => None,
    };
    // Replacing an ordinary VM pool rolls it in place rather than abandoning
    // it: same template or not, a replace means fresh replicas, so an
    // identical template rolls under a new restart generation.
    let in_place = old.as_ref().is_some_and(|old| {
        crate::registry::rolls_in_place(&old.spec, &spec) && workspace_replacement.is_none()
    });
    let deployment = if in_place {
        let restart = old.as_ref().is_some_and(|old| old.spec.vm == spec.vm);
        match state.registry.roll(spec, restart) {
            Some(d) => d,
            None => return err(StatusCode::CONFLICT, "deployment could not be replaced").into_response(),
        }
    } else {
        state.registry.upsert(spec)
    };
    if let Err(e) = state.registry.persist_one(&id) {
        tracing::error!(deployment = %id, error = %e, "failed to persist state");
        if create_only {
            state.registry.remove(&id);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "failed to persist new deployment").into_response();
        }
    }
    drop(change);
    if let Some(old) = old.filter(|_| !in_place) {
        state.autoscaler.teardown(&old).await;
    }
    if let Some(fence) = workspace_replacement {
        fence.finish();
    }
    tracing::info!(deployment = %id, "registered");
    // A namespace on the managed platform is created in cloud, not here, so
    // its first deployment is when app-lb meets it. Idempotent: nothing
    // happens for a namespace that has the plugins already or declined them.
    auto_install_plugins(&state, &deployment.spec.namespace, caller.as_deref()).await;
    state.feed.announce(
        &deployment.spec,
        if replaced { crate::feed::FeedEventKind::Updated } else { crate::feed::FeedEventKind::Deployed },
        lifecycle_detail(&state, &deployment.spec),
        now_secs(),
    );

    // Let the autoscaler build the warm pool without waiting for the next tick.
    deployment.scale_signal.notify_one();
    // ...and let ACME start issuing for any new hostname. Asynchronous: this
    // response does not wait for a certificate.
    state.nudge_acme();
    // A deployment with unpulled mounts has nothing to boot until they are on
    // this host, so the job that puts them there starts with the registration.
    pull_mounts_if_needed(&state, &deployment.spec);

    (StatusCode::CREATED, Json(status_of(&state, &deployment))).into_response()
}

/// Edit a deployment in place: `PUT /deployments/:id`.
///
/// The whole spec is replaced (the path id wins, so the body's id can't retarget
/// another deployment). The pool is preserved when the VM *template* is
/// unchanged — a scaling/route/health edit never disturbs running VMs; only a
/// change to the `vm` block reboots them, because the existing VMs were built
/// from the old template.
async fn update(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    caller: Option<axum::Extension<Caller>>,
    headers: axum::http::HeaderMap,
    Json(mut spec): Json<DeploymentSpec>,
) -> impl IntoResponse {
    let expected_etag = match if_match(&headers) {
        Ok(value) => value.map(str::to_owned),
        Err(response) => return response,
    };
    spec.id = id.clone();
    // A namespace token may omit the namespace and have its own filled in,
    // rather than trip the cross-namespace refusal below with an unnamed spec.
    assume_namespace(&mut spec, caller.as_ref().map(|c| &c.0));
    // A spec that pins no hostname gets `<id>.<base>`, as at registration.
    assume_host(&mut spec, state.deploy_base_domain.as_deref());
    assume_site_root(&mut spec, state.jobs.sites_dir());
    spec.normalize();
    stamp_owner(&mut spec, caller.as_ref().map(|c| &c.0), &state.namespaces);
    if let Err(response) = private_networks::admit(&state, &mut spec, caller.as_ref().map(|c| &c.0)).await {
        return response;
    }
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    // In a fleet, a deployment that says nothing about where it runs runs
    // here: unplaced, it would run on every host that loads it.
    if spec.placement.is_none()
        && let Some(host) = state.registry.fleet_host()
    {
        spec.placement = Some(crate::config::Placement::pinned(host));
    }
    if let Err(refused) = check_placement(&state, &spec) {
        return refused;
    }
    if let Err(refused) = check_provider_ref(&state, &spec) {
        return refused;
    }
    warn_about(&spec);

    // The gate already established the caller may touch this deployment; what
    // it cannot see is the body. A namespace token must not *move* a
    // deployment: writing another namespace into the spec would walk it out
    // through the wall the token is behind.
    if let Some(c) = caller.as_ref().map(|c| &c.0).filter(|c| c.confined())
        && !c.reaches_namespace(&spec.namespace)
    {
        return err(
            StatusCode::FORBIDDEN,
            format!(
                "this credential is confined to its namespaces and cannot move a deployment to \
                 \"{}\"",
                spec.namespace
            ),
        )
        .into_response();
    }

    let change = state.registry.change_guard().await;
    // Resolve the effective VM template before deciding whether to roll it or
    // returning its validator. Omitting a known image reference is not a VM edit.
    state.registry.inherit_image_artifact(&mut spec);
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    let response_etag = match deployment_etag(&spec) {
        Ok(etag) => etag,
        Err(e) => {
            tracing::error!(deployment = %id, error = %e, "failed to serialize deployment ETag");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "failed to serialize deployment ETag").into_response();
        }
    };
    let Some(old) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if crate::rollout::reserved(&old) {
        return err(StatusCode::CONFLICT, "candidate rollout reserves this deployment").into_response();
    }
    if let Some(why) = adoption_conflict(&old, &spec) {
        return err(StatusCode::CONFLICT, why).into_response();
    }
    if let Some(refused) = refuse_unclaimable(&state, caller.as_ref().map(|c| &c.0), &spec) {
        return refused;
    }
    // Compare while holding the same writer guard that covers fencing, the
    // registry swap, persistence and teardown scheduling. A stale request must
    // leave all of those untouched.
    if state.autoscaler.workspaces().recovery_active(&id) {
        return err(StatusCode::CONFLICT, "workspace recovery reserves this deployment").into_response();
    }
    if let Err(status) = check_etag_precondition(expected_etag.as_deref(), &old.spec) {
        let message = if status == StatusCode::PRECONDITION_FAILED {
            "If-Match does not match the current deployment spec"
        } else {
            "failed to serialize deployment ETag"
        };
        return err(status, message).into_response();
    }

    // The owner is not part of the template, so a stamp never recycles a pool.
    // Neither is the `rollout` policy: changing how a rollout runs starts none.
    let rebuild = old.spec.vm != spec.vm || old.spec.upstreams != spec.upstreams;
    if !rebuild && stateful_policy_change_holds(&old, spec.scaling.idle_action) {
        return err(StatusCode::CONFLICT, "stateful lifecycle is a boot-time contract; create a new deployment instead of changing it on an existing VM pool").into_response();
    }
    // A new template on an ordinary VM pool rolls in place: the pool is kept
    // and replaced a few replicas at a time under `spec.rollout`. Everything
    // else a rebuild can be keeps the replace-and-tear-down path.
    let in_place = rebuild && crate::registry::rolls_in_place(&old.spec, &spec);
    let rebuild = rebuild && !in_place;
    let workspace_replacement = if rebuild {
        match state.autoscaler.fence_workspace_replacement(&old).await {
            Ok(fence) => fence,
            Err(message) => return err(StatusCode::SERVICE_UNAVAILABLE, message).into_response(),
        }
    } else {
        None
    };
    let deployment = if in_place {
        tracing::info!(deployment = %id, "updating deployment (template changed; rolling)");
        match state.registry.roll(spec, false) {
            Some(d) => d,
            None => return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response(),
        }
    } else if rebuild {
        // The backend set changed — a managed VM *template*, or a static
        // deployment's upstream list (or a switch between the two kinds). The
        // running backends no longer match the spec, so rebuild from scratch
        // (`teardown` is a no-op-that-clears-routing for the static kind).
        //
        // Fence, swap, then tear down: see the note in `register`.
        tracing::info!(deployment = %id, "updating deployment (backends changed; rebuilding)");
        state.registry.upsert(spec)
    } else {
        // Scaling/routes/health only: keep the pool live.
        tracing::info!(deployment = %id, "updating deployment (pool preserved)");
        match state.registry.update(spec) {
            Some(d) => d,
            None => return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response(),
        }
    };

    if let Err(e) = state.registry.persist_one(&id) {
        tracing::error!(deployment = %id, error = %e, "failed to persist state");
    }
    drop(change);
    if rebuild {
        state.autoscaler.teardown(&old).await;
    }
    if let Some(fence) = workspace_replacement {
        fence.finish();
    }
    // Reconcile to the new policy immediately (scale up/down, warm pool).
    deployment.scale_signal.notify_one();
    // An edit can introduce a hostname, so this needs the same nudge as
    // registration.
    state.nudge_acme();
    // An edit can also introduce a mount, or move one to a ref this host has
    // never pulled.
    pull_mounts_if_needed(&state, &deployment.spec);
    state.feed.announce(
        &deployment.spec,
        crate::feed::FeedEventKind::Updated,
        lifecycle_detail(&state, &deployment.spec),
        now_secs(),
    );

    ([(header::ETAG, response_etag)], Json(status_of(&state, &deployment))).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DemandLeaseRequest {
    ttl_secs: u64,
    #[serde(default)]
    sandbox_id: Option<String>,
}

async fn put_demand_lease(
    State(state): State<AdminState>,
    Path((id, key)): Path<(String, String)>,
    Json(request): Json<DemandLeaseRequest>,
) -> Response {
    if !(1..=3600).contains(&request.ttl_secs) {
        return err(StatusCode::BAD_REQUEST, "ttl_secs must be between 1 and 3600").into_response();
    }
    change_demand_lease(&state, &id, &key, Some(request.ttl_secs), request.sandbox_id.as_deref()).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WakeRequest {
    awake_for_secs: u64,
}

/// `POST /deployments/:id/wake {awake_for_secs}`: wake the pool now and hold
/// it awake that long, whichever fleet host runs it.
///
/// A demand lease (`wake`) like a scheduled one: over the wake bus when NATS
/// is configured, so any host can take the call, else on this host, which
/// then has to be the one running the deployment. Never shortens a hold
/// already longer; `DELETE /deployments/:id/demand/wake` releases it early on
/// the host that runs it.
async fn wake_deployment(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(request): Json<WakeRequest>,
) -> Response {
    let max = crate::schedule::MAX_MANUAL_SECS;
    if !(1..=max).contains(&request.awake_for_secs) {
        return err(StatusCode::BAD_REQUEST, format!("awake_for_secs must be between 1 and {max}")).into_response();
    }
    let spec = match state.registry.get(&id) {
        Some(d) => Arc::new(d.spec.clone()),
        None => match state.registry.all_specs().into_iter().find(|s| s.id == id) {
            Some(spec) => spec,
            None => return err(StatusCode::NOT_FOUND, "deployment not found").into_response(),
        },
    };
    if !spec.is_managed() || spec.placement.as_ref().is_some_and(|p| p.mode == crate::config::PlacementMode::Spread) {
        return err(StatusCode::CONFLICT, "a wake needs a pinned or host-local VM deployment").into_response();
    }
    let now = now_secs() as i64;
    let wake = crate::schedule::Wake {
        deployment: spec.id.clone(),
        namespace: spec.namespace.clone(),
        lease: crate::schedule::MANUAL_LEASE.into(),
        fire_at: now,
        hold_until: now + request.awake_for_secs as i64,
    };
    let delivered = match &state.wakes {
        Some(wakes) => wakes.send(&wake).await,
        None => match crate::schedule::apply(&state.registry, &wake, now) {
            crate::schedule::Applied::Held => Ok(crate::wake_bus::Delivery::Local),
            _ => Err("this deployment does not run on this host".to_string()),
        },
    };
    match delivered {
        Ok(delivery) => Json(serde_json::json!({
            "deployment": wake.deployment,
            "woken_until": wake.hold_until,
            "delivered": delivery,
        }))
        .into_response(),
        Err(e) => err(StatusCode::CONFLICT, e).into_response(),
    }
}

async fn delete_demand_lease(
    State(state): State<AdminState>,
    Path((id, key)): Path<(String, String)>,
) -> Response {
    change_demand_lease(&state, &id, &key, None, None).await
}

async fn change_demand_lease(state: &AdminState, id: &str, key: &str, ttl: Option<u64>, sandbox: Option<&str>) -> Response {
    if !crate::secrets::is_valid_id(key) {
        return err(StatusCode::BAD_REQUEST, "invalid demand lease key").into_response();
    }
    let _change = state.registry.change_guard().await;
    let Some(d) = state.registry.get(id) else {
        return err(StatusCode::NOT_FOUND, "deployment not found").into_response();
    };
    if !d.spec.is_managed() || d.spec.placement.as_ref().is_some_and(|p| p.mode == crate::config::PlacementMode::Spread) {
        return err(StatusCode::CONFLICT, "demand leases require a host-local VM deployment").into_response();
    }
    if let Some(sandbox) = sandbox {
        if d.spec.scaling.idle_action != crate::config::IdleAction::Suspend || d.spec.scaling.max_replicas == 0 {
            return err(StatusCode::CONFLICT, "targeted wake requires an enabled memory-suspend deployment").into_response();
        }
        let known = d.backends().iter().any(|b| b.sandbox_id == sandbox && !b.is_draining())
            || d.pending().iter().any(|p| p.sandbox_id == sandbox)
            || d.state().suspended.iter().chain(d.state().suspending.iter()).any(|id| id == sandbox);
        if !known {
            return err(StatusCode::NOT_FOUND, "sandbox is not a resumable member of this deployment").into_response();
        }
    }
    d.set_targeted_demand_lease(key, ttl, sandbox);
    match state.registry.persist_one(id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => err(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response(),
    }
}

/// Manually scale a deployment: `PATCH /deployments/:id/scaling`.
///
/// The body is a partial `ScalingPolicy` — only the fields present are changed,
/// the rest are kept — so the dashboard can send just `{min_replicas, ...}`
/// without resetting the timeouts it doesn't show. Never touches the VM
/// template, so the pool is always preserved; the autoscaler grows or drains it
/// to match the new policy on the nudge.
async fn scale(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(patch): Json<serde_json::Value>,
) -> impl IntoResponse {
    let Some(patch) = patch.as_object().cloned() else {
        return err(
            StatusCode::BAD_REQUEST,
            "scaling patch must be a JSON object",
        )
        .into_response();
    };
    let change = state.registry.change_guard().await;
    let deployment = match patch_scaling(&state, &id, |current| {
        // Merge the patch onto the current policy, then re-parse so unknown/typed
        // fields are validated by serde.
        let mut merged = match serde_json::to_value(current) {
            Ok(serde_json::Value::Object(m)) => m,
            _ => {
                return Err(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not read scaling policy",
                )
                .into_response());
            }
        };
        for (k, v) in patch {
            merged.insert(k, v);
        }
        serde_json::from_value(serde_json::Value::Object(merged)).map_err(|e| {
            err(
                StatusCode::BAD_REQUEST,
                format!("invalid scaling policy: {e}"),
            )
            .into_response()
        })
    }) {
        Ok(d) => d,
        Err(response) => return response,
    };
    drop(change);
    tracing::info!(deployment = %id, "scaled");
    Json(status_of(&state, &deployment)).into_response()
}

/// Replace a managed deployment's scaling policy with what `f` makes of it.
///
/// The one path every scaling change takes — `PATCH …/scaling`, stop and start
/// — so the refusals (rollout, workspace recovery, a deployment with no pool)
/// and the validation are the same for all of them. The caller holds the
/// registry's change guard.
fn patch_scaling(
    state: &AdminState,
    id: &str,
    f: impl FnOnce(&crate::config::ScalingPolicy) -> Result<crate::config::ScalingPolicy, Response>,
) -> Result<Arc<crate::deployment::Deployment>, Response> {
    let Some(old) = state.registry.get(id) else {
        return Err(err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response());
    };
    if crate::rollout::reserved(&old) {
        return Err(err(
            StatusCode::CONFLICT,
            "candidate rollout reserves this deployment",
        )
        .into_response());
    }

    // Only a managed deployment is autoscaled; for the others the scaling policy
    // is inert, so a scale request is a mistake rather than a no-op.
    if state.autoscaler.workspaces().recovery_active(id) {
        return Err(err(
            StatusCode::CONFLICT,
            "workspace recovery reserves this deployment",
        )
        .into_response());
    }
    if !old.spec.is_managed() {
        let fix = if old.spec.is_site() {
            "a site serves files off disk and has nothing to scale"
        } else {
            "edit its `upstreams` via PUT instead"
        };
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("deployment {id:?} has no VM pool and cannot be scaled; {fix}"),
        )
        .into_response());
    }

    let mut spec = old.spec.clone();
    spec.scaling = f(&old.spec.scaling)?;
    if stateful_policy_change_holds(&old, spec.scaling.idle_action) {
        return Err(err(StatusCode::CONFLICT, "stateful lifecycle is a boot-time contract; create a new deployment instead of changing it on an existing VM pool").into_response());
    }
    // Catches min > max, zero target_concurrency, etc.
    if let Err(e) = spec.validate() {
        return Err(err(StatusCode::BAD_REQUEST, e.to_string()).into_response());
    }

    let Some(deployment) = state.registry.update(spec) else {
        return Err(err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response());
    };
    if let Err(e) = state.registry.persist_one(id) {
        tracing::error!(deployment = %id, error = %e, "failed to persist state");
    }
    deployment.scale_signal.notify_one();
    Ok(deployment)
}

fn stateful_policy_change_holds(d: &crate::deployment::Deployment, next: crate::config::IdleAction) -> bool {
    use crate::config::IdleAction;
    let previous = d.spec.scaling.idle_action;
    previous != next && (previous == IdleAction::Suspend || next == IdleAction::Suspend)
        && (!d.backends().is_empty() || !d.pending().is_empty()
            || !d.state().suspended.is_empty() || !d.state().suspending.is_empty()
            || !d.state().create_attempts.is_empty())
}

// --- stop, start, restart -------------------------------------------------
//
// A sandbox is paused between an agent's steps and resumed for the next one.
// Scaling already does both: a pool whose ceiling is 0 drains its VMs (and,
// under `idle_action: retain`, syncs and suspends them with their data disk),
// and nothing — not a request, not an exec — can wake it. Stop is that ceiling,
// start puts the old policy back. No second notion of "stopped" exists to
// disagree with the scaling policy.

/// Default and ceiling for how long stop, start and restart wait to report a
/// settled state before answering `202` with where things stand.
const LIFECYCLE_WAIT_SECS: u64 = 30;
const MAX_LIFECYCLE_WAIT_SECS: u64 = 300;

#[derive(Deserialize, Default)]
struct LifecycleRequest {
    /// Seconds to wait for the pool to settle. `0` answers at once.
    #[serde(default)]
    wait_secs: Option<u64>,
    /// `restart` only: evict the VM so a new one boots from the image, with a
    /// fresh data disk, instead of stopping and resuming the same sandbox.
    #[serde(default)]
    fresh: bool,
    /// Stop (or restart) even while background operations run: they are
    /// marked `lost`, and their output stays in the guest.
    #[serde(default)]
    force: bool,
}

/// Refuse to take a VM away from running operations unless `force`; with it,
/// mark them lost first so their slots stop holding the VM up.
fn yield_operations(state: &AdminState, id: &str, force: bool) -> Result<(), Response> {
    let Some(ops) = &state.operations else {
        return Ok(());
    };
    let running = ops.running(id);
    if running == 0 {
        return Ok(());
    }
    if !force {
        return Err(err(
            StatusCode::CONFLICT,
            format!(
                "deployment {id:?} has {running} running operation(s); wait for them, cancel \
                 them, or pass {{\"force\": true}} to stop anyway (they are marked lost)"
            ),
        )
        .into_response());
    }
    let n = ops.abandon(id, "the sandbox was stopped while the operation ran");
    tracing::info!(deployment = %id, operations = n, "stop forced past running operations");
    Ok(())
}

#[derive(Serialize)]
struct LifecycleResponse {
    /// `stopped`/`stopping` or `running`/`starting`.
    state: &'static str,
    /// Whether the stopped VM keeps its data disk (`idle_action: retain`).
    retained: bool,
    /// Distinguish disk-only retention from memory-preserving suspension.
    idle_action: crate::config::IdleAction,
    /// The VM now serving, once one is.
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<String>,
}

fn lifecycle_wait(req: &LifecycleRequest) -> std::time::Duration {
    std::time::Duration::from_secs(
        req.wait_secs
            .unwrap_or(LIFECYCLE_WAIT_SECS)
            .min(MAX_LIFECYCLE_WAIT_SECS),
    )
}

/// `POST /deployments/:id/stop` — drain the pool and keep it at zero.
async fn stop_deployment(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: Option<Json<LifecycleRequest>>,
) -> impl IntoResponse {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(refused) = refuse_adopted_lifecycle(&state, &id, "stopped") {
        return refused;
    }
    if let Err(response) = yield_operations(&state, &id, req.force) {
        return response;
    }
    match stop_pool(&state, &id, lifecycle_wait(&req)).await {
        Ok(response) => response,
        Err(response) => response,
    }
}

async fn stop_pool(
    state: &AdminState,
    id: &str,
    wait: std::time::Duration,
) -> Result<Response, Response> {
    let change = state.registry.change_guard().await;
    let previous = state.registry.get(id).map(|d| d.spec.scaling.clone());
    // The VMs serving now. Under `retain` the stop is only done once each is
    // recorded as suspended: a VM leaves the pool before its suspend lands,
    // and a start in that gap boots a new VM instead of resuming this one.
    let serving: Vec<String> = state
        .registry
        .get(id)
        .map(|d| {
            d.backends()
                .iter()
                .map(|b| b.sandbox_id.clone())
                .chain(d.pending().iter().map(|p| p.sandbox_id.clone()))
                .collect()
        })
        .unwrap_or_default();
    let deployment = patch_scaling(state, id, |current| {
        let mut stopped = current.clone();
        stopped.min_replicas = 0;
        stopped.max_replicas = 0;
        stopped.warm_pool = 0;
        Ok(stopped)
    })?;
    // The policy to put back on start. Kept from the first stop: stopping a
    // stopped pool must not record the zero ceiling as the thing to restore.
    if let Some(previous) = previous.filter(|p| p.max_replicas > 0) {
        deployment.mutate_state(|s| {
            if s.stopped_scaling.is_none() {
                s.stopped_scaling = Some(previous);
            }
        });
        if let Err(e) = state.registry.persist_one(id) {
            tracing::error!(deployment = %id, error = %e, "failed to persist state");
        }
    }
    drop(change);
    let retained = deployment.spec.scaling.idle_action.retains_vm();
    let settled = wait_until(wait, || {
        state.registry.get(id).is_none_or(|d| {
            let state = d.state();
            d.backends().is_empty()
                && d.pending().is_empty()
                && state.suspending.is_empty()
                && (!retained || serving.iter().all(|s| state.suspended.contains(s)))
        })
    })
    .await;
    let body = LifecycleResponse {
        state: if settled { "stopped" } else { "stopping" },
        retained,
        idle_action: deployment.spec.scaling.idle_action,
        sandbox_id: None,
        warning: (!retained).then(|| {
            "idle_action is destroy: the stopped VM and its /workspace disk are gone; set \
             scaling.idle_action to retain to keep them across a stop"
                .to_string()
        }),
    };
    let status = if settled {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(body)).into_response())
}

/// `POST /deployments/:id/start` — restore the policy stop replaced and wait
/// for a VM, resuming the retained one if there is one.
async fn start_deployment(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: Option<Json<LifecycleRequest>>,
) -> impl IntoResponse {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    match start_pool(&state, &id, lifecycle_wait(&req)).await {
        Ok(response) => response,
        Err(response) => response,
    }
}

async fn start_pool(
    state: &AdminState,
    id: &str,
    wait: std::time::Duration,
) -> Result<Response, Response> {
    let change = state.registry.change_guard().await;
    let restore = state
        .registry
        .get(id)
        .and_then(|d| d.state().stopped_scaling.clone());
    let deployment = patch_scaling(state, id, |current| {
        Ok(match restore {
            Some(previous) => previous,
            // Stopped by a scaling edit rather than by stop: a ceiling of one
            // is the least that can serve.
            None if current.max_replicas == 0 => {
                let mut started = current.clone();
                started.max_replicas = 1;
                started
            }
            None => current.clone(),
        })
    })?;
    deployment.mutate_state(|s| s.stopped_scaling = None);
    if let Err(e) = state.registry.persist_one(id) {
        tracing::error!(deployment = %id, error = %e, "failed to persist state");
    }
    drop(change);

    let retained = deployment.spec.scaling.idle_action.retains_vm();
    // The waiter is the demand that wakes a scale-to-zero pool, so it must
    // outlive this response: dropped when `wait` ran out, it took the demand
    // with it and nothing booted. Detached, it holds on until a VM is ready
    // or the cold-start timeout.
    let boot = tokio::spawn({
        let (deployment, metrics, feed) =
            (deployment.clone(), state.metrics.clone(), state.feed.clone());
        async move {
            crate::request_control::wait_for_capacity(&deployment, &[], &metrics, &feed).await
        }
    });
    let ready = tokio::time::timeout(wait, boot)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    let body = LifecycleResponse {
        state: if ready.is_some() {
            "running"
        } else {
            "starting"
        },
        retained,
        idle_action: deployment.spec.scaling.idle_action,
        sandbox_id: ready.map(|b| b.sandbox_id.clone()),
        warning: None,
    };
    let status = if body.sandbox_id.is_some() {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(body)).into_response())
}

/// `POST /deployments/:id/restart` — the same sandbox, stopped and resumed
/// with its data disk; or, with `fresh`, a new VM from the image.
async fn restart_deployment(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: Option<Json<LifecycleRequest>>,
) -> impl IntoResponse {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let wait = lifecycle_wait(&req);
    if let Some(refused) = refuse_adopted_lifecycle(&state, &id, "restarted") {
        return refused;
    }
    if let Err(response) = yield_operations(&state, &id, req.force) {
        return response;
    }
    if req.fresh {
        let Some(d) = state.registry.get(&id) else {
            return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
        };
        if !d.spec.is_managed() {
            return err(
                StatusCode::BAD_REQUEST,
                format!("deployment {id:?} has no VM to restart"),
            )
            .into_response();
        }
        for b in d.backends().iter() {
            if let EvictOutcome::KillFailed(e) =
                state.autoscaler.evict(&d, &b.sandbox_id, true).await
            {
                return err(StatusCode::BAD_GATEWAY, format!("failed to evict VM: {e}"))
                    .into_response();
            }
        }
        // A suspended sandbox would be resumed in preference to a new one, and
        // resuming it is the opposite of fresh.
        for sandbox_id in d.state().suspended.clone() {
            if let Err(e) = state.autoscaler.discard_suspended(&d, &sandbox_id).await {
                return err(
                    StatusCode::BAD_GATEWAY,
                    format!("failed to discard {sandbox_id}: {e}"),
                )
                .into_response();
            }
        }
        return match start_pool(&state, &id, wait).await {
            Ok(r) | Err(r) => r,
        };
    }
    // The stop must settle whatever `wait_secs` says: a start before the
    // suspend lands boots a new VM with an empty disk.
    let stop_wait = wait.max(std::time::Duration::from_secs(LIFECYCLE_WAIT_SECS));
    if let Err(response) = stop_pool(&state, &id, stop_wait).await {
        return response;
    }
    match start_pool(&state, &id, wait).await {
        Ok(r) | Err(r) => r,
    }
}

/// `POST /deployments/:id/rolling-restart` — replace every replica under the
/// deployment's `rollout` policy, without emptying the pool or cutting off
/// in-flight work. Bumps the restart generation, which is part of every
/// replica's revision, so all of them become stale and roll.
///
/// Distinct from `POST …/restart`, which stops and resumes the same sandbox
/// (the agent-sandbox lifecycle): a client probing for this route gets a 404
/// from an older app-lb rather than a stop it did not ask for.
async fn rolling_restart(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    let change = state.registry.change_guard().await;
    // Refused as `restart` is: a deployment with adopted VMs does not restart.
    if let Some(refused) = refuse_adopted_lifecycle(&state, &id, "rolling-restarted") {
        return refused;
    }
    let Some(old) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if crate::rollout::reserved(&old) {
        return err(StatusCode::CONFLICT, "candidate rollout reserves this deployment").into_response();
    }
    if state.autoscaler.workspaces().recovery_active(&id) {
        return err(StatusCode::CONFLICT, "workspace recovery reserves this deployment").into_response();
    }
    if !old.spec.is_managed() {
        return err(StatusCode::BAD_REQUEST, format!("deployment {id:?} has no VMs to restart")).into_response();
    }
    if !crate::registry::rolls_in_place(&old.spec, &old.spec) {
        return err(
            StatusCode::CONFLICT,
            "this deployment's replicas hold single-writer state (vm.workspace or idle_action \
             suspend) and cannot roll; use POST /deployments/:id/restart with {\"fresh\": true}",
        )
        .into_response();
    }
    let Some(deployment) = state.registry.roll(old.spec.clone(), true) else {
        return err(StatusCode::CONFLICT, "deployment permanently frozen for retirement").into_response();
    };
    if let Err(e) = state.registry.persist_one(&id) {
        tracing::error!(deployment = %id, error = %e, "failed to persist state");
    }
    drop(change);
    tracing::info!(deployment = %id, "rolling restart requested");
    (StatusCode::ACCEPTED, Json(status_of(&state, &deployment))).into_response()
}

/// `GET /capacity`: what the host has left, and what the caller's
/// deployments hold of it. Narrowed to the caller's own deployments.
#[derive(Serialize)]
struct CapacityResponse {
    host: HostUsageSnapshot,
    /// The daemon's data filesystem, where VM disks live. Absent when the
    /// daemon did not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_free_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_total_bytes: Option<u64>,
    /// The caller's managed deployments and their VMs.
    deployments: usize,
    running_vms: usize,
    booting_vms: usize,
    /// Suspended under `idle_action: retain`: holding a disk, not CPU or memory.
    stopped_vms: usize,
}

async fn capacity(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let scope = visible_ids(&state, caller.as_ref().map(|c| &c.0));
    let deployments = state.registry.deployments();
    let mine: Vec<_> = deployments
        .values()
        .filter(|d| d.spec.is_managed())
        .filter(|d| scope.as_deref().is_none_or(|ids| ids.contains(&d.spec.id)))
        .collect();
    let storage = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        state.autoscaler.vms().storage(),
    )
    .await
    .ok()
    .and_then(Result::ok);
    Json(CapacityResponse {
        host: state.metrics.host_snapshot(),
        disk_free_bytes: storage.as_ref().map(|s| s.free_bytes),
        disk_total_bytes: storage.as_ref().map(|s| s.total_bytes),
        deployments: mine.len(),
        running_vms: mine.iter().map(|d| d.backends().len()).sum(),
        booting_vms: mine.iter().map(|d| d.pending().len()).sum(),
        stopped_vms: mine.iter().map(|d| d.state().suspended.len()).sum(),
    })
}

/// Poll `done` until it holds or `wait` passes. Whether it held.
async fn wait_until(wait: std::time::Duration, done: impl Fn() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if done() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

#[derive(Deserialize)]
struct ListQuery {
    /// Keep only deployments in this namespace. A filter, not authorization —
    /// the caller's own narrowing has already happened by the time it applies.
    #[serde(default)]
    namespace: Option<String>,
}

async fn list(
    State(state): State<AdminState>,
    Query(q): Query<ListQuery>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    // Only a namespace token reaches here scoped (the gate refuses
    // deployment-list tokens on this route), and it gets the narrowed answer.
    let scope = visible_ids(&state, caller.as_ref().map(|c| &c.0));
    let deployments = state.registry.deployments();
    let mut out: Vec<_> = deployments
        .values()
        .filter(|d| !state.registry.company_deletions.blocks(&d.spec))
        .filter(|d| {
            scope
                .as_deref()
                .is_none_or(|s| s.iter().any(|id| id == &d.spec.id))
        })
        .filter(|d| q.namespace.as_ref().is_none_or(|ns| &d.spec.namespace == ns))
        .map(|d| status_of(&state, d))
        .collect();
    out.sort_by(|a, b| a.spec.id.cmp(&b.spec.id));
    ([("x-app-lb-create-only", "1"), ("x-app-lb-discovery-source", "1"),
        ("x-app-lb-discovery-region", "1"), ("x-app-lb-gateway", "1"),
        ("x-app-lb-regional-admission", "1")], Json(out))
}

async fn get_one(State(state): State<AdminState>, Path(id): Path<String>) -> impl IntoResponse {
    let _change = state.registry.change_guard().await;
    if state.registry.get(&id).is_some_and(|d| state.registry.company_deletions.blocks(&d.spec)) {
        return err(StatusCode::GONE,"company resources are unavailable pending permanent deletion").into_response();
    }
    if let Some(d) = state.registry.get(&id) {
        if d.state().rollout_revision.is_empty() { d.mutate_state(|s| s.rollout_revision = crate::rollout::revision()); }
    }
    if state.registry.get(&id).is_some() && !state.registry.get(&id).is_some_and(|d| crate::rollout::reserved(&d)) {
        if state.registry.persist_one(&id).is_err() {
            return err(StatusCode::SERVICE_UNAVAILABLE, "could not persist rollout revision").into_response();
        }
    }
    match state.registry.get(&id) {
        Some(d) => match deployment_etag(&d.spec) {
            Ok(etag) => ([(header::ETAG, etag)], Json(status_of(&state, &d))).into_response(),
            Err(e) => {
                tracing::error!(deployment = %id, error = %e, "failed to serialize deployment ETag");
                err(StatusCode::INTERNAL_SERVER_ERROR, "failed to serialize deployment ETag").into_response()
            }
        },
        None => err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response(),
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct DiscoveryStatusResponse {
    service_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_url: Option<String>,
    version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    regional: Option<serde_json::Value>,
    upstreams: Vec<DiscoveryUpstreamStatus>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct DiscoveryUpstreamStatus {
    peer: String,
    draining: bool,
    in_flight: usize,
}

fn discovery_status_locked(
    registry: &Registry,
    id: &str,
) -> Result<DiscoveryStatusResponse, Response> {
    discovery_target_status_locked(registry, id, false)
}

fn discovery_target_status_locked(
    registry: &Registry,
    id: &str,
    staged: bool,
) -> Result<DiscoveryStatusResponse, Response> {
    let Some(deployment) = (if staged { registry.staged(id) } else { registry.get(id) }) else {
        return Err(
            err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response(),
        );
    };
    let Some(discovery) = deployment.spec.discovery.as_ref() else {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("deployment {id:?} is not discovery-backed"),
        )
        .into_response());
    };
    let mut upstreams: BTreeMap<String, (bool, usize)> = BTreeMap::new();
    let backends = if staged { deployment.backends().iter().cloned().collect() } else { registry.discovery_backends(id) };
    for backend in backends {
        let value = upstreams.entry(backend.peer.clone()).or_insert((true, 0));
        value.0 &= backend.is_draining();
        value.1 += backend.in_flight();
    }
    Ok(DiscoveryStatusResponse {
        service_id: discovery.service_id.clone(),
        source_url: deployment.state().discovery_source_url.clone(),
        version: deployment.state().discovery_version,
        regional: deployment.regional.as_ref().zip(discovery.regional.as_ref())
            .map(|(router, spec)| {
                let mut status = router.status(spec, !deployment.spec.maintenance);
                let host = deployment.spec.routes.first().and_then(|r| r.host.as_deref()).unwrap_or("");
                let conflict = registry.deployments().values().any(|other| other.spec.id != id
                    && other.spec.routes.iter().any(|r| r.matches(Some(host), r.path_prefix.as_deref().unwrap_or("/"))));
                status["admission"] = serde_json::json!({"protocolVersion":1,"environment":spec.environment,
                    "region":discovery.region,"backendServerId":spec.backend_server_id,"namespace":deployment.spec.namespace,
                    "routes":deployment.spec.routes,"sourceUrl":discovery.source.as_ref().map(|s| &s.url),
                    "routeConflict":conflict,"maintenance":deployment.spec.maintenance,"credentialsReady":false});
                status
            }),
        upstreams: upstreams
            .into_iter()
            .map(|(peer, (draining, in_flight))| DiscoveryUpstreamStatus {
                peer,
                draining,
                in_flight,
            })
            .collect(),
    })
}

/// Observed discovery state. The registry mutation gate makes the durable
/// version and all live/retired generation counters one coherent observation.
#[derive(Default, Deserialize)]
struct DiscoveryTarget {
    #[serde(default)]
    staged: bool,
}

async fn discovery_status(State(state): State<AdminState>, Path(id): Path<String>, Query(target): Query<DiscoveryTarget>) -> Response {
    let _change = state.registry.change_guard().await;
    let status = if target.staged { discovery_target_status_locked(&state.registry, &id, true) }
        else { discovery_status_locked(&state.registry, &id) };
    match status {
        Ok(mut status) => {
            if let Some(deployment) = if target.staged { state.registry.staged(&id) } else { state.registry.get(&id) } {
                if let Some(spec) = deployment.spec.discovery.as_ref().and_then(|d| d.regional.as_ref()) {
                    let ready = state.secrets.resolve(&spec.auth).is_ok_and(|token|
                        !token.is_empty() && http::HeaderValue::from_str(&token).is_ok())
                        && deployment.spec.discovery.as_ref().and_then(|d| d.source.as_ref()).is_some_and(|source|
                            state.secrets.resolve(&source.auth).is_ok_and(|token| !token.trim().is_empty()
                                && http::HeaderValue::from_str(&token).is_ok()));
                    if let Some(regional) = &mut status.regional {
                        regional["admission"]["credentialsReady"] = serde_json::json!(ready);
                    }
                    if !ready {
                        if let Some(report) = status.regional.as_mut().and_then(|r| r.get_mut("report")).filter(|r| r.is_object()) {
                            report["prepared"] = serde_json::json!(false);
                        }
                    }
                }
            }
            ([(header::CACHE_CONTROL, "no-store")], Json(status)).into_response()
        }
        Err(response) => response,
    }
}

/// An authenticated control-plane request makes this gateway exercise the
/// destination's HTTPS peer path. Peer credentials never leave the gateway.
async fn regional_probe(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>, Json(request): Json<crate::regional::ProbeRequest>) -> Response {
    let Some(deployment) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND,"deployment not found").into_response();
    };
    if !recovery_authorized(&caller,&deployment.spec) {
        return forbidden("authenticated namespace admin required");
    }
    if deployment.spec.maintenance { return err(StatusCode::CONFLICT,"gateway is in maintenance").into_response(); }
    let (Some(router),Some(discovery)) = (&deployment.regional,&deployment.spec.discovery) else {
        return err(StatusCode::CONFLICT,"regional gateway required").into_response();
    };
    let host = deployment.spec.routes.first().and_then(|r| r.host.as_deref()).unwrap_or("");
    match router.probe_remote(discovery.regional.as_ref().unwrap(),&discovery.service_id,&request,
        host,&deployment.spec.health,&state.secrets).await {
        Ok(()) => ([(header::CACHE_CONTROL,"no-store")],Json(serde_json::json!({"request":request,"sourceBootId":router.boot_id}))).into_response(),
        Err(code) => err(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),"candidate probe refused or unhealthy").into_response(),
    }
}

/// Read-only readiness of currently eligible capacity, independent of a pending
/// proposal's owner. Namespace admin authorization does not authorize a rollout.
async fn regional_active_probe(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>, Json(request): Json<crate::regional::ActiveProbeRequest>) -> Response {
    let Some(deployment) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND,"deployment not found").into_response();
    };
    if !recovery_authorized(&caller,&deployment.spec) {return forbidden("authenticated namespace admin required");}
    if deployment.spec.maintenance {return err(StatusCode::CONFLICT,"gateway is in maintenance").into_response();}
    let (Some(router),Some(discovery)) = (&deployment.regional,&deployment.spec.discovery) else {
        return err(StatusCode::CONFLICT,"regional gateway required").into_response();
    };
    let spec = discovery.regional.as_ref().unwrap();
    let host = deployment.spec.routes.first().and_then(|r| r.host.as_deref()).unwrap_or("");
    match router.active_probe_remote(spec,&discovery.service_id,&request,host,&deployment.spec.health,&state.secrets).await {
        Ok(receipt) => ([(header::CACHE_CONTROL,"no-store")],Json(serde_json::json!({"request":request,
            "sourceGatewayId":spec.gateway_id,"sourceBootId":router.boot_id,"destination":receipt}))).into_response(),
        Err(code) => err(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),"active capacity probe refused or unhealthy").into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PrepareRouteHandoff {
    operation_id: String,
    expected_predecessor_fingerprint: String,
    staged_spec: DeploymentSpec,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CommitRouteHandoff { operation_id: String }

fn handoff_response(result: Result<crate::registry::RouteHandoffRecord, crate::registry::HandoffError>) -> Response {
    match result {
        Ok(receipt) => ([(header::CACHE_CONTROL,"no-store")], Json(receipt)).into_response(),
        Err(crate::registry::HandoffError::NotFound) => err(StatusCode::NOT_FOUND,"deployment not found").into_response(),
        Err(crate::registry::HandoffError::Conflict(message)) => err(StatusCode::CONFLICT,message).into_response(),
        Err(crate::registry::HandoffError::Io(error)) => {
            tracing::error!(%error,"failed to persist route handoff");
            err(StatusCode::SERVICE_UNAVAILABLE,"could not durably record route handoff").into_response()
        }
    }
}

fn fleet_handoff_authorized(caller: &Caller) -> bool {
    !matches!(caller, Caller::Ungated) && caller.covers_fleet()
        && caller.satisfies_in(crate::tokens::AdminScope::Admin, None)
}

async fn prepare_route_handoff(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>, Json(mut request): Json<PrepareRouteHandoff>) -> Response {
    if !fleet_handoff_authorized(&caller) { return forbidden("authenticated fleet admin required"); }
    if request.operation_id.is_empty() || request.operation_id.len() > 256 {
        return err(StatusCode::BAD_REQUEST,"operationId must be a bounded non-empty identity").into_response();
    }
    request.staged_spec.id = id.clone();
    request.staged_spec.normalize();
    let _change = state.registry.change_guard().await;
    let result = state.registry.prepare_handoff(&request.operation_id,
        &request.expected_predecessor_fingerprint, request.staged_spec);
    if result.is_ok() {
        // A retry after discovery has prepared the hidden runtime upgrades the
        // durable receipt. Failure means it remains safely in preparing.
        if state.registry.staged(&id).and_then(|d| d.regional.as_ref()
            .and_then(|r| r.preparation(!d.spec.maintenance))).is_some_and(|p| p.prepared && p.adopted) {
            return handoff_response(state.registry.mark_handoff_prepared(&id));
        }
    }
    handoff_response(result)
}

async fn inspect_route_handoff(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>) -> Response {
    if !fleet_handoff_authorized(&caller) { return forbidden("authenticated fleet admin required"); }
    let _change = state.registry.change_guard().await;
    match state.registry.inspect_handoff(&id) {
        Some(receipt) => ([(header::CACHE_CONTROL,"no-store")],Json(receipt)).into_response(),
        None => err(StatusCode::NOT_FOUND,"route handoff not found").into_response(),
    }
}

async fn commit_route_handoff(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>, Json(request): Json<CommitRouteHandoff>) -> Response {
    if !fleet_handoff_authorized(&caller) { return forbidden("authenticated fleet admin required"); }
    let _change = state.registry.change_guard().await;
    handoff_response(state.registry.commit_handoff(&id,&request.operation_id))
}

const MAX_DRAIN_REASON_LEN: usize = 512;

/// Optional operator context for a static-upstream drain.
#[derive(Debug, Default, Deserialize)]
struct DrainUpstreamRequest {
    /// Override the safety check that requires another healthy, accepting
    /// upstream. Explicit because this can take the deployment fully offline.
    #[serde(default)]
    force: bool,
    /// Stored with the drain so a later operator can tell why it exists.
    reason: Option<String>,
}

/// The administrative and live state of one static upstream.
#[derive(Serialize)]
struct UpstreamTrafficResponse {
    deployment_id: String,
    upstream: String,
    /// `accepting`, `draining` (requests remain), or `drained` (zero in flight).
    state: &'static str,
    healthy: bool,
    in_flight: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<u64>,
}

fn upstream_traffic_status(
    deployment: &Arc<crate::deployment::Deployment>,
    upstream: &str,
) -> UpstreamTrafficResponse {
    let drain = deployment.upstream_drain(upstream);
    let backends = deployment.backends();
    let matching: Vec<_> = backends
        .iter()
        .filter(|backend| backend.peer == upstream)
        .collect();
    let in_flight = matching.iter().map(|backend| backend.in_flight()).sum();
    let state = if drain.is_none() {
        "accepting"
    } else if in_flight == 0 {
        "drained"
    } else {
        "draining"
    };
    UpstreamTrafficResponse {
        deployment_id: deployment.spec.id.clone(),
        upstream: upstream.to_string(),
        state,
        healthy: matching.iter().all(|backend| backend.is_healthy()),
        in_flight,
        reason: drain.as_ref().and_then(|drain| drain.reason.clone()),
        started_at: drain.map(|drain| drain.started_at),
    }
}

/// Uber's drain-safety invariant in app-lb's smaller model: never withdraw the
/// last technically healthy destination unless the operator explicitly forces
/// it. Health and drain are separate — a failed probe cannot erase intent.
fn has_healthy_alternative(
    deployment: &crate::deployment::Deployment,
    upstream: &str,
) -> bool {
    deployment
        .backends()
        .iter()
        .any(|backend| backend.peer != upstream && backend.is_available())
}

fn normalized_drain_reason(reason: Option<String>) -> Result<Option<String>, Response> {
    let reason = reason
        .map(|reason| reason.trim().to_string())
        .filter(|reason| !reason.is_empty());
    if reason.as_ref().is_some_and(|reason| reason.len() > MAX_DRAIN_REASON_LEN) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("drain reason must be at most {MAX_DRAIN_REASON_LEN} bytes"),
        )
        .into_response());
    }
    Ok(reason)
}

/// Publish the cordon before attempting persistence. If any durability step
/// fails, the caller reports the error but the live backend remains closed to
/// new traffic; reverting it could disagree with a rename that already landed.
fn apply_upstream_drain(
    registry: &Registry,
    deployment: &crate::deployment::Deployment,
    id: &str,
    upstream: &str,
    reason_was_supplied: bool,
    reason: Option<String>,
) -> std::io::Result<()> {
    deployment.mutate_state(|runtime| {
        if let Some(drain) = runtime
            .upstream_drains
            .iter_mut()
            .find(|drain| drain.upstream == upstream)
        {
            if reason_was_supplied {
                drain.reason = reason.clone();
            }
        } else {
            runtime.upstream_drains.push(UpstreamDrain {
                upstream: upstream.to_string(),
                reason,
                started_at: now_secs(),
            });
            runtime
                .upstream_drains
                .sort_by(|left, right| left.upstream.cmp(&right.upstream));
        }
    });
    registry.persist_one(id)
}

/// Stop assigning new requests to a static upstream while existing requests
/// finish. The intent is persisted before the request succeeds.
async fn drain_upstream(
    State(state): State<AdminState>,
    Path((id, upstream)): Path<(String, String)>,
    Json(request): Json<DrainUpstreamRequest>,
) -> Response {
    // The registry-level guard is stable across deployment replacement. It
    // keeps the safety check, live mutation, and persisted record one operation.
    let _change = state.registry.change_guard().await;
    let Some(deployment) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if !deployment.spec.is_static() {
        return err(
            StatusCode::BAD_REQUEST,
            format!("deployment {id:?} has no static upstreams to drain"),
        )
        .into_response();
    }
    if !deployment
        .backends()
        .iter()
        .any(|backend| backend.peer == upstream)
    {
        return err(
            StatusCode::NOT_FOUND,
            format!("no upstream {upstream:?} in deployment {id:?}"),
        )
        .into_response();
    }

    let reason_was_supplied = request.reason.is_some();
    let reason = match normalized_drain_reason(request.reason) {
        Ok(reason) => reason,
        Err(response) => return response,
    };

    let existing = deployment.upstream_drain(&upstream);
    if existing.is_none()
        && !request.force
        && !has_healthy_alternative(&deployment, &upstream)
    {
        return err(
            StatusCode::CONFLICT,
            format!(
                "refusing to drain upstream {upstream:?}: deployment {id:?} has no other healthy, \
                 accepting upstream; retry with force=true only if taking it offline is intended"
            ),
        )
        .into_response();
    }

    if let Err(error) = apply_upstream_drain(
        &state.registry,
        &deployment,
        &id,
        &upstream,
        reason_was_supplied,
        reason,
    ) {
        // Fail closed. The rename may already have committed before a later
        // fsync reported an error, so restoring the accepting state could
        // disagree with disk and would reopen traffic during a storage fault.
        // A retry is idempotent and can confirm durability later.
        tracing::error!(deployment = %id, %upstream, %error, "failed to persist upstream drain");
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "upstream is cordoned, but drain durability could not be confirmed: {error}"
            ),
        )
        .into_response();
    }

    let response = upstream_traffic_status(&deployment, &upstream);
    tracing::info!(
        deployment = %id,
        %upstream,
        force = request.force,
        in_flight = response.in_flight,
        reason = ?response.reason,
        "static upstream cordoned; draining existing traffic",
    );
    let status = if response.in_flight == 0 {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    (status, Json(response)).into_response()
}

/// Remove a durable static-upstream drain. A healthy target becomes eligible
/// immediately; an unhealthy one remains excluded by the independent probe.
async fn uncordon_upstream(
    State(state): State<AdminState>,
    Path((id, upstream)): Path<(String, String)>,
) -> Response {
    let _change = state.registry.change_guard().await;
    let Some(deployment) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if !deployment.spec.is_static() {
        return err(
            StatusCode::BAD_REQUEST,
            format!("deployment {id:?} has no static upstreams to uncordon"),
        )
        .into_response();
    }
    if !deployment
        .backends()
        .iter()
        .any(|backend| backend.peer == upstream)
    {
        return err(
            StatusCode::NOT_FOUND,
            format!("no upstream {upstream:?} in deployment {id:?}"),
        )
        .into_response();
    }

    // Persist before publishing the accepting state. If the write fails, the
    // live backend remains cordoned and no request can slip through a failed
    // control-plane operation.
    let mut next = (*deployment.state()).clone();
    next.upstream_drains
        .retain(|drain| drain.upstream != upstream);
    if let Err(error) = state.registry.persist_snapshot(&deployment, &next) {
        tracing::error!(deployment = %id, %upstream, %error, "failed to persist upstream uncordon");
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("upstream uncordon was not saved: {error}"),
        )
        .into_response();
    }
    deployment.set_state(next);

    tracing::info!(deployment = %id, %upstream, "static upstream uncordoned");
    Json(upstream_traffic_status(&deployment, &upstream)).into_response()
}

#[cfg(test)]
fn record_only_refusal(d: &Deployment, workspace_state: bool) -> Option<&'static str> {
    record_removal_refusal(d, workspace_state, false)
}

fn record_removal_refusal(d: &Deployment, workspace_state: bool, archive_history: bool) -> Option<&'static str> {
    let state = d.state();
    if archive_history && d.spec.vm.as_ref().is_none_or(|vm| vm.driver != crate::config::Driver::Firecracker) {
        return Some("retired record archival requires a managed Firecracker deployment");
    }
    if state.create_attempts.iter().any(|a| a.allocation.is_some()) {
        if !archive_history {
            return Some("correlated allocation receipts must be retained");
        }
        if !state.allocation_history_complete || state.create_attempts.iter().any(|a|
            a.allocation.as_ref().is_none_or(|intent| !a.runtime_observed
                || a.receipt.as_ref().is_none_or(|receipt| !intent.accepts(receipt)
                    || a.sandbox_id.as_ref() != Some(&receipt.sandbox_id)))) {
            return Some("correlated allocations require complete history, matching receipts and observed runtimes before archival");
        }
    }
    // Legacy creates never set runtime_observed. A known ID can be checked
    // against the complete runtime and disk inventories below; an unknown ID
    // still requires reconciliation before its history can be archived.
    if archive_history && state.create_attempts.iter().any(|a| a.sandbox_id.is_none()) {
        return Some("unresolved allocation attempts require reconciliation");
    }
    if !d.spec.routes.is_empty() {
        return Some("record-only removal requires a route-less deployment");
    }
    if d.desired_replicas() != 0 {
        return Some("record-only removal requires zero desired replicas");
    }
    if !d.backends().is_empty() {
        return Some("record-only removal requires zero live backends");
    }
    if !d.pending().is_empty() {
        return Some("record-only removal requires zero pending or provisioning VMs");
    }
    if !state.suspended.is_empty() {
        return Some("record-only removal requires zero suspended VMs");
    }
    if !state.adopted.is_empty() {
        return Some("release adopted VMs before record-only removal");
    }
    if crate::rollout::reserved(d) || (!archive_history && (state.active_prefix.is_some() || !state.rollouts.is_empty())) {
        return Some("record-only removal requires no retained rollout generations");
    }
    if archive_history && state.rollouts.iter().any(|op| match op.status.as_str() {
        "succeeded" => !op.readiness_verified || !op.previous_stopped,
        "failed" => !op.failure_settled,
        _ => true,
    }) {
        return Some("only settled terminal rollout history can be archived");
    }
    if d.spec.vm.as_ref().is_some_and(|vm| vm.workspace.is_some()) || workspace_state {
        return Some("record-only removal requires no workspace configuration or retained workspace state");
    }
    if d.spec.build.is_some() || d.spec.artifact.is_some() || d.spec.update.is_some()
        || d.spec.vm.as_ref().is_some_and(|vm| vm.workspace_archive.is_some()
            || vm.mounts.iter().any(|mount| !archive_history || !mount.read_only))
    {
        return Some("record-only removal requires no build, artifact, host-update or mount job configuration");
    }
    if d.spec.discovery.is_some()
        || !state.upstream_drains.is_empty()
        || state.discovery_version.is_some()
        || state.discovery_source_url.is_some()
        || state.route_handoff.is_some()
    {
        return Some("record-only removal requires no retained service state");
    }
    None
}

// Inside the auth layer, but also present on intentionally ungated CRUD.
// Shells own a read lease through WebSocket EOF in their handler instead.
async fn retirement_admission(State(state):State<AdminState>,req:Request,next:Next)->Response {
    let matched=req.extensions().get::<MatchedPath>().map(|m|m.as_str());
    if matched.and_then(|m| deployment_of(m, req.uri().path()))
        .and_then(|id| state.registry.get(id))
        .is_some_and(|d| state.registry.company_deletions.blocks(&d.spec)) {
        return err(StatusCode::GONE,"company resources are unavailable pending permanent deletion").into_response();
    }
    let mutation=matched.is_some_and(|m|m=="/deployments" || m.starts_with("/deployments/:id"))
        && matched!=Some("/deployments/:id/retirement")
        && !matches!(*req.method(),axum::http::Method::GET|axum::http::Method::HEAD);
    let _lease=if mutation {Some(state.registry.retirement_gate.read().await)} else {None};
    if mutation && matched.and_then(|m|deployment_of(m,req.uri().path()))
        .is_some_and(|id|state.registry.retirement_frozen(id)) {
        return err(StatusCode::CONFLICT,"deployment permanently frozen for retirement").into_response();
    }
    next.run(req).await
}

async fn retirement_status(State(state):State<AdminState>, axum::Extension(caller):axum::Extension<Caller>,Path(id):Path<String>) -> Response {
    let Some(d)=state.registry.get(&id) else {return StatusCode::NOT_FOUND.into_response()};
    if !recovery_authorized(&caller,&d.spec) {return forbidden("authenticated namespace admin required");}
    Json(serde_json::json!({"deployment":id,"revision":d.state().rollout_revision,
        "spec_sha256":crate::rollout::fingerprint(&d.spec),"retirement":d.state().retirement})).into_response()
}

async fn retire_deployment(State(state):State<AdminState>,axum::Extension(caller):axum::Extension<Caller>,Path(id):Path<String>,
    Json(request):Json<crate::retirement::Request>) -> Response {
    let Some(d)=state.registry.get(&id) else {return StatusCode::NOT_FOUND.into_response()};
    if !recovery_authorized(&caller,&d.spec) {return forbidden("authenticated namespace admin required");}
    if !d.state().adopted.is_empty() {
        return err(StatusCode::CONFLICT,"retirement destroys the pool, and an adopted VM is never destroyed; release the adoptions first").into_response();
    }
    let _retirement=state.registry.retirement_gate.write().await;
    let _rollout=state.autoscaler.rollout_guard().await;
    let _change=state.registry.change_guard().await;
    let _creates=state.autoscaler.workspace_recovery_guard().await;
    let _workspace=state.autoscaler.workspaces().lifecycle_guard().await;
    let Some(d)=state.registry.get(&id) else {return StatusCode::NOT_FOUND.into_response()};
    if !recovery_authorized(&caller,&d.spec) {return forbidden("authenticated namespace admin required");}
    if let Err(error)=crate::retirement::freeze(&state.registry,&d,request) {
        return err(StatusCode::CONFLICT,error).into_response();
    }
    // History may represent an interrupted worker, not proof of no effects.
    // No historical failure is silently converted to completed retirement.
    let blocker=(!state.jobs.records(Some(&id)).is_empty())
        .then(||"job history requires explicit effect reconciliation".to_string())
        .or_else(|| (d.spec.update.is_some() || std::env::var_os("APP_LB_HOST_UPDATE_CONFIG").is_some()
            && crate::host_update::configured().map_or(true,|(_,c)|c.deployment==id))
            .then(||"host update helper requires explicit effect reconciliation".into()))
        .or_else(||state.autoscaler.workspaces().retirement_blocker(&id));
    match crate::retirement::advance(&state.registry,&d,state.autoscaler.vms(),blocker).await {
        Ok(op)=>(if op.state=="retired" {StatusCode::OK} else {StatusCode::ACCEPTED},Json(op)).into_response(),
        Err(error)=>{tracing::warn!(deployment=%id,%error,"retirement remains frozen");
            (StatusCode::ACCEPTED,Json(serde_json::json!({"retirement":d.state().retirement,"pending":true}))).into_response()}
    }
}

async fn deregister_record(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    remove_deployment_record(state, id, headers, false).await
}

async fn deregister_retired_record(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    if caller.as_ref().is_none_or(|caller| !fleet_handoff_authorized(&caller.0)) {
        return forbidden("authenticated fleet admin required");
    }
    remove_deployment_record(state, id, headers, true).await
}

async fn remove_deployment_record(
    state: AdminState,
    id: String,
    headers: axum::http::HeaderMap,
    archive_history: bool,
) -> Response {
    // Match rollout cutover's lock order and wait out adoption/promotion and
    // orphan sweeps, not just allocations. A separate endpoint makes an old
    // server reject this request instead of ignoring a query flag and tearing down.
    let _reconcile = state.autoscaler.rollout_guard().await;
    let _change = state.registry.change_guard().await;
    {
        let expected_etag = match if_match(&headers) {
            Ok(value) => value.map(str::to_owned),
            Err(response) => return response,
        };
        let Some(expected_etag) = expected_etag.as_deref() else {
            return err(StatusCode::PRECONDITION_REQUIRED, "record-only removal requires If-Match from GET /deployments/:id").into_response();
        };
        // This waits for create/boot completion while the registry writer is
        // held. A completing boot must publish its pending/backend state before
        // releasing the permit; no later boot can pass its is_live check after
        // the record is removed.
        let _allocations = state.autoscaler.workspace_recovery_guard().await;
        let _workspace_lifecycle = state.autoscaler.workspaces().lifecycle_guard().await;
        let Some(d) = state.registry.get(&id) else {
            return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
        };
        if let Err(status) = check_etag_precondition(Some(expected_etag), &d.spec) {
            let message = if status == StatusCode::PRECONDITION_FAILED {
                "If-Match does not match the current deployment spec"
            } else {
                "failed to serialize deployment ETag"
            };
            return err(status, message).into_response();
        }
        if let Some(message) = record_removal_refusal(
            &d,
            state.autoscaler.workspaces().has_retained_state(&id),
            archive_history,
        ) {
            return err(StatusCode::CONFLICT, message).into_response();
        }
        if !state.jobs.records(Some(&id)).is_empty() {
            return err(StatusCode::CONFLICT, "job history still references this deployment").into_response();
        }
        if std::env::var_os("APP_LB_HOST_UPDATE_CONFIG").is_some() {
            match crate::host_update::configured() {
                Ok((_, config)) if config.deployment != id => {}
                Ok(_) => return err(StatusCode::CONFLICT, "host update mapping still references this deployment").into_response(),
                Err(_) => return err(StatusCode::SERVICE_UNAVAILABLE, "host update mapping could not be verified").into_response(),
            }
        }
        match state.autoscaler.has_owned_resources(&id).await {
            Ok(false) => {}
            Ok(true) => return err(StatusCode::CONFLICT, "runtime still reports resources owned by this deployment").into_response(),
            Err(error) => {
                tracing::warn!(deployment = %id, %error, "record-only inventory unavailable");
                return err(StatusCode::SERVICE_UNAVAILABLE, "complete runtime inventory is required for record-only removal").into_response();
            }
        }
        let Some(disks) = state.disks.as_ref() else {
            return err(StatusCode::SERVICE_UNAVAILABLE, "disk inventory is required for record-only removal").into_response();
        };
        let inventory = disks.inventory().await;
        if !inventory.complete {
            return err(StatusCode::SERVICE_UNAVAILABLE, "complete disk inventory is required for record-only removal").into_response();
        }
        let saved = d.state();
        let historical_ids: std::collections::HashSet<&String> = crate::rollout::protected_ids(&saved)
            .chain(saved.create_attempts.iter().filter_map(|attempt| attempt.sandbox_id.as_ref())).collect();
        if inventory.disks.iter().any(|disk| disk.deployment.as_deref() == Some(id.as_str())
            || historical_ids.contains(&disk.sandbox_id)) {
            return err(StatusCode::CONFLICT, "retained disks still reference this deployment").into_response();
        }
        if archive_history {
            // Names may have changed outside this controller. Check historical
            // IDs as well as ownership, including stopped runtimes with no disks.
            let vms = state.autoscaler.vms();
            match (vms.list().await, vms.list_inactive().await) {
                (Ok(active), Ok(inactive)) => {
                    if active.iter().chain(inactive.iter()).any(|vm| historical_ids.contains(&vm.id)) {
                        return err(StatusCode::CONFLICT, "runtime still references a historical sandbox ID").into_response();
                    }
                }
                _ => return err(StatusCode::SERVICE_UNAVAILABLE, "historical runtime inventory unavailable").into_response(),
            }
            if let Err(error) = state.registry.archive_and_remove(&d) {
                tracing::error!(deployment = %id, %error, "failed to archive retired deployment");
                return err(StatusCode::INTERNAL_SERVER_ERROR, "deployment archival/removal did not complete; registration retained").into_response();
            }
        } else {
            // Unlink first. A failure leaves the live registry untouched.
            // This path deliberately never invokes teardown.
            if let Err(error) = state.registry.forget(&id) {
                tracing::error!(deployment = %id, %error, "failed record-only deregistration");
                return err(StatusCode::INTERNAL_SERVER_ERROR, format!("deployment record was not removed: {error}")).into_response();
            }
            state.registry.remove(&id).expect("deployment remained under registry mutation gate");
        }
        state.metrics.retire(&id);
        tracing::info!(deployment = %id, "removed empty deployment record only");
        state.feed.announce(
            &d.spec,
            crate::feed::FeedEventKind::Removed,
            "the empty deployment record was removed without resource cleanup".to_string(),
            now_secs(),
        );
        return StatusCode::NO_CONTENT.into_response();
    }
}

/// `DELETE /deployments/:id[?release=true]`.
#[derive(Deserialize, Default)]
struct DeregisterParams {
    /// Release the deployment's adopted VMs — hand them back untouched — and
    /// deregister. Without it, a deployment holding adoptions is refused.
    #[serde(default)]
    release: bool,
}

async fn deregister(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    params: Option<Query<DeregisterParams>>,
) -> impl IntoResponse {
    if let Some(d) = state.registry.get(&id).filter(|d|
        d.state().create_attempts.iter().any(|a| a.allocation.is_some())) {
        // Preserve receipts through the existing fail-closed archival path.
        // Recheck this exact spec under its lifecycle/registry locks; a
        // concurrent replacement must not silently change the deletion target.
        let etag = match deployment_etag(&d.spec) {
            Ok(etag) => etag,
            Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "failed to serialize deployment ETag").into_response(),
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::IF_MATCH, etag.parse().expect("deployment ETag is an ASCII digest"));
        return remove_deployment_record(state, id, headers, true).await;
    }
    let release = params.is_some_and(|Query(p)| p.release);
    let change = state.registry.change_guard().await;
    if !release && state.registry.get(&id).is_some_and(|d| !d.state().adopted.is_empty()) {
        return err(
            StatusCode::CONFLICT,
            "the deployment holds adopted VMs; release them (DELETE /deployments/:id/adoptions/:sandbox_id), \
             or deregister with ?release=true to hand them all back untouched",
        )
        .into_response();
    }
    if state.registry.get(&id).is_some_and(|d| d.state().create_attempts.iter().any(|a| a.allocation.is_some())) {
        return err(StatusCode::CONFLICT, "correlated allocation receipts must be retained").into_response();
    }
    if state.registry.get(&id).is_some_and(|d| crate::rollout::reserved(&d) || !d.state().rollouts.is_empty()) {
        return err(StatusCode::CONFLICT, "rollout generations must be explicitly reconciled before deregistration").into_response();
    }
    if state.autoscaler.workspaces().has_recovery(&id) {
        return err(StatusCode::CONFLICT, "workspace recovery history and retained source must be preserved").into_response();
    }
    let Some(d) = state.registry.remove(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if let Err(e) = state.registry.forget(&id) {
        tracing::error!(deployment = %id, error = %e, "failed to drop persisted state");
    }
    drop(change);
    // Removed from routing first, so the teardown can't race new requests in.
    // Drain-aware: in-flight requests finish before their VM is stopped.
    // Adopted VMs are skipped by the teardown and handed back untouched.
    state.autoscaler.teardown_draining(&d).await;
    // Released: nothing on the daemon is touched, and the next tick's protected
    // set no longer names them.
    for adoption in &d.state().adopted {
        state.autoscaler.vms().unprotect(&adoption.sandbox_id);
        tracing::info!(deployment = %id, sandbox = %adoption.sandbox_id, "released adopted VM as its deployment goes away");
    }
    // Its counters fold into the global rollup and its entry goes; a fleet whose
    // ids churn would otherwise accumulate one per sandbox that ever existed.
    state.metrics.retire(&id);
    tracing::info!(deployment = %id, "deregistered");
    state.feed.announce(
        &d.spec,
        crate::feed::FeedEventKind::Removed,
        "the deployment was deregistered and its routes released".to_string(),
        now_secs(),
    );
    StatusCode::NO_CONTENT.into_response()
}

/// `?force=true` kills the VM now (dropping in-flight); otherwise it is drained.
#[derive(Deserialize)]
struct EvictParams {
    #[serde(default)]
    force: bool,
}

#[derive(Serialize)]
struct EvictResponse {
    sandbox_id: String,
    /// `"killed"` (gone now) or `"draining"` (will be reaped once idle).
    outcome: &'static str,
}

/// Evict a single VM from a deployment's pool.
///
/// `DELETE /deployments/:id/vms/:sandbox_id[?force=true]`. The autoscaler boots
/// a replacement on its next tick if the scaling policy still wants the
/// capacity, so this is "recycle this instance", not "shrink the deployment".
async fn evict_vm(
    State(state): State<AdminState>,
    Path((id, sandbox_id)): Path<(String, String)>,
    Query(params): Query<EvictParams>,
) -> impl IntoResponse {
    let _change = state.registry.change_guard().await;
    let Some(d) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if crate::rollout::reserved(&d) {
        return err(StatusCode::CONFLICT, "candidate rollout reserves this deployment").into_response();
    }

    // Eviction recycles a VM and lets the autoscaler boot a replacement, which
    // only means something for a managed deployment. A static one's upstreams are
    // addresses and a site has no backends at all.
    if !d.spec.is_managed() {
        return err(
            StatusCode::BAD_REQUEST,
            format!("deployment {id:?} has no VMs to evict — edit the spec instead"),
        )
        .into_response();
    }

    match state.autoscaler.evict(&d, &sandbox_id, params.force).await {
        EvictOutcome::Killed => {
            (StatusCode::OK, Json(EvictResponse { sandbox_id, outcome: "killed" })).into_response()
        }
        // 202: the drain is underway but the VM is not gone yet.
        EvictOutcome::Draining => (
            StatusCode::ACCEPTED,
            Json(EvictResponse { sandbox_id, outcome: "draining" }),
        )
            .into_response(),
        EvictOutcome::NotFound => err(
            StatusCode::NOT_FOUND,
            format!("no VM {sandbox_id:?} in deployment {id:?}"),
        )
        .into_response(),
        EvictOutcome::Adopted => err(
            StatusCode::CONFLICT,
            format!("VM {sandbox_id:?} is adopted; app-lb never destroys an adopted VM (release it instead)"),
        )
        .into_response(),
        EvictOutcome::KillFailed(e) => {
            err(StatusCode::BAD_GATEWAY, format!("failed to evict VM: {e}")).into_response()
        }
    }
}

// --- exec and shell -------------------------------------------------------
//
// The two ways into a VM that are not HTTP. Both matter most for a deployment
// with no routes at all — an agent sandbox — where they are the *only* ways in.
//
// Both go through app-lb rather than handing the caller a daemon address,
// because three things have to happen that only app-lb can do: resolve a
// deployment id to whichever sandbox is currently serving it, apply the admin
// gate, and wake a VM that has been scaled to zero or suspended.

/// How long a command may run before the daemon gives up on it, when the caller
/// names no timeout. Long enough for a build step, short enough that a hung
/// command does not hold an admin connection for the rest of the day.
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;

/// Ceiling on a caller-supplied exec timeout.
const MAX_EXEC_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, Deserialize)]
struct ExecRequest {
    /// Run through `sh -c` in the guest.
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    /// Boot or resume a VM if none is running. On by default: a sandbox that
    /// scaled to zero should still answer `exec`. `false` asks for a `409`
    /// instead, for callers that want to know rather than wait.
    #[serde(default = "default_true")]
    wake: bool,
    /// Run in *this* VM of the deployment rather than whichever the pool
    /// offers. See [`hold_this_vm`].
    #[serde(default)]
    sandbox_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
struct ExecResponse {
    /// Which VM ran it. Worth returning even for a single-VM sandbox: after a
    /// resume or a rebuild it is a different sandbox than last time.
    sandbox_id: String,
    exit_code: i32,
    stdout: String,
    stderr: String,
    /// stdout and stderr interleaved in the order the guest wrote them, as the
    /// daemon captured it. The only faithful rendering of a command whose
    /// output interleaves.
    output: String,
}

#[derive(Debug, Default, Deserialize)]
struct ShellQuery {
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default = "default_true")]
    wake: bool,
    /// Open the shell in *this* VM of the deployment. See [`hold_this_vm`].
    #[serde(default)]
    sandbox_id: Option<String>,
}

/// The VM an `exec` or `shell` session runs in.
///
/// Two cases, because the pool cannot offer the second one. A ready backend
/// comes with a [`BackendSlot`](crate::deployment::BackendSlot) that holds an
/// in-flight slot for the life of the session, which is what stops the
/// autoscaler scaling the VM away underneath it. A *booting* VM has no slot to
/// take — it is not in the pool — and needs none: nothing scales away a VM that
/// was never promoted. What can still kill it is `boot_timeout_secs`, and that
/// is the autoscaler's call, not something a session should be able to veto.
enum VmTarget {
    Ready(crate::deployment::BackendSlot),
    /// A VM the daemon reports `Running` that has not passed its health check.
    Booting(BootingHold),
}

impl VmTarget {
    fn sandbox_id(&self) -> &str {
        match self {
            Self::Ready(slot) => slot.sandbox_id(),
            Self::Booting(hold) => &hold.sandbox_id,
        }
    }
}

/// What a command running in a still-booting VM holds instead of a slot.
///
/// A pending VM has no backend to take a slot on, so the command counts as a
/// waiter: demand that keeps the pool from scaling to zero while it runs, even
/// if the VM is promoted meanwhile. When it ends, the VM's activity clock is
/// reset as a released slot would reset it, so the idle window starts then.
struct BootingHold {
    sandbox_id: String,
    deployment: std::sync::Arc<crate::deployment::Deployment>,
    _waiter: crate::deployment::WaiterGuard,
}

impl BootingHold {
    fn new(d: &std::sync::Arc<crate::deployment::Deployment>, sandbox_id: String) -> Self {
        Self {
            sandbox_id,
            deployment: d.clone(),
            _waiter: d.track_waiter(),
        }
    }
}

impl Drop for BootingHold {
    fn drop(&mut self) {
        if let Some(b) = self
            .deployment
            .backends()
            .iter()
            .find(|b| b.sandbox_id == self.sandbox_id)
        {
            b.touch();
        }
    }
}

/// Resolve a deployment to a VM that can run something, waking one if asked.
///
/// The waiting half is the request manager's cold-start path
/// (`request_control::wait_for_capacity`)
/// reused verbatim, so an `exec` against a sleeping sandbox nudges the
/// autoscaler and waits exactly as a request would — including the autoscaler's
/// preference for resuming a suspended VM over booting a fresh one.
///
/// **A booting VM counts.** A guest that is up but whose server never answers
/// the health check is never promoted, so the pool cannot hand it over — and it
/// is the single case where getting inside the VM matters most. Resolving only
/// against ready backends meant `exec` sat out `cold_start_timeout_secs` and
/// answered 503 on exactly the deployment somebody was trying to debug, while
/// the VM they wanted sat there `Running` with a `guest_ip`. So a still-booting
/// VM is used when the pool has nothing, and it is tried *before* waking one:
/// a VM that already exists is the one to look at, and booting another would
/// add a sandbox — and its disks — to a deployment that is already churning.
async fn hold_a_vm(
    state: &AdminState,
    id: &str,
    wake: bool,
    sandbox_id: Option<&str>,
) -> Result<VmTarget, Response> {
    let Some(d) = state.registry.get(id) else {
        return Err(err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response());
    };
    if !d.spec.is_managed() {
        let why = if d.spec.is_site() {
            "a site is files on disk"
        } else {
            "its upstreams are addresses, not VMs"
        };
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("deployment {id:?} has no VM to run a command in — {why}"),
        )
        .into_response());
    }

    if let Some(want) = sandbox_id {
        return hold_this_vm(&d, id, want);
    }
    // A ceiling of zero is a stopped deployment: nothing can wake it, so say so
    // now rather than after waiting out the cold-start timeout.
    if d.spec.scaling.max_replicas == 0 && d.backends().is_empty() {
        return Err(err(
            StatusCode::CONFLICT,
            format!("deployment {id:?} is stopped; POST /deployments/{id}/start first"),
        )
        .into_response());
    }

    if let Some(slot) = d.select(&[]).and_then(|backend| backend.try_hold()) {
        return Ok(VmTarget::Ready(slot));
    }
    if let Some(sandbox_id) = booting_vm(&d) {
        tracing::info!(
            deployment = %id,
            sandbox = %sandbox_id,
            "no VM has passed its health check; running in one that is still booting",
        );
        return Ok(VmTarget::Booting(BootingHold::new(&d, sandbox_id)));
    }
    if !wake {
        return Err(err(
            StatusCode::CONFLICT,
            format!("deployment {id:?} has no running VM (pass wake=true to start one)"),
        )
        .into_response());
    }
    match crate::request_control::wait_for_capacity(&d, &[], &state.metrics, &state.feed).await {
        Some(b) => match b.try_hold() {
            Some(slot) => Ok(VmTarget::Ready(slot)),
            None => Err(err(
                StatusCode::CONFLICT,
                format!("deployment {id:?} stopped accepting work while the VM was selected"),
            )
            .into_response()),
        },
        // The wait itself is what created a VM, so ask again before giving up:
        // a boot that got as far as `Running` and stalled on the health check is
        // still something to run a command in, and answering 503 here would send
        // the caller away from the VM their own request had just started.
        None => match booting_vm(&d) {
            Some(sandbox_id) => Ok(VmTarget::Booting(BootingHold::new(&d, sandbox_id))),
            None => Err(err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "deployment {id:?} has no VM and none became available within \
                     cold_start_timeout_secs"
                ),
            )
            .into_response()),
        },
    }
}

/// The one VM the caller named, or the reason it cannot be used.
///
/// Naming a VM is for looking at *that* VM — the row on the dashboard that has
/// gone red, the sandbox a log line came from — so nothing here falls back to
/// a sibling, and nothing wakes anything: a VM that is not in the deployment
/// is a `404`, not a cold start. A ready backend is held the same way the
/// pool's pick would be; a booting one is used as [`booting_vm`] would use it;
/// one the daemon has not started yet has no guest to talk to and is a `409`,
/// as is a backend that is draining and refuses the hold.
fn hold_this_vm(
    d: &std::sync::Arc<crate::deployment::Deployment>,
    id: &str,
    want: &str,
) -> Result<VmTarget, Response> {
    if let Some(backend) = d.backends().iter().find(|b| b.sandbox_id == want) {
        return backend.try_hold().map(VmTarget::Ready).ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                format!("VM {want:?} in deployment {id:?} is not accepting work"),
            )
            .into_response()
        });
    }
    match d.pending().iter().find(|p| p.sandbox_id == want) {
        Some(p) if p.status == Some(heyo_sdk::SandboxStatus::Running) => {
            Ok(VmTarget::Booting(BootingHold::new(d, want.to_string())))
        }
        Some(_) => Err(err(
            StatusCode::CONFLICT,
            format!("VM {want:?} in deployment {id:?} has not started yet"),
        )
        .into_response()),
        None => Err(err(
            StatusCode::NOT_FOUND,
            format!("no VM {want:?} in deployment {id:?}"),
        )
        .into_response()),
    }
}

/// The oldest pending VM the daemon reports `Running`, if there is one.
///
/// Oldest first: with a pool of stalled boots, the one that has been up longest
/// is the one whose logs cover the most, and picking it keeps repeated `exec`s
/// landing on the same guest instead of scattering across a churning pool.
///
/// `Running` and not merely pending, because a VM the daemon has not started
/// yet has no guest to talk to — the daemon would refuse the exec, and doing so
/// slowly. This is the same distinction `promote_pending` draws, minus the
/// health probe that is the whole reason the caller is here.
fn booting_vm(d: &std::sync::Arc<crate::deployment::Deployment>) -> Option<String> {
    d.pending()
        .iter()
        .filter(|p| p.status == Some(heyo_sdk::SandboxStatus::Running))
        .min_by_key(|p| p.created_at)
        .map(|p| p.sandbox_id.clone())
}

// --- operations: background commands --------------------------------------

#[derive(Debug, Deserialize)]
struct StartOperation {
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    max_runtime_secs: Option<u64>,
    #[serde(default = "default_true")]
    wake: bool,
    #[serde(default)]
    sandbox_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct OperationQuery {
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
    /// Page the last `max_bytes` instead of from `offset`.
    #[serde(default)]
    tail: bool,
    /// `DELETE` only: forget a finished operation and remove its directory.
    #[serde(default)]
    purge: bool,
}

#[derive(Serialize)]
struct OperationView {
    #[serde(flatten)]
    operation: crate::operations::Operation,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<crate::operations::OutputPage>,
    /// The guest could not be asked just now (its console was busy, or the VM
    /// is waking); this is the last known record.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stale: bool,
}

fn operations_of(state: &AdminState) -> Result<Arc<crate::operations::Operations>, Response> {
    state.operations.clone().ok_or_else(|| {
        err(
            StatusCode::NOT_IMPLEMENTED,
            "background operations are not enabled on this app-lb",
        )
        .into_response()
    })
}

/// `POST /deployments/:id/operations` — start a command detached in the
/// deployment's VM and return at once.
async fn start_operation(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(req): Json<StartOperation>,
) -> impl IntoResponse {
    let ops = match operations_of(&state) {
        Ok(ops) => ops,
        Err(r) => return r,
    };
    if req.command.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "command must not be empty").into_response();
    }
    if let Some(cwd) = &req.cwd
        && let Err(e) = crate::guest_files::valid_path(cwd)
    {
        return err(StatusCode::BAD_REQUEST, format!("cwd: {e}")).into_response();
    }
    let max_runtime = req
        .max_runtime_secs
        .unwrap_or(crate::operations::DEFAULT_MAX_RUNTIME_SECS);
    if max_runtime == 0 || max_runtime > crate::operations::MAX_RUNTIME_SECS {
        return err(
            StatusCode::BAD_REQUEST,
            format!(
                "max_runtime_secs must be 1..={}",
                crate::operations::MAX_RUNTIME_SECS
            ),
        )
        .into_response();
    }
    if ops.running(&id) >= crate::operations::MAX_RUNNING_PER_DEPLOYMENT {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "deployment {id:?} already runs {} operations; wait for one or cancel it",
                crate::operations::MAX_RUNNING_PER_DEPLOYMENT
            ),
        )
        .into_response();
    }
    let target = match hold_a_vm(&state, &id, req.wake, req.sandbox_id.as_deref()).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let Some(d) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    let sandbox_id = target.sandbox_id().to_string();
    let op_id = crate::operations::new_id();
    let script = crate::operations::start_script(&op_id, &req.command, req.cwd.as_deref());
    let options = heyo_sdk::CommandRunOptions {
        cwd: None,
        env: req.env.clone(),
        timeout: Some(std::time::Duration::from_secs(20)),
    };
    let out = match ops.vms().exec(&sandbox_id, &script, options).await {
        Ok(out) => out,
        Err(e) => {
            return err(
                StatusCode::BAD_GATEWAY,
                format!("could not start the operation in {sandbox_id}: {e}"),
            )
            .into_response();
        }
    };
    let (dir, boot) = match crate::operations::parse_start(&out.stdout) {
        Ok(started) => started,
        Err(e) => return err(StatusCode::BAD_GATEWAY, e).into_response(),
    };
    let mut env_keys: Vec<String> = req.env.iter().flat_map(|e| e.keys().cloned()).collect();
    env_keys.sort();
    let op = crate::operations::record(
        op_id,
        &id,
        &sandbox_id,
        boot,
        dir,
        &req.command,
        req.cwd.clone(),
        env_keys,
        max_runtime,
    );
    ops.insert(op.clone(), &d);
    drop(target);
    tracing::info!(deployment = %id, sandbox = %sandbox_id, op = %op.id, "operation started");
    (
        StatusCode::CREATED,
        Json(OperationView {
            operation: op,
            output: None,
            stale: false,
        }),
    )
        .into_response()
}

/// `GET /deployments/:id/operations` — this deployment's operations, newest
/// first, without output.
async fn list_operations(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match operations_of(&state) {
        Ok(ops) => Json(serde_json::json!({ "operations": ops.list(&id) })).into_response(),
        Err(r) => r,
    }
}

/// `GET /deployments/:id/operations/:op` — the record, fresh from the guest,
/// and a page of output.
async fn get_operation(
    State(state): State<AdminState>,
    Path((id, op_id)): Path<(String, String)>,
    Query(q): Query<OperationQuery>,
) -> impl IntoResponse {
    let ops = match operations_of(&state) {
        Ok(ops) => ops,
        Err(r) => return r,
    };
    let Some(op) = ops.get(&id, &op_id) else {
        return err(
            StatusCode::NOT_FOUND,
            format!("no operation {op_id:?} in deployment {id:?}"),
        )
        .into_response();
    };
    let max = q
        .max_bytes
        .unwrap_or(crate::operations::DEFAULT_PAGE_BYTES)
        .min(crate::operations::MAX_PAGE_BYTES);
    // A tail is measured in the guest when it is read, not from the last
    // known size, which lags whatever was written since.
    let from = if q.tail {
        None
    } else {
        Some(q.offset.unwrap_or(0))
    };
    let (operation, output, stale) = ops.read(&op, from, max).await;
    Json(OperationView {
        operation,
        output,
        stale,
    })
    .into_response()
}

/// `DELETE /deployments/:id/operations/:op` — cancel it, or with `purge`
/// forget a finished one and remove its directory.
async fn cancel_operation(
    State(state): State<AdminState>,
    Path((id, op_id)): Path<(String, String)>,
    Query(q): Query<OperationQuery>,
) -> impl IntoResponse {
    let ops = match operations_of(&state) {
        Ok(ops) => ops,
        Err(r) => return r,
    };
    let Some(op) = ops.get(&id, &op_id) else {
        return err(
            StatusCode::NOT_FOUND,
            format!("no operation {op_id:?} in deployment {id:?}"),
        )
        .into_response();
    };
    if q.purge {
        return match ops.purge(&op).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => err(StatusCode::CONFLICT, e).into_response(),
        };
    }
    match ops.cancel(&op).await {
        Ok(operation) => {
            let status = if operation.state.finished() {
                StatusCode::OK
            } else {
                StatusCode::ACCEPTED
            };
            (
                status,
                Json(OperationView {
                    operation,
                    output: None,
                    stale: false,
                }),
            )
                .into_response()
        }
        Err(e) => err(
            StatusCode::BAD_GATEWAY,
            format!("could not signal the operation: {e}"),
        )
        .into_response(),
    }
}

// --- files in a running guest ---------------------------------------------

#[derive(Debug, Deserialize)]
struct FileQuery {
    path: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    length: Option<u64>,
    /// `PUT` only: append instead of replacing.
    #[serde(default)]
    append: bool,
    #[serde(default)]
    sandbox_id: Option<String>,
    #[serde(default = "default_true")]
    wake: bool,
}

#[derive(Serialize)]
struct FileRead {
    sandbox_id: String,
    path: String,
    size: u64,
    offset: u64,
    bytes: u64,
    /// Where the next read starts, or absent at the end of the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<u64>,
    #[serde(flatten)]
    content: FileContent,
}

#[derive(Serialize)]
struct FileContent {
    /// `utf-8` or `base64`.
    encoding: &'static str,
    content: String,
}

#[derive(Serialize)]
struct FileWritten {
    sandbox_id: String,
    path: String,
    wrote: usize,
    size: u64,
}

/// `GET /deployments/:id/files?path=` — a byte range of a file in the guest.
async fn read_guest_file(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
) -> impl IntoResponse {
    if let Err(e) = crate::guest_files::valid_path(&q.path) {
        return err(StatusCode::BAD_REQUEST, e).into_response();
    }
    let target = match hold_a_vm(&state, &id, q.wake, q.sandbox_id.as_deref()).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let sandbox_id = target.sandbox_id().to_string();
    let offset = q.offset.unwrap_or(0);
    let length = q
        .length
        .unwrap_or(crate::guest_files::DEFAULT_READ_BYTES)
        .min(crate::guest_files::MAX_READ_BYTES);
    let script = crate::guest_files::read_script(&q.path, offset, length);
    let run = state.autoscaler.vms().exec(
        &sandbox_id,
        &script,
        heyo_sdk::CommandRunOptions {
            cwd: None,
            env: None,
            timeout: Some(std::time::Duration::from_secs(30)),
        },
    );
    let out = match run.await {
        Ok(out) => out,
        Err(e) => {
            return err(
                StatusCode::BAD_GATEWAY,
                format!("could not read {} in {sandbox_id}: {e}", q.path),
            )
            .into_response();
        }
    };
    drop(target);
    let (size, bytes) = match crate::guest_files::parse_read(&out.stdout) {
        Ok(read) => read,
        Err(e) if e == "no such file" => {
            return err(
                StatusCode::NOT_FOUND,
                format!("no file {} in {sandbox_id}", q.path),
            )
            .into_response();
        }
        Err(e) => return err(StatusCode::BAD_GATEWAY, e).into_response(),
    };
    let n = bytes.len() as u64;
    let next = offset + n;
    let content = match String::from_utf8(bytes) {
        Ok(text) => FileContent {
            encoding: "utf-8",
            content: text,
        },
        Err(e) => {
            use base64::Engine as _;
            FileContent {
                encoding: "base64",
                content: base64::engine::general_purpose::STANDARD.encode(e.into_bytes()),
            }
        }
    };
    Json(FileRead {
        sandbox_id,
        path: q.path,
        size,
        offset,
        bytes: n,
        next_offset: (next < size).then_some(next),
        content,
    })
    .into_response()
}

/// `PUT /deployments/:id/files?path=` — write the request body to a file in
/// the guest, replacing it or (`append`) adding to it.
async fn write_guest_file(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if let Err(e) = crate::guest_files::valid_path(&q.path) {
        return err(StatusCode::BAD_REQUEST, e).into_response();
    }
    if body.len() > crate::guest_files::MAX_WRITE_BYTES {
        return err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "{} bytes is more than one write carries ({}); use a transfer",
                body.len(),
                crate::guest_files::MAX_WRITE_BYTES
            ),
        )
        .into_response();
    }
    let target = match hold_a_vm(&state, &id, q.wake, q.sandbox_id.as_deref()).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let sandbox_id = target.sandbox_id().to_string();
    let mut size = None;
    for script in crate::guest_files::write_scripts(&q.path, &body, q.append) {
        let run = state.autoscaler.vms().exec(
            &sandbox_id,
            &script,
            heyo_sdk::CommandRunOptions {
                cwd: None,
                env: None,
                timeout: Some(std::time::Duration::from_secs(60)),
            },
        );
        match run.await {
            Ok(out) if out.exit_code == 0 => {
                size = crate::guest_files::parse_written(&out.stdout).or(size)
            }
            Ok(out) => {
                return err(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "writing {} failed (exit {}): {}",
                        q.path,
                        out.exit_code,
                        out.output.trim()
                    ),
                )
                .into_response();
            }
            Err(e) => {
                return err(
                    StatusCode::BAD_GATEWAY,
                    format!("could not write {} in {sandbox_id}: {e}", q.path),
                )
                .into_response();
            }
        }
    }
    drop(target);
    Json(FileWritten {
        sandbox_id,
        path: q.path,
        wrote: body.len(),
        size: size.unwrap_or(0),
    })
    .into_response()
}

// --- transfers: large files through one-time URLs ------------------------

fn transfers_of(state: &AdminState) -> Result<Arc<crate::transfers::Transfers>, Response> {
    state.transfers.clone().ok_or_else(|| {
        err(
            StatusCode::NOT_IMPLEMENTED,
            crate::transfers::TransferError::NotConfigured.to_string(),
        )
        .into_response()
    })
}

fn transfer_error(e: crate::transfers::TransferError) -> Response {
    use crate::transfers::TransferError as E;
    let status = match &e {
        E::NotConfigured => StatusCode::NOT_IMPLEMENTED,
        E::Invalid(_) => StatusCode::BAD_REQUEST,
        E::TooMany(_) => StatusCode::TOO_MANY_REQUESTS,
        E::NoSpace(_) => StatusCode::INSUFFICIENT_STORAGE,
        E::NotFound => StatusCode::NOT_FOUND,
        E::Conflict(_) => StatusCode::CONFLICT,
        E::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        E::Guest(_) => StatusCode::BAD_GATEWAY,
    };
    err(status, e.to_string()).into_response()
}

/// Most a create waits for an outbound push before answering `202`.
const MAX_TRANSFER_WAIT_SECS: u64 = 120;

/// `POST /deployments/:id/transfers` — an inbound transfer's upload URL, or
/// an outbound one collected from the guest with its download URL.
async fn create_transfer(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(req): Json<crate::transfers::NewTransfer>,
) -> impl IntoResponse {
    let transfers = match transfers_of(&state) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Some(d) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if !d.spec.is_managed() {
        return err(
            StatusCode::BAD_REQUEST,
            format!("deployment {id:?} has no VM to transfer files with"),
        )
        .into_response();
    }
    let (t, mut view) = match transfers.create(&d, &req) {
        Ok(created) => created,
        Err(e) => return transfer_error(e),
    };
    if req.direction == crate::transfers::Direction::In {
        return (StatusCode::CREATED, Json(view)).into_response();
    }
    // Out: collect in the background and wait a while for it.
    let tid = t.id.clone();
    let collector = {
        let transfers = transfers.clone();
        let tid = tid.clone();
        tokio::spawn(async move { transfers.collect(&tid).await })
    };
    let wait =
        std::time::Duration::from_secs(req.wait_secs.unwrap_or(50).min(MAX_TRANSFER_WAIT_SECS));
    let url = view.download_url.take();
    match tokio::time::timeout(wait, collector).await {
        Ok(Ok(Ok(done))) => {
            let mut view = done.view();
            view.download_url = url;
            (StatusCode::OK, Json(view)).into_response()
        }
        Ok(Ok(Err(e))) => transfer_error(e),
        Ok(Err(e)) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("the collector failed: {e}"),
        )
        .into_response(),
        Err(_) => {
            let mut view = transfers.get(&id, &tid).map(|t| t.view()).unwrap_or(view);
            view.download_url = url;
            (StatusCode::ACCEPTED, Json(view)).into_response()
        }
    }
}

async fn list_transfers(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match transfers_of(&state) {
        Ok(t) => Json(serde_json::json!({ "transfers": t.list(&id) })).into_response(),
        Err(r) => r,
    }
}

async fn get_transfer(
    State(state): State<AdminState>,
    Path((id, tid)): Path<(String, String)>,
) -> impl IntoResponse {
    let transfers = match transfers_of(&state) {
        Ok(t) => t,
        Err(r) => return r,
    };
    match transfers.get(&id, &tid) {
        Some(t) => Json(t.view()).into_response(),
        None => transfer_error(crate::transfers::TransferError::NotFound),
    }
}

/// `POST /deployments/:id/transfers/:tid/apply` — (re)place an uploaded blob
/// in the guest.
async fn apply_transfer(
    State(state): State<AdminState>,
    Path((id, tid)): Path<(String, String)>,
) -> impl IntoResponse {
    let transfers = match transfers_of(&state) {
        Ok(t) => t,
        Err(r) => return r,
    };
    if transfers.get(&id, &tid).is_none() {
        return transfer_error(crate::transfers::TransferError::NotFound);
    }
    match transfers.apply(&tid).await {
        Ok(t) => Json(t.view()).into_response(),
        Err(e) => transfer_error(e),
    }
}

async fn delete_transfer(
    State(state): State<AdminState>,
    Path((id, tid)): Path<(String, String)>,
) -> impl IntoResponse {
    let transfers = match transfers_of(&state) {
        Ok(t) => t,
        Err(r) => return r,
    };
    if transfers.get(&id, &tid).is_none() {
        return transfer_error(crate::transfers::TransferError::NotFound);
    }
    transfers.discard(&tid);
    StatusCode::NO_CONTENT.into_response()
}

/// How long an upload with `apply_on_upload` waits for the guest before
/// answering with `applying`. Long enough for the slowest apply there is, a
/// console fallback of 8 MiB at tens of KB/s (about ten minutes), so the
/// caller's PUT normally ends with the file in place; `202` is for an apply
/// that is stuck. Nothing between the caller and app-lb times out an idle
/// response sooner.
const APPLY_ON_UPLOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(900);

/// `PUT /transfers/:token` — the caller's upload, or the guest's push. The
/// token is the credential; anything that is not a live one is a 404.
async fn transfer_put(
    State(state): State<AdminState>,
    Path(token): Path<String>,
    body: axum::body::Body,
) -> impl IntoResponse {
    use crate::transfers::Claim;
    let not_found = || err(StatusCode::NOT_FOUND, "no such transfer").into_response();
    let Some(transfers) = state.transfers.clone() else {
        return not_found();
    };
    let t = match transfers.claim(&token, true) {
        Some(Claim::Upload(t)) | Some(Claim::Push(t)) => t,
        _ => return not_found(),
    };
    let stored = match transfers.receive(&t, body).await {
        Ok(stored) => stored,
        Err(e) => return transfer_error(e),
    };
    if stored.direction == crate::transfers::Direction::In && stored.apply_on_upload {
        let applier = {
            let transfers = transfers.clone();
            let tid = stored.id.clone();
            tokio::spawn(async move { transfers.apply(&tid).await })
        };
        return match tokio::time::timeout(APPLY_ON_UPLOAD_WAIT, applier).await {
            Ok(Ok(Ok(applied))) => Json(applied.view()).into_response(),
            Ok(Ok(Err(e))) => transfer_error(e),
            Ok(Err(e)) => err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the apply failed: {e}"),
            )
            .into_response(),
            Err(_) => {
                let view = transfers
                    .get(&stored.deployment, &stored.id)
                    .map(|t| t.view())
                    .unwrap_or(stored.view());
                (StatusCode::ACCEPTED, Json(view)).into_response()
            }
        };
    }
    Json(stored.view()).into_response()
}

/// `GET /transfers/:token` — the guest's fetch, or the caller's download.
async fn transfer_get(
    State(state): State<AdminState>,
    Path(token): Path<String>,
) -> impl IntoResponse {
    use crate::transfers::Claim;
    let not_found = || err(StatusCode::NOT_FOUND, "no such transfer").into_response();
    let Some(transfers) = state.transfers.clone() else {
        return not_found();
    };
    let claim = match transfers.claim(&token, false) {
        Some(c @ (Claim::Fetch(_) | Claim::Download(_))) => c,
        _ => return not_found(),
    };
    match transfers.open_blob(&claim).await {
        Ok((file, len)) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (header::CONTENT_LENGTH, len.to_string()),
            ],
            axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(file)),
        )
            .into_response(),
        Err(_) => not_found(),
    }
}

/// `POST /deployments/:id/exec` — run one command in the deployment's VM.
async fn exec(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(req): Json<ExecRequest>,
) -> impl IntoResponse {
    if req.command.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "command must not be empty").into_response();
    }

    let slot = match hold_a_vm(&state, &id, req.wake, req.sandbox_id.as_deref()).await {
        Ok(slot) => slot,
        Err(response) => return response,
    };
    let sandbox_id = slot.sandbox_id().to_string();

    let timeout = std::time::Duration::from_secs(
        req.timeout_secs
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
            .clamp(1, MAX_EXEC_TIMEOUT_SECS),
    );
    let options = heyo_sdk::CommandRunOptions {
        cwd: req.cwd,
        env: req.env,
        timeout: Some(timeout),
    };

    tracing::info!(deployment = %id, sandbox = %sandbox_id, "exec");
    match state
        .autoscaler
        .vms()
        .exec(&sandbox_id, &req.command, options)
        .await
    {
        Ok(result) => Json(ExecResponse {
            sandbox_id,
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
            output: result.output,
        })
        .into_response(),
        // The command's own failure is a 200 with a non-zero `exit_code`; this
        // is app-lb failing to *run* it, which is a different thing entirely and
        // must not be mistaken for one.
        Err(e) => err(
            StatusCode::BAD_GATEWAY,
            format!("could not run the command in {sandbox_id}: {e}"),
        )
        .into_response(),
    }
}

/// `GET /deployments/:id/shell` — an interactive PTY, over a WebSocket.
///
/// `?sandbox_id=` picks a VM; without it the pool chooses, as for `exec`.
///
/// Wire protocol with the client, which is the daemon's own minus the parts the
/// SDK session already handles (sequence numbers and acks):
///
/// - client → server, binary `[0x01, ...stdin]`
/// - client → server, text `{"type":"resize","cols":N,"rows":N}`
/// - server → client, text `{"type":"ready","sandbox_id":"…"}` — sent once
/// - server → client, binary `[0x02, ...stdout]` (the PTY merges stderr in)
/// - server → client, text `{"type":"exit","code":N}` or
///   `{"type":"error","message":"…"}`
async fn shell(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<ShellQuery>,
    ws: axum::extract::WebSocketUpgrade,
) -> Response {
    // Everything that can fail with a status code has to fail *before* the
    // upgrade: once the socket is a WebSocket, a client sees a close frame with
    // no explanation instead of a 404.
    let retirement=state.registry.retirement_gate.clone().read_owned().await;
    if state.registry.retirement_frozen(&id) {
        return err(StatusCode::CONFLICT,"deployment permanently frozen for retirement").into_response();
    }
    let slot = match hold_a_vm(&state, &id, q.wake, q.sandbox_id.as_deref()).await {
        Ok(slot) => slot,
        Err(response) => return response,
    };
    let sandbox_id = slot.sandbox_id().to_string();

    let options = heyo_sdk::ShellOptions {
        cwd: q.cwd,
        env: None,
        cols: q.cols.unwrap_or(80),
        rows: q.rows.unwrap_or(24),
        ..Default::default()
    };
    let session = match state.autoscaler.vms().shell(&sandbox_id, options).await {
        Ok(s) => s,
        Err(e) => {
            return err(
                StatusCode::BAD_GATEWAY,
                format!("could not open a shell on {sandbox_id}: {e}"),
            )
            .into_response();
        }
    };

    tracing::info!(deployment = %id, sandbox = %sandbox_id, "shell session opened");
    ws.on_upgrade(move |socket| async move {
        let _retirement=retirement;
        // `slot` moves in here, so the VM is held for the life of the session
        // and released however it ends.
        pump_shell(socket, session, sandbox_id.clone(), slot).await;
        tracing::info!(deployment = %id, sandbox = %sandbox_id, "shell session closed");
    })
}

#[derive(Debug, Default, Deserialize)]
struct LogStreamQuery {
    /// Lines the daemon replays before following. Its store keeps 1000 per
    /// sandbox, which is also the default.
    #[serde(default)]
    backlog: Option<u32>,
}

/// The daemon keeps 1000 lines per sandbox; asking for more replays no more.
const LOG_STREAM_MAX_BACKLOG: u32 = 1000;

/// `GET /deployments/:id/vms/:sandbox_id/logs/stream` — the daemon's live log
/// stream for one of this deployment's VMs, relayed as a WebSocket: its JSON
/// text frames, unchanged.
///
/// This is how a collector reaches a VM on another fleet member. The fleet
/// layer forwards the call to the member that runs the VM (the sandbox is in
/// the path), whose app-lb answers from its own daemon. Doing it here, rather
/// than handing out each member's daemon address and key, keeps the daemons
/// unreachable from anywhere but their own host.
///
/// CRUD tier: a VM's stdout can hold anything the app prints, secrets
/// included, so it is at least as sensitive as the spec that boots it. It
/// never wakes a VM — a stopped one has nothing to print.
async fn vm_log_stream(
    State(state): State<AdminState>,
    Path((id, sandbox_id)): Path<(String, String)>,
    Query(q): Query<LogStreamQuery>,
    ws: axum::extract::WebSocketUpgrade,
) -> Response {
    // Every refusal happens before the upgrade, where it can still carry a
    // status and a reason.
    let Some(d) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    if !d.backends().iter().any(|b| b.sandbox_id == sandbox_id) {
        return err(
            StatusCode::NOT_FOUND,
            format!("no VM {sandbox_id:?} in deployment {id:?} on this host"),
        )
        .into_response();
    }
    let backlog = q.backlog.unwrap_or(LOG_STREAM_MAX_BACKLOG).min(LOG_STREAM_MAX_BACKLOG);
    let upstream = match state.autoscaler.vms().log_stream(&sandbox_id, backlog).await {
        Ok(stream) => stream,
        Err(e) => {
            return err(StatusCode::BAD_GATEWAY, format!("could not attach to {sandbox_id}'s logs: {e}"))
                .into_response();
        }
    };
    ws.on_upgrade(move |socket| relay_log_stream(socket, upstream))
}

/// Copy the daemon's frames to the client until either side ends. Nothing the
/// client sends is passed on: the stream is read-only.
async fn relay_log_stream(socket: axum::extract::ws::WebSocket, mut upstream: crate::vm::DaemonLogStream) {
    use axum::extract::ws::Message;
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Daemon;

    let (mut tx, mut rx) = socket.split();
    loop {
        tokio::select! {
            frame = upstream.next() => match frame {
                Some(Ok(Daemon::Text(text))) => {
                    if tx.send(Message::Text(text)).await.is_err() {
                        return;
                    }
                }
                // Pings are answered by tungstenite as the stream is read;
                // the protocol has no binary frames.
                Some(Ok(Daemon::Ping(_) | Daemon::Pong(_) | Daemon::Binary(_) | Daemon::Frame(_))) => {}
                Some(Ok(Daemon::Close(_)) | Err(_)) | None => break,
            },
            inbound = rx.next() => match inbound {
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => {}
            },
        }
    }
    let _ = tx.send(Message::Close(None)).await;
}

/// Copy between the client's WebSocket and the sandbox's PTY until either ends.
async fn pump_shell(
    socket: axum::extract::ws::WebSocket,
    session: heyo_sdk::ShellSession,
    sandbox_id: String,
    _target: VmTarget,
) {
    use axum::extract::ws::Message;
    use futures::{SinkExt, StreamExt};

    const STDIN: u8 = 0x01;
    const STDOUT: u8 = 0x02;

    let (mut tx, mut rx) = socket.split();
    if tx
        .send(Message::Text(
            serde_json::json!({ "type": "ready", "sandbox_id": sandbox_id }).to_string(),
        ))
        .await
        .is_err()
    {
        return; // client hung up during the handshake
    }

    let mut output = session.output();
    let mut events = session.events();
    loop {
        tokio::select! {
            // Guest → client.
            Some(chunk) = output.next() => {
                let mut frame = Vec::with_capacity(chunk.len() + 1);
                frame.push(STDOUT);
                frame.extend_from_slice(&chunk);
                if tx.send(Message::Binary(frame)).await.is_err() {
                    break;
                }
            }
            // Client → guest.
            msg = rx.next() => {
                match msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        // Anything not marked stdin is a client bug, not data to
                        // feed a shell — dropping it beats writing a stray frame
                        // header into somebody's terminal.
                        if bytes.first() == Some(&STDIN)
                            && session.write(&bytes[1..]).await.is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
                            && v.get("type").and_then(|t| t.as_str()) == Some("resize")
                        {
                            let cols = v.get("cols").and_then(|c| c.as_u64()).unwrap_or(80) as u16;
                            let rows = v.get("rows").and_then(|r| r.as_u64()).unwrap_or(24) as u16;
                            let _ = session.resize(cols, rows).await;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}       // ping/pong: axum answers these itself
                    Some(Err(_)) => break,  // socket is gone
                }
            }
            // Lifecycle, so a client learns *why* its shell ended.
            Some(event) = events.next() => {
                let msg = match event {
                    heyo_sdk::ShellEvent::Closed { exit_code } => {
                        serde_json::json!({ "type": "exit", "code": exit_code.unwrap_or(0) })
                    }
                    heyo_sdk::ShellEvent::Error(message) => {
                        serde_json::json!({ "type": "error", "message": message })
                    }
                    // Reconnects are the SDK's business; the client's stream is
                    // continuous either way and saying so would only confuse it.
                    _ => continue,
                };
                let closing = msg["type"] == "exit";
                let _ = tx.send(Message::Text(msg.to_string())).await;
                if closing {
                    break;
                }
            }
            else => break,
        }
    }

    let _ = session.close().await;
    let _ = tx.send(Message::Close(None)).await;
}

async fn healthz() -> impl IntoResponse {
    ([("x-heyo-revision", env!("APP_LB_BUILD_REVISION"))], "ok\n")
}

/// Issued certificates: `GET /certs`.
///
/// The only way to see *why* a hostname is not yet serving its own certificate —
/// issuance is asynchronous, so a deployment can be live and routing while its
/// certificate is still pending or failing. A hostname with a route but no entry
/// here is either still in flight, backing off after a failure, or a
/// `host_suffix` rule (which ACME cannot cover; see `src/acme.rs`).
async fn certs(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.certs.status())
}

// -- secrets ---------------------------------------------------------------

/// Persist the secret store, mapping a failure onto a 500.
///
/// Unlike the deployment registry — where a failed write is logged and the
/// in-memory change stands — a secret that only exists in memory is a rotation
/// that silently un-rotates on the next restart. Better to fail the request.
/// `GET /ingress` — where DNS should point a deployment's hostname.
///
/// The one thing a client cannot learn from the spec it wrote: a `routes[].host`
/// only works once an A (or AAAA) record resolves it to this LB, and only the
/// operator knows those addresses. Configured with `APP_LB_PUBLIC_IPS`; empty
/// when it is unset, which a client should render as "ask your operator",
/// not as "no DNS needed".
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Ingress {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

impl Ingress {
    pub fn from_ips(ips: &[std::net::IpAddr]) -> Self {
        let mut out = Self {
            ipv4: Vec::new(),
            ipv6: Vec::new(),
        };
        for ip in ips {
            match ip {
                std::net::IpAddr::V4(v4) => out.ipv4.push(v4.to_string()),
                std::net::IpAddr::V6(v6) => out.ipv6.push(v6.to_string()),
            }
        }
        out
    }
}

async fn ingress(State(state): State<AdminState>) -> impl IntoResponse {
    Json((*state.ingress).clone())
}

#[cfg(test)]
mod ingress_tests {
    use super::Ingress;

    #[test]
    fn addresses_are_split_by_family_and_serialize_as_strings() {
        let ips: Vec<std::net::IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "203.0.113.11".parse().unwrap(),
        ];
        let i = Ingress::from_ips(&ips);
        assert_eq!(i.ipv4, vec!["203.0.113.10", "203.0.113.11"]);
        assert_eq!(i.ipv6, vec!["2001:db8::1"]);
        assert_eq!(
            serde_json::to_value(&i).unwrap(),
            serde_json::json!({"ipv4": ["203.0.113.10", "203.0.113.11"], "ipv6": ["2001:db8::1"]})
        );
        let none = Ingress::from_ips(&[]);
        assert!(none.ipv4.is_empty() && none.ipv6.is_empty());
    }
}

/// The namespace a `/secrets` request is about, when it is not in the body.
#[derive(Deserialize)]
struct SecretQuery {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    force: bool,
}

impl SecretQuery {
    fn namespace(&self) -> &str {
        self.namespace
            .as_deref()
            .map(str::trim)
            .filter(|ns| !ns.is_empty())
            .unwrap_or(crate::config::DEFAULT_NAMESPACE)
    }
}

/// Whether `caller` may read (`admin == false`) or change (`admin == true`)
/// the secrets of `ns`. An ungated or operator caller may do anything; every
/// other kind is measured against its reach, exactly as a deployment in `ns`
/// would be.
fn may_use_secrets(caller: Option<&Caller>, ns: &str, admin: bool) -> Result<(), Response> {
    let Some(caller) = caller else {
        return Ok(());
    };
    if !caller.reaches_namespace(ns) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("this credential cannot reach the \"{ns}\" namespace's secrets"),
        )
        .into_response());
    }
    if admin && !caller.satisfies_in(crate::tokens::AdminScope::Admin, Some(ns)) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("this credential may only view the \"{ns}\" namespace, not change its secrets"),
        )
        .into_response());
    }
    Ok(())
}

fn persist_secrets(state: &AdminState) -> Result<(), (StatusCode, Json<ApiError>)> {
    state.secrets.persist().map_err(|e| {
        tracing::error!(error = %e, "failed to persist secrets");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("the secret was not saved: {e}"),
        )
    })
}

/// Deployments in `ns` that refer to secret `id` anywhere in their spec — a
/// build's git token, a gate's client secret, a replica's `env_from`. Used to
/// keep a delete from breaking a deployment that still needs it.
fn secret_users(state: &AdminState, ns: &str, id: &str) -> Vec<String> {
    let mut users: Vec<String> = state
        .registry
        .deployments()
        .values()
        .filter(|d| d.spec.namespace == ns && d.spec.secret_ids().iter().any(|s| s == id))
        .map(|d| d.spec.id.clone())
        .collect();
    users.sort();
    users
}

/// `POST /secrets` — create or replace a secret wholesale, in the namespace
/// the body names (`default` when it names none). A confined caller must
/// reach that namespace as an admin; one that does not gets the same 403 a
/// deployment registered there would.
async fn put_secret(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Json(spec): Json<SecretSpec>,
) -> impl IntoResponse {
    store_secret(&state, caller.as_deref(), spec).await
}

async fn store_secret(state: &AdminState, caller: Option<&Caller>, spec: SecretSpec) -> Response {
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(refused) = may_use_secrets(caller, &spec.namespace, true) {
        return refused;
    }
    let id = spec.id.clone();
    let ns = spec.namespace.clone();
    let existed = state.secrets.get(&ns, &id).is_some();
    state.secrets.put(spec);
    if let Err(e) = persist_secrets(state) {
        return e.into_response();
    }
    // Keys, never values — the same rule the read path follows, so enabling
    // debug logging can't turn into a credential dump.
    tracing::info!(secret = %id, namespace = %ns, replaced = existed, "secret stored");
    let summary = state.secrets.summary(&ns, &id).expect("just stored");
    let code = if existed { StatusCode::OK } else { StatusCode::CREATED };
    (code, Json(summary)).into_response()
}

/// `PUT /secrets/:id[?namespace=]` — as `POST`, with the path id and the query
/// namespace winning over the body.
async fn replace_secret(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<SecretQuery>,
    caller: Option<axum::Extension<Caller>>,
    Json(mut spec): Json<SecretSpec>,
) -> impl IntoResponse {
    spec.id = id;
    if q.namespace.is_some() {
        spec.namespace = q.namespace().to_string();
    }
    store_secret(&state, caller.as_deref(), spec).await
}

#[derive(Deserialize)]
struct SecretPatch {
    /// `"KEY": "value"` sets, `"KEY": null` removes. Anything absent is left
    /// alone, so one key can be rotated without resending the others — which
    /// matters here, because there is no way to read the others back.
    data: BTreeMap<String, Option<String>>,
    #[serde(default)]
    description: Option<String>,
}

/// `PATCH /secrets/:id[?namespace=]`.
async fn patch_secret(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<SecretQuery>,
    caller: Option<axum::Extension<Caller>>,
    Json(patch): Json<SecretPatch>,
) -> impl IntoResponse {
    let ns = q.namespace();
    if let Err(refused) = may_use_secrets(caller.as_deref(), ns, true) {
        return refused;
    }
    if state.secrets.get(ns, &id).is_none() {
        return err(StatusCode::NOT_FOUND, format!("no secret {id:?}")).into_response();
    }
    let updated = match state.secrets.patch(ns, &id, patch.data) {
        Ok(s) => s,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    if let Some(description) = patch.description {
        let mut next = (*updated).clone();
        next.description = Some(description);
        state.secrets.put(next);
    }
    if let Err(e) = persist_secrets(&state) {
        return e.into_response();
    }
    tracing::info!(secret = %id, "secret updated");
    Json(state.secrets.summary(ns, &id).expect("just stored")).into_response()
}

/// `GET /workflows` — every workflow object.
///
/// The orchestrator polls this, so it is the hot path of the whole feature.
/// Lock-free: the store is an `ArcSwap`, and listing clones `Arc`s.
async fn list_workflows(State(state): State<AdminState>) -> impl IntoResponse {
    let items: Vec<_> = state
        .workflows
        .list()
        .into_iter()
        .map(|w| (*w).clone())
        .collect();
    (StatusCode::OK, Json(serde_json::json!({ "workflows": items }))).into_response()
}

async fn get_workflow(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.workflows.get(&id) {
        Some(w) => (StatusCode::OK, Json((*w).clone())).into_response(),
        None => err(StatusCode::NOT_FOUND, format!("no workflow {id}")).into_response(),
    }
}

/// `POST /workflows` — create or replace.
///
/// Validated before anything is stored, so an invalid object is a 400 rather
/// than a file on disk that the next load skips with a warning nobody reads.
async fn put_workflow(
    State(state): State<AdminState>,
    Json(spec): Json<crate::config::WorkflowSpec>,
) -> impl IntoResponse {
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    let id = spec.id.clone();
    match state.workflows.upsert(spec) {
        Ok(stored) => (StatusCode::CREATED, Json((*stored).clone())).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("could not persist workflow {id}: {e}"),
        )
        .into_response(),
    }
}

/// `PUT /workflows/{id}` — replace, with the path id winning.
///
/// A body whose `id` disagrees with the path is a mistake worth naming rather
/// than silently resolving: the two readings (rename, or write to the wrong
/// object) have very different consequences.
async fn replace_workflow(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut spec): Json<crate::config::WorkflowSpec>,
) -> impl IntoResponse {
    if !spec.id.is_empty() && spec.id != id {
        return err(
            StatusCode::BAD_REQUEST,
            format!(
                "the body's id {:?} does not match the path id {id:?}; \
                 renaming is a delete and a create",
                spec.id
            ),
        )
        .into_response();
    }
    spec.id = id;
    if let Err(e) = spec.validate() {
        return err(StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    match state.workflows.upsert(spec) {
        Ok(stored) => (StatusCode::OK, Json((*stored).clone())).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn delete_workflow(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.workflows.remove(&id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => err(StatusCode::NOT_FOUND, format!("no workflow {id}")).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// `GET /secrets[?namespace=]` — the secrets the caller may see: one
/// namespace when asked for one, else every namespace within reach.
async fn list_secrets(
    State(state): State<AdminState>,
    Query(q): Query<SecretQuery>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let caller = caller.as_deref();
    if let Some(ns) = q.namespace.as_deref().map(str::trim).filter(|ns| !ns.is_empty()) {
        if let Err(refused) = may_use_secrets(caller, ns, false) {
            return refused;
        }
        return Json(state.secrets.list(Some(ns))).into_response();
    }
    let visible: Vec<_> = state
        .secrets
        .list(None)
        .into_iter()
        .filter(|s| caller.is_none_or(|c| c.reaches_namespace(&s.namespace)))
        .collect();
    Json(visible).into_response()
}

/// `GET /secrets/:id[?namespace=]`.
async fn get_secret(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<SecretQuery>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let ns = q.namespace();
    if let Err(refused) = may_use_secrets(caller.as_deref(), ns, false) {
        return refused;
    }
    match state.secrets.summary(ns, &id) {
        Some(s) => Json(s).into_response(),
        None => err(StatusCode::NOT_FOUND, format!("no secret {id:?}")).into_response(),
    }
}

/// `DELETE /secrets/:id[?force=true]`.
///
/// Refused while a deployment's build still references it: the failure would
/// otherwise surface much later, as a build that cannot authenticate.
async fn delete_secret(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(params): Query<SecretQuery>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let ns = params.namespace();
    if let Err(refused) = may_use_secrets(caller.as_deref(), ns, true) {
        return refused;
    }
    if state.secrets.get(ns, &id).is_none() {
        return err(StatusCode::NOT_FOUND, format!("no secret {id:?}")).into_response();
    }
    let users = secret_users(&state, ns, &id);
    if !users.is_empty() && !params.force {
        return err(
            StatusCode::CONFLICT,
            format!(
                "secret {id:?} is referenced by deployment(s) {}; their builds would stop \
                 authenticating. Repoint them first, or delete with ?force=true",
                users.join(", ")
            ),
        )
        .into_response();
    }
    state.secrets.remove(ns, &id);
    if let Err(e) = persist_secrets(&state) {
        return e.into_response();
    }
    tracing::info!(secret = %id, namespace = %ns, forced = params.force, "secret deleted");
    StatusCode::NO_CONTENT.into_response()
}

// -- jobs ------------------------------------------------------------------

/// Unknown fields are refused, not dropped: a request that asked for something
/// this endpoint does not do (a longer timeout, before `timeout_secs` existed)
/// must hear so, rather than start a build that silently ignores it.
#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
struct BuildRequest {
    /// Build this ref instead of the spec's. A one-off: the stored `build.ref`
    /// is left alone, so a hotfix tag doesn't quietly become the new default.
    #[serde(default, rename = "ref")]
    git_ref: Option<String>,
    /// Build even when the image this would produce is already built from the
    /// same commit and inputs and running — for a base image that moved.
    #[serde(default)]
    force: bool,
    /// Limit for this build only, in seconds, in place of the deployment's
    /// `build.timeout_secs` or the host default; at most the host's
    /// `APP_LB_BUILD_TIMEOUT_MAX_SECS`.
    #[serde(default)]
    timeout_secs: Option<u64>,
}

/// An empty body is the defaults; anything else must parse, whole. Not
/// `Option<Json<_>>`, which turns every malformed body into the defaults.
fn parse_build_request(body: &[u8]) -> Result<BuildRequest, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(BuildRequest::default());
    }
    serde_json::from_slice(body).map_err(|e| {
        format!("invalid build request: {e}; accepted fields are `ref`, `force` and `timeout_secs`")
    })
}

#[derive(Deserialize, Default)]
struct MountPullRequest {
    /// Re-fetch trees already on this host. Rarely wanted, for the same reason a
    /// rootfs pull's `force` is: the directory name is the digest, so the tree
    /// being there is proof of what is in it.
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize, Default)]
struct PullRequest {
    /// Pull this reference instead of the spec's. A one-off, like a build's:
    /// `{"ref": "<digest>"}` is what a rollback to known bytes looks like,
    /// without making that digest the deployment's default.
    #[serde(default, rename = "ref")]
    artifact_ref: Option<String>,
    /// Enables durable idempotency and replacement-readiness verification.
    #[serde(default)]
    operation_id: Option<String>,
    /// Re-fetch even when the image is already on disk. Rarely wanted — the
    /// filename is the digest, so the image being there is proof the bytes are
    /// right — and it exists for the case where the file was damaged after it
    /// was written.
    #[serde(default)]
    force: bool,
}

/// Map a start failure onto a status. Shared by both job kinds, because the
/// reasons a job can't start are the same for either.
fn job_start_error(e: StartError) -> Response {
    match e {
        e @ StartError::NoDeployment(_) => {
            err(StatusCode::NOT_FOUND, e.to_string()).into_response()
        }
        e @ (StartError::AlreadyRunning(_) | StartError::ConflictingOperation(_)) => {
            err(StatusCode::CONFLICT, e.to_string()).into_response()
        }
        e @ StartError::Persistence(_) => {
            err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response()
        }
        e => err(StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

/// `POST /deployments/:id/build` — fetch the recipe, build the image, roll the
/// pool.
///
/// Where the recipe comes from is the deployment's `build` block, not this
/// request: a git checkout, or a Dockerfile manifest in an artifact store. An
/// optional `{"ref": "…"}` overrides the version for this build only, and is
/// read by whichever source the spec selects — a branch or commit for a repo, a
/// tag or digest for a store. It is validated against that source's rules before
/// the job starts, so a git ref handed to a store-backed deployment is a `400`
/// here rather than a build that fails minutes later.
///
/// Returns `202` with a job record as soon as the work is scheduled. A build
/// takes minutes; poll `GET /jobs/:job_id` for the outcome.
async fn start_build(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let req = match parse_build_request(&body) {
        Ok(req) => req,
        Err(e) => return err(StatusCode::BAD_REQUEST, e).into_response(),
    };
    match state.jobs.start_build(&id, req.git_ref, req.force, req.timeout_secs) {
        Ok(record) => {
            tracing::info!(deployment = %id, job = %record.id, "image build started");
            (StatusCode::ACCEPTED, Json(record)).into_response()
        }
        Err(e) => job_start_error(e),
    }
}

/// `POST /deployments/:id/publish-image` — push the image a deployment runs
/// to the private global store when it exists only on this host (built here
/// before builds were published), and record it as `vm.image_artifact`.
///
/// `202` once the upload has started; it can take minutes for a large image.
/// Done when the deployment's `vm.image_artifact` appears. From then on another
/// fleet host, or a new deployment in the namespace naming the same image,
/// pulls these bytes instead of rebuilding. No replica is replaced: they
/// already run these bytes. `409` while a job or rollout holds the deployment.
async fn publish_image(State(state): State<AdminState>, Path(id): Path<String>) -> impl IntoResponse {
    let image = match state.jobs.publishable(&id) {
        Ok(image) => image,
        Err(e) => return job_start_error(e),
    };
    let jobs = state.jobs.clone();
    let deployment = id.clone();
    tokio::spawn(async move {
        match jobs.publish_host_image(&deployment).await {
            Ok(Some(_)) => {}
            Ok(None) => tracing::info!(%deployment, "publish-image found nothing to publish once it started"),
            Err(e) => tracing::warn!(%deployment, error = %e, "publish-image failed"),
        }
    });
    tracing::info!(deployment = %id, %image, "image publication started");
    (StatusCode::ACCEPTED, Json(serde_json::json!({"deployment": id, "image": image, "status": "publishing"}))).into_response()
}

/// `POST /deployments/:id/pull` — materialize a rootfs from an artifact store
/// and roll the pool onto it.
///
/// `202` for the same reason a build is: the bytes may be gigabytes across a
/// network. It is often much faster than a build — an image already on disk is
/// resolved and skipped in one round trip — but "often fast" is not something to
/// hold a request open on.
async fn start_pull(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: Option<Json<PullRequest>>,
) -> impl IntoResponse {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let result = match req.operation_id {
        Some(operation_id) => match req.artifact_ref {
            Some(digest) => state.jobs.start_correlated_pull(&id, operation_id, digest, req.force),
            None => Err(StartError::BadRef("operation_id requires an explicit pinned `ref` digest".into())),
        },
        None => state.jobs.start_pull(&id, req.artifact_ref, req.force),
    };
    match result {
        Ok(record) => {
            tracing::info!(deployment = %id, job = %record.id, "artifact pull started");
            (StatusCode::ACCEPTED, Json(record)).into_response()
        }
        Err(e) => job_start_error(e),
    }
}

/// `POST /deployments/:id/mounts/pull` — unpack every guest mount this
/// deployment declares, and roll the pool onto the trees.
///
/// `202` for the same reason the other two are: a corpus is not something to
/// hold a request open for. Poll `GET /jobs/:job_id` — its `mounts` array
/// carries a per-mount digest, tree and byte count, so a job still running says
/// which mount it is on.
///
/// Not usually called by hand. Registering or editing a deployment whose mounts
/// have no tree on this host starts one of these by itself; this endpoint is for
/// the two cases that leaves: a tag that has moved, and a tree that needs
/// re-fetching under `force`.
async fn start_mount_pull(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: Option<Json<MountPullRequest>>,
) -> impl IntoResponse {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    match state.jobs.start_mount_pull(&id, req.force) {
        Ok(record) => {
            tracing::info!(deployment = %id, job = %record.id, "mount pull started");
            (StatusCode::ACCEPTED, Json(record)).into_response()
        }
        Err(e) => job_start_error(e),
    }
}

/// `POST /deployments/:id/update` — run a static deployment's update commands on
/// this host, then re-probe its upstreams.
///
/// The static counterpart of `build`, and `202` for the same reason: `cargo
/// build && systemctl restart` is not something to hold an HTTP request open
/// for. Nothing in the spec changes — the upstreams are the same addresses, and
/// what moved is the code answering on them.
async fn start_update(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if std::env::var_os("APP_LB_HOST_UPDATE_CONFIG").is_some() {
        match crate::host_update::configured() {
            Ok((_, config)) if config.deployment != id => {}
            _ => return err(StatusCode::CONFLICT, "mapped host requires correlated /update/rollouts, not legacy commands").into_response(),
        }
    }
    match state.jobs.start_update(&id) {
        Ok(record) => {
            tracing::info!(deployment = %id, job = %record.id, "host update started");
            (StatusCode::ACCEPTED, Json(record)).into_response()
        }
        Err(e) => job_start_error(e),
    }
}

fn host_update_mapping(state: &AdminState, caller: &Caller, id: &str) -> Result<(std::path::PathBuf, crate::host_update::Config), Response> {
    let (path, config) = crate::host_update::configured().map_err(|e| err(StatusCode::CONFLICT, e).into_response())?;
    let d = state.registry.get(id).ok_or_else(|| err(StatusCode::NOT_FOUND, "deployment not found").into_response())?;
    if config.deployment != id || config.namespace != d.spec.namespace || !recovery_authorized(caller, &d.spec) {
        return Err(forbidden("authenticated mapped namespace admin required"));
    }
    Ok((path, config))
}

async fn host_update_snapshot(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>, Path(id): Path<String>) -> Response {
    let (_, config) = match host_update_mapping(&state, &caller, &id) { Ok(c) => c, Err(e) => return e };
    match crate::host_update::snapshot(&config).await {
        Ok(value) => Json(value).into_response(), Err(e) => err(StatusCode::CONFLICT, e).into_response(),
    }
}

async fn start_host_rollout(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>, Path(id): Path<String>, Json(request): Json<crate::host_update::Request>) -> Response {
    let (path, config) = match host_update_mapping(&state, &caller, &id) { Ok(c) => c, Err(e) => return e };
    match crate::host_update::start(&path, &config, request).await {
        Ok(value) => (StatusCode::ACCEPTED, Json(value)).into_response(), Err(e) => err(StatusCode::CONFLICT, e).into_response(),
    }
}

async fn get_host_rollout(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>, Path((id, operation)): Path<(String,String)>) -> Response {
    let (_, config) = match host_update_mapping(&state, &caller, &id) { Ok(c) => c, Err(e) => return e };
    match crate::host_update::get(&config, &operation).await {
        Ok(value) => Json(value).into_response(),
        Err(e) if e == "operation not found" => err(StatusCode::NOT_FOUND, e).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
    }
}

async fn get_host_bootstrap(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>, Path((id, operation)): Path<(String,String)>) -> Response {
    let (path, config) = match host_update_mapping(&state, &caller, &id) { Ok(c) => c, Err(e) => return e };
    match crate::host_update::bootstrap::get(&config, &path, &operation).await {
        Ok(value) => Json(value).into_response(),
        Err(e) if e == "operation not found" => err(StatusCode::NOT_FOUND, e).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
    }
}

async fn list_jobs(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.jobs.records(None))
}

async fn deployment_jobs(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    if state.registry.get(&id).is_none() {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    }
    let records: Vec<_> = state.jobs.records(Some(&id)).into_iter().filter(|r| {
        confined(caller.as_deref()).is_none_or(|c| {
            r.target_namespace.as_deref().is_none_or(|ns| c.reaches_namespace(ns))
        })
    }).collect();
    Json(records).into_response()
}

async fn get_job(
    State(state): State<AdminState>,
    Path(job_id): Path<String>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let visible = |deployment: &str| match confined(caller.as_deref()) {
        None => true,
        Some(c) => {
            let ns = state.registry.get(deployment).map(|d| d.spec.namespace.clone());
            c.may_touch(deployment, ns.as_deref())
        }
    };
    match state.jobs.record(&job_id).filter(|r| {
        visible(&r.deployment) && confined(caller.as_deref()).is_none_or(|c| {
            r.target_namespace.as_deref().is_none_or(|ns| c.reaches_namespace(ns))
        })
    }) {
        Some(r) => Json(r).into_response(),
        // Ordinary history is bounded, so an id can be forgotten rather
        // than never having existed. Say so.
        None => err(
            StatusCode::NOT_FOUND,
            format!("no job {job_id:?} — it may have aged out of the job history"),
        )
        .into_response(),
    }
}

async fn start_rollout(State(state): State<AdminState>, Path(id): Path<String>, Json(mut request): Json<crate::rollout::Request>) -> Response {
    if request.spec.id != id { return err(StatusCode::BAD_REQUEST, "spec.id must match deployment").into_response(); }
    request.spec.normalize();
    if let Err(refused) = check_provider_ref(&state, &request.spec) { return refused; }
    let _lifecycle = state.autoscaler.rollout_guard().await;
    let _change = state.registry.change_guard().await;
    let Some(d) = state.registry.get(&id) else { return err(StatusCode::NOT_FOUND, "deployment not found").into_response(); };
    if !d.state().adopted.is_empty() {
        return err(StatusCode::CONFLICT, "a rollout replaces the pool, and an adopted VM is never replaced; release the adoptions first").into_response();
    }
    // Two engines must not replace one pool at once: the candidate engine
    // would retire replicas the rolling replacement is counting.
    if d.state().rollout_progress.as_ref().is_some_and(|p| p.phase == crate::deployment::RolloutPhase::Progressing) {
        return err(StatusCode::CONFLICT, "a rolling replacement of this deployment is in progress; wait for it to complete (GET /deployments/:id shows `rollout`) before starting a candidate rollout").into_response();
    }
    match state.jobs.with_rollout_slot(&id, || state.rollouts.admit(&d, request)) {
        Ok(o) => (StatusCode::ACCEPTED, Json(o.view())).into_response(),
        Err(e) => err(StatusCode::CONFLICT, e).into_response(),
    }
}

async fn get_rollout(State(state): State<AdminState>, Path((id, operation)): Path<(String, String)>) -> Response {
    let Some(d) = state.registry.get(&id) else { return err(StatusCode::NOT_FOUND, "deployment not found").into_response(); };
    match d.state().rollouts.iter().find(|o| o.operation_id == operation) {
        Some(o) => Json(o.view()).into_response(),
        None => err(StatusCode::NOT_FOUND, "rollout not found").into_response(),
    }
}

async fn resume_rollout(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path((id, operation)): Path<(String, String)>,
    Json(request): Json<crate::rollout::ResumeRequest>) -> Response {
    if !adoption_authorized(&caller) {
        return forbidden("source reconciliation needs an unconfined admin credential");
    }
    match state.rollouts.resume_sources(&id, &operation, &request.expected_revision).await {
        Ok(o) => (StatusCode::ACCEPTED, Json(o.view())).into_response(),
        Err(e) => err(StatusCode::CONFLICT, e).into_response(),
    }
}

async fn recover_rollout_cleanup(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path((id, operation)): Path<(String, String)>,
    Json(request): Json<crate::rollout::CleanupRequest>) -> Response {
    if !adoption_authorized(&caller) {
        return forbidden("cleanup recovery needs an unconfined admin credential");
    }
    match state.rollouts.recover_cleanup(&id, &operation, &request).await {
        Ok(o) => (StatusCode::ACCEPTED, Json(o.view())).into_response(),
        Err(e) => err(StatusCode::CONFLICT, e).into_response(),
    }
}

// -- adoptions ---------------------------------------------------------------
//
// Taking over, in place, a VM something else created: `heyvm create --cloud`,
// a cloud deployment, a person. The VM keeps its id, name, disk, TTL and binds
// (and so its URL); app-lb records it on a deployment, routes to it and counts
// it as a replica, and refuses at the daemon boundary to destroy, stop, purge,
// re-TTL or rebind it. Releasing one forgets the record and touches nothing.

/// Who may adopt and release: an unconfined admin — the operator credential,
/// an unscoped admin token or a fleet grant. Never an ungated build, and never
/// a namespace-confined caller: an adoption reaches a VM no namespace owns yet.
fn adoption_authorized(caller: &Caller) -> bool {
    !matches!(caller, Caller::Ungated)
        && !caller.confined()
        && caller.satisfies(crate::tokens::AdminScope::Admin)
}

/// Why `next` cannot replace `old`'s spec while `old` holds adoptions.
///
/// The adopted VMs were not built from this spec and cannot be rebuilt from
/// the next one, so the VM template is frozen; and a cloud ingress would bind
/// them a second, deployment URL beside the one they already have.
fn adoption_conflict(old: &Deployment, next: &DeploymentSpec) -> Option<&'static str> {
    if old.state().adopted.is_empty() {
        return None;
    }
    if old.spec.vm != next.vm {
        return Some(
            "the vm template cannot change while the deployment holds adopted VMs: they were \
             not built from it and are never rebuilt; release them first",
        );
    }
    if crate::config::IngressSpec::wants_cloud(next.ingress.as_ref()) {
        return Some(
            "ingress.cloud would bind adopted VMs a second URL beside the one they keep; \
             release them first",
        );
    }
    None
}

/// Stop and restart go through a stop of the pool, which ends in a kill or a
/// suspend — neither of which an adopted VM may undergo.
fn refuse_adopted_lifecycle(state: &AdminState, id: &str, verb: &str) -> Option<Response> {
    state.registry.get(id).filter(|d| !d.state().adopted.is_empty()).map(|_| {
        err(
            StatusCode::CONFLICT,
            format!(
                "the deployment holds adopted VMs, which app-lb never stops or destroys, so it \
                 cannot be {verb}; stop the VM through its owner, or release the adoptions first"
            ),
        )
        .into_response()
    })
}

/// `POST /deployments/:id/adoptions`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptionRequest {
    sandbox_id: String,
    /// What the daemon must report for `sandbox_id`, so an id reused by
    /// another VM since the caller looked is not the one adopted.
    expect: AdoptionExpect,
    /// Check everything and report, change nothing.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptionExpect {
    name: String,
    #[serde(default)]
    backend_type: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct AdoptionCheck {
    check: &'static str,
    ok: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct AdoptionReport {
    ok: bool,
    dry_run: bool,
    checks: Vec<AdoptionCheck>,
    /// True but worth knowing: these do not block the adoption.
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    adoption: Option<crate::deployment::Adoption>,
}

/// One adopted VM as `GET /deployments/:id/adoptions` shows it.
#[derive(Debug, Serialize)]
struct AdoptionView {
    #[serde(flatten)]
    adoption: crate::deployment::Adoption,
    /// Serving: in the pool and taking traffic.
    in_pool: bool,
}

async fn list_adoptions(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>,
) -> Response {
    if !adoption_authorized(&caller) {
        return forbidden("adoption needs an unconfined admin credential");
    }
    let Some(d) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    let backends = d.backends();
    let views: Vec<_> = d
        .state()
        .adopted
        .iter()
        .map(|a| AdoptionView {
            in_pool: backends.iter().any(|b| b.sandbox_id == a.sandbox_id),
            adoption: a.clone(),
        })
        .collect();
    Json(views).into_response()
}

async fn adopt_vm(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(request): Json<AdoptionRequest>,
) -> Response {
    if !adoption_authorized(&caller) {
        return forbidden("adoption needs an unconfined admin credential");
    }
    if !crate::disks::valid_sandbox_id(&request.sandbox_id) {
        return err(StatusCode::BAD_REQUEST, "invalid sandbox id").into_response();
    }
    let _change = state.registry.change_guard().await;
    let Some(d) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    let vms = state.autoscaler.vms();

    // Running sandboxes are listed; stopped ones only by the inactive walk.
    if crate::disk_tombstone::excluded(&state.registry, &request.sandbox_id) {
        return err(StatusCode::CONFLICT, "disk tombstone permanently excludes adoption").into_response();
    }
    let listed = match vms.list().await {
        Ok(list) => list.into_iter().find(|i| i.id == request.sandbox_id),
        Err(e) => return err(StatusCode::BAD_GATEWAY, format!("could not list the daemon's sandboxes: {e}")).into_response(),
    };
    let found = match listed {
        Some(info) => Some(info),
        None => match vms.list_inactive().await {
            Ok(list) => list.into_iter().find(|i| i.id == request.sandbox_id),
            Err(e) => return err(StatusCode::BAD_GATEWAY, format!("could not list the daemon's stopped sandboxes: {e}")).into_response(),
        },
    };

    let report = adoption_checks(&state.registry, &d, &request, found.as_ref());
    if !report.ok || request.dry_run {
        let status = if report.ok { StatusCode::OK } else { StatusCode::CONFLICT };
        return (status, Json(report)).into_response();
    }
    let info = found.expect("a passing report found the sandbox");
    let adoption = crate::deployment::Adoption {
        sandbox_id: info.id.clone(),
        name: info.name.clone(),
        backend_type: info.backend_type.clone().unwrap_or_default(),
        adopted_at: now_secs(),
    };
    // Protected before the record exists, so there is no moment at which a
    // sweep or a tick could see the VM as ours and unguarded.
    vms.protect(&adoption.sandbox_id);
    // Recorded at the current revision, so a rolling replacement never counts
    // it as stale (it is excluded from every rollout regardless).
    let revision = d.current_revision();
    d.mutate_state(|s| {
        s.adopted.push(adoption.clone());
        s.revisions.insert(adoption.sandbox_id.clone(), revision);
    });
    if let Err(e) = state.registry.persist_one(&id) {
        d.mutate_state(|s| {
            s.adopted.retain(|a| a.sandbox_id != adoption.sandbox_id);
            s.revisions.remove(&adoption.sandbox_id);
        });
        vms.unprotect(&adoption.sandbox_id);
        tracing::error!(deployment = %id, error = %e, "failed to persist an adoption; rolled back");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not persist the adoption; nothing was adopted").into_response();
    }
    tracing::info!(deployment = %id, sandbox = %adoption.sandbox_id, name = %adoption.name, "adopted VM in place");
    state.feed.announce(
        &d.spec,
        crate::feed::FeedEventKind::Updated,
        format!("adopted VM {} ({}) in place", adoption.sandbox_id, adoption.name),
        now_secs(),
    );
    d.scale_signal.notify_one();
    (StatusCode::CREATED, Json(AdoptionReport { adoption: Some(adoption), ..report })).into_response()
}

/// Everything an adoption has to be true of, each reported on its own so a
/// dry run says exactly what would refuse it.
fn adoption_checks(
    registry: &Registry,
    d: &Deployment,
    request: &AdoptionRequest,
    found: Option<&heyo_sdk::SandboxInfo>,
) -> AdoptionReport {
    let mut checks = Vec::new();
    let mut warnings = Vec::new();
    let mut check = |check: &'static str, ok: bool, detail: String| checks.push(AdoptionCheck { check, ok, detail });

    let driver = d.spec.driver();
    check(
        "managed",
        driver.is_some_and(|dr| dr.heyvm().is_some()),
        "the deployment must be a managed pool on a heyvm driver".into(),
    );
    let state = d.state();
    check(
        "settled",
        state.retirement.is_none() && !crate::rollout::reserved(d),
        "no retirement or rollout may hold the deployment".into(),
    );
    let vm = d.spec.vm.as_ref();
    check(
        "no_workspace",
        vm.is_none_or(|vm| vm.workspace.is_none()),
        "a workspace deployment captures and replaces its VM; adopted VMs are never replaced".into(),
    );
    check(
        "not_spread",
        d.spec.placement.as_ref().is_none_or(|p| p.mode != crate::config::PlacementMode::Spread),
        "an adoption names a VM on this host; a spread deployment runs replicas across the fleet".into(),
    );
    check(
        "no_cloud_ingress",
        !crate::config::IngressSpec::wants_cloud(d.spec.ingress.as_ref()),
        "ingress.cloud would bind the VM a second URL beside the one it keeps".into(),
    );

    let Some(info) = found else {
        check("found", false, format!("the daemon has no sandbox {:?}, running or stopped", request.sandbox_id));
        return AdoptionReport { ok: false, dry_run: request.dry_run, checks, warnings, adoption: None };
    };
    check("found", true, format!("{} is {:?} on this host's daemon", info.id, info.status));

    let expect = &request.expect;
    let mut mismatch = Vec::new();
    if info.name != expect.name {
        mismatch.push(format!("name is {:?}, expected {:?}", info.name, expect.name));
    }
    if let Some(want) = &expect.backend_type
        && info.backend_type.as_deref() != Some(want.as_str())
    {
        mismatch.push(format!("backend_type is {:?}, expected {want:?}", info.backend_type));
    }
    if let Some(want) = &expect.created_at
        && !same_instant(info.created_at.as_deref(), want)
    {
        mismatch.push(format!("created_at is {:?}, expected {want:?}", info.created_at));
    }
    let detail = if mismatch.is_empty() { "the daemon reports what was expected".into() } else { mismatch.join("; ") };
    check("expect", mismatch.is_empty(), detail);

    check(
        "foreign",
        crate::vm::owner_of(&info.name).is_none(),
        "a VM named like an app-lb replica is already a deployment's by its name".into(),
    );
    let adopter = registry.adopter_of(&info.id);
    check(
        "unadopted",
        adopter.is_none(),
        match &adopter {
            Some(other) => format!("already adopted by deployment {:?}", other.spec.id),
            None => "no deployment holds it".into(),
        },
    );

    let want = driver.map(|dr| dr.as_str());
    check(
        "driver",
        info.backend_type.as_deref().is_some_and(|b| Some(b) == want),
        format!("the VM runs on {:?}, the deployment on {:?}", info.backend_type, want),
    );

    if let Some(vm) = vm {
        if d.spec.routes.is_empty() {
            check("route", true, "exec-only: reached through the daemon by id".into());
        } else if info.status == heyo_sdk::SandboxStatus::Running {
            let routable = crate::vm::routable_addr(info, vm.port);
            check(
                "route",
                routable.is_ok(),
                match routable {
                    Ok(addr) => format!("guest port {} is reachable at {addr}", vm.port),
                    Err(e) => e.to_string(),
                },
            );
        } else {
            check("route", true, "stopped: routed once it runs".into());
        }
        if info.status != heyo_sdk::SandboxStatus::Running {
            warnings.push(format!(
                "{} is {:?}; it joins the pool when its owner starts it, and app-lb will not start it",
                info.id, info.status
            ));
        }

        let others = d.backends().iter().filter(|b| !d.is_adopted(&b.sandbox_id)).count()
            + d.pending().len()
            + state.adopted.len();
        let max = d.spec.scaling.max_replicas as usize;
        check(
            "capacity",
            others < max,
            format!("{others} replica(s) already against max_replicas {max}"),
        );
    }

    match info.ttl_seconds {
        Some(ttl) if ttl > 0 => warnings.push(format!(
            "the VM carries a daemon TTL of {ttl}s, which app-lb leaves alone: it neither renews nor clears it"
        )),
        _ => {}
    }

    let ok = checks.iter().all(|c| c.ok);
    AdoptionReport { ok, dry_run: request.dry_run, checks, warnings, adoption: None }
}

/// Whether the daemon's `created_at` is the instant `want` names.
///
/// Compared to the second, not as text: the daemon reloads a sandbox's
/// creation time with less precision after it restarts
/// (`…:11.587258009+00:00` becomes `…:11+00:00`), and that is no reason to
/// refuse the machine the caller looked at.
fn same_instant(listed: Option<&str>, want: &str) -> bool {
    let Some(listed) = listed else { return false };
    match (chrono::DateTime::parse_from_rfc3339(listed), chrono::DateTime::parse_from_rfc3339(want)) {
        (Ok(a), Ok(b)) => a.timestamp() == b.timestamp(),
        _ => listed == want,
    }
}

/// `DELETE /deployments/:id/adoptions/:sandbox_id` — forget an adoption and
/// hand the VM back exactly as it is. Never calls the daemon.
async fn release_vm(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path((id, sandbox_id)): Path<(String, String)>,
) -> Response {
    if !adoption_authorized(&caller) {
        return forbidden("adoption needs an unconfined admin credential");
    }
    let _change = state.registry.change_guard().await;
    let Some(d) = state.registry.get(&id) else {
        return err(StatusCode::NOT_FOUND, format!("no deployment {id:?}")).into_response();
    };
    let Some(adoption) = d.state().adopted.iter().find(|a| a.sandbox_id == sandbox_id).cloned() else {
        return err(StatusCode::NOT_FOUND, format!("deployment {id:?} has not adopted {sandbox_id:?}")).into_response();
    };
    let previous = (*d.state()).clone();
    d.mutate_state(|s| s.adopted.retain(|a| a.sandbox_id != sandbox_id));
    if let Err(e) = state.registry.persist_one(&id) {
        d.set_state(previous);
        tracing::error!(deployment = %id, error = %e, "failed to persist a release; still adopted");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not persist the release; the VM is still adopted").into_response();
    }
    // Out of routing, then unguarded: the order that never routes to a VM
    // app-lb no longer holds, and never leaves a held one unguarded.
    let keep: Vec<_> = d.backends().iter().filter(|b| b.sandbox_id != sandbox_id).cloned().collect();
    d.set_backends(keep);
    state.autoscaler.vms().unprotect(&sandbox_id);
    tracing::info!(deployment = %id, sandbox = %sandbox_id, "released adopted VM untouched");
    // The released VM no longer fills a slot. A pool held at a minimum by it
    // boots a replacement on the next tick, which the caller should hear now.
    let live = d.backends().len() + d.pending().len() + d.state().adopted.len();
    let min = d.spec.scaling.min_replicas as usize;
    let warning = (live < min).then(|| {
        format!(
            "the pool is now below min_replicas {min}; app-lb will boot a replacement — lower \
             min_replicas before releasing to avoid that"
        )
    });
    state.feed.announce(
        &d.spec,
        crate::feed::FeedEventKind::Updated,
        format!("released adopted VM {} ({}) untouched", adoption.sandbox_id, adoption.name),
        now_secs(),
    );
    Json(serde_json::json!({ "released": adoption, "warning": warning })).into_response()
}

fn recovery_authorized(caller: &Caller, spec: &DeploymentSpec) -> bool {
    !matches!(caller, Caller::Ungated)
        && caller.satisfies_in(crate::tokens::AdminScope::Admin, Some(&spec.namespace))
        && caller.may_touch(&spec.id, Some(&spec.namespace))
}

async fn recover_workspace(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>, Json(request): Json<crate::workspace::RecoveryRequest>) -> Response {
    let _writer = state.registry.change_guard().await;
    let Some(d) = state.registry.get(&id) else { return err(StatusCode::NOT_FOUND, "deployment not found").into_response(); };
    if !recovery_authorized(&caller, &d.spec) { return forbidden("authenticated namespace admin required"); }
    let _creates = state.autoscaler.workspace_recovery_guard().await;
    let ws = state.autoscaler.workspaces();
    let _lifecycle = ws.lifecycle_guard().await;
    match ws.admit_recovery(&d, request).await {
        Ok(operation) => (StatusCode::ACCEPTED, Json(operation)).into_response(),
        Err(message) => err(StatusCode::CONFLICT, message).into_response(),
    }
}

async fn get_workspace_recovery(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Path((id, operation_id)): Path<(String, String)>) -> Response {
    let Some(d) = state.registry.get(&id) else { return err(StatusCode::NOT_FOUND, "deployment not found").into_response(); };
    if !recovery_authorized(&caller, &d.spec) { return forbidden("authenticated namespace admin required"); }
    match state.autoscaler.workspaces().recovery(&id, &operation_id) {
        Some(operation) if operation.namespace == d.spec.namespace => Json(operation).into_response(),
        _ => err(StatusCode::NOT_FOUND, "recovery not found in this namespace").into_response(),
    }
}

fn fleet_credential(caller: &Caller, headers: &axum::http::HeaderMap) -> Option<String> {
    // The gate has verified this token and its scope. Only tokens explicitly
    // minted for all servers may travel to configured caller-auth gateways.
    if let Caller::Token(token) = caller {
        return token.fleet.then(|| bearer(headers.get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())).map(str::to_owned)).flatten();
    }
    if !matches!(caller, Caller::Federated(_)) { return None; }
    let session = browser_login::session(headers, &axum::http::Method::GET).ok().flatten();
    bearer(headers.get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()).or(session.as_deref())).map(str::to_owned)
}

async fn fleet_snapshot(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>, headers: axum::http::HeaderMap) -> Response {
    // Never inherit dashboard_auth=false: remote credentials must not turn an
    // open local dashboard into an unauthenticated cross-region inventory.
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return forbidden("authenticated fleet view required");
    }
    // Forward authenticated Heyo identities and all-server app-tokens, never
    // gateway-local app-tokens or Basic passwords.
    let credential = fleet_credential(&caller, &headers);
    let snapshot = state.views.as_ref().map(|views| views.snapshot());
    let fleet = snapshot.as_ref().and_then(|s| s.fleet.as_ref());
    let observations = match fleet {
        Some(fleet) => fleet.observe(credential.as_deref()).await,
        None => Vec::new(),
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({
        "configured": fleet.is_some(), "gateways": observations,
    }))).into_response()
}

#[derive(Default, Deserialize)]
struct FleetQuery {
    namespace: Option<String>,
    #[serde(default)]
    offset: usize,
}

/// Who may read a fleet rollup, and with which credentials. A fleet-wide
/// caller reads everything. A caller without fleet coverage must name a
/// namespace it may view, and is then served only by gateways that take its own
/// Heyo identity: service credentials are never spent on its behalf.
fn fleet_reach(caller: &Caller, namespace: Option<&str>) -> Result<crate::fleet::Reach, Response> {
    if matches!(caller, Caller::Ungated) { return Err(forbidden("authenticated fleet view required")); }
    if namespace.is_some_and(|ns| !crate::config::is_valid_namespace(ns)) {
        return Err(err(StatusCode::BAD_REQUEST, "invalid namespace").into_response());
    }
    if caller.covers_fleet() { return Ok(crate::fleet::Reach::Fleet); }
    match namespace {
        Some(ns) if caller.reaches_namespace(ns) && caller.satisfies_in(crate::tokens::AdminScope::View, Some(ns)) =>
            Ok(crate::fleet::Reach::CallerOnly),
        Some(_) => Err(forbidden("this credential cannot view that namespace")),
        None => Err(forbidden("authenticated fleet view required; name a namespace with ?namespace=")),
    }
}

fn fleet_namespace(query: &FleetQuery) -> Option<&str> {
    query.namespace.as_deref().map(str::trim).filter(|ns| !ns.is_empty())
}

/// `GET /fleet/deployments` — namespace × deployment rows with a cell per
/// gateway. Observations only; nothing here places or scales anything.
async fn fleet_deployments(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    headers: axum::http::HeaderMap, Query(query): Query<FleetQuery>) -> Response {
    let namespace = fleet_namespace(&query);
    let reach = match fleet_reach(&caller, namespace) { Ok(r) => r, Err(refused) => return refused };
    let credential = fleet_credential(&caller, &headers);
    let snapshot = state.views.as_ref().map(|views| views.snapshot());
    let Some(fleet) = snapshot.as_ref().and_then(|s| s.fleet.as_ref()) else {
        return ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({"configured":false}))).into_response();
    };
    let workloads = fleet.workloads(namespace, reach, credential.as_deref()).await;
    let mut body = serde_json::to_value(&workloads).unwrap_or_default();
    if let Some(map) = body.as_object_mut() {
        map.insert("configured".into(), true.into());
        map.insert("fleet_view".into(), (reach == crate::fleet::Reach::Fleet).into());
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// `GET /fleet/gateways/:id/metrics` — one allowlisted page of one gateway,
/// through this origin. Guest addresses only for fleet-wide callers.
async fn fleet_gateway_metrics(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    headers: axum::http::HeaderMap, Path(id): Path<String>, Query(query): Query<FleetQuery>) -> Response {
    let namespace = fleet_namespace(&query);
    let reach = match fleet_reach(&caller, namespace) { Ok(r) => r, Err(refused) => return refused };
    let credential = fleet_credential(&caller, &headers);
    let snapshot = state.views.as_ref().map(|views| views.snapshot());
    let Some(fleet) = snapshot.as_ref().and_then(|s| s.fleet.as_ref()) else {
        return err(StatusCode::NOT_FOUND, "no fleet is configured").into_response();
    };
    match fleet.gateway_detail(&id, namespace, query.offset, reach, credential.as_deref()).await {
        None => err(StatusCode::NOT_FOUND, "no such gateway").into_response(),
        Some(Err(e @ crate::fleet::SERVICE_CREDENTIAL_REFUSED)) => forbidden(e),
        Some(Err(e)) => err(StatusCode::BAD_GATEWAY, e).into_response(),
        Some(Ok(detail)) => ([(header::CACHE_CONTROL, "no-store")], Json(detail)).into_response(),
    }
}

/// `GET /fleet/obs/:host/*rest` — one read from fleet member `host`'s own
/// app-obs, for a per-host collector gathering a fleet-wide answer.
///
/// The fleet layer forwards the call to `host` (one hop), and that member
/// answers it here from its own app-obs on loopback, with the service token
/// in the obs plugin's fleet record. So no app-obs listens beyond loopback,
/// and the caller's credential never reaches one. Fleet-wide callers only:
/// the answer is unnarrowed. Reads only, from an allowlist of app-obs's JSON
/// routes ([`obs_shard_path`]); the query string passes through, since
/// app-obs parses it as typed parameters and nothing else.
async fn fleet_obs_shard(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path((host, rest)): Path<(String, String)>,
    uri: axum::http::Uri,
) -> Response {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return forbidden("authenticated fleet view required");
    }
    let Some(fleet) = state.fleet_admin.as_ref() else {
        return err(StatusCode::NOT_FOUND, "this app-lb is not in a fleet").into_response();
    };
    if host != fleet.host() {
        // Reached only with fleet hops off: on, the fleet layer forwarded it.
        return err(
            StatusCode::NOT_FOUND,
            format!("fleet member {host} is not this host ({}), and fleet hops are off", fleet.host()),
        )
        .into_response();
    }
    let Some(path) = obs_shard_path(&rest) else {
        return err(StatusCode::NOT_FOUND, "not an app-obs read this relay serves").into_response();
    };
    let path_and_query = match uri.query() {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path,
    };
    match state.plugins.shard_get("obs", &path_and_query).await {
        Some(response) => response,
        None => err(StatusCode::CONFLICT, "the obs plugin is switched off").into_response(),
    }
}

/// The app-obs path `rest` names, if it is one of the reads
/// [`fleet_obs_shard`] relays: the fleet list, one deployment, its logs, and
/// the security record, each fleet-wide or under `ns/<ns>/`; and fleet-wide only,
/// `healthz`, whose `x-heyo-revision` is how a release verifies one member's
/// collector. Every segment
/// is a plain name, so nothing can climb out of app-obs's API.
fn obs_shard_path(rest: &str) -> Option<String> {
    let segs: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    let plain = |s: &&str| {
        !s.is_empty()
            && *s != "."
            && *s != ".."
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'))
    };
    if !segs.iter().all(plain) {
        return None;
    }
    let api = match segs.as_slice() {
        ["ns", _, api @ ..] => api,
        api => api,
    };
    let allowed = matches!(
        api,
        ["api", "fleet"]
            | ["api", "deployments", _]
            | ["api", "deployments", _, "logs" | "errors"]
            | ["api", "security", "events" | "summary"]
    ) || (segs.first() != Some(&"ns") && matches!(api, ["api", "platform-status"] | ["healthz"]));
    allowed.then(|| format!("/{}", segs.join("/")))
}

/// `GET /fleet/network` — region → gateway → deployments → VMs, with ingress
/// addresses and guest addresses. Fleet-wide callers only.
async fn fleet_network(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    headers: axum::http::HeaderMap) -> Response {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return forbidden("authenticated fleet view required");
    }
    let credential = fleet_credential(&caller, &headers);
    let snapshot = state.views.as_ref().map(|views| views.snapshot());
    let Some(fleet) = snapshot.as_ref().and_then(|s| s.fleet.as_ref()) else {
        return err(StatusCode::NOT_FOUND, "no fleet is configured").into_response();
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(fleet.network(credential.as_deref()).await)).into_response()
}

/// `GET /usage` — cumulative billable traffic per (deployment, namespace,
/// account) series. app-lb counts; the caller prices. Fleet-wide callers only,
/// and never an ungated app-lb: the report names every metered account.
async fn usage_report(State(state): State<AdminState>, caller: Option<axum::Extension<Caller>>) -> Response {
    let fleet_wide = caller.is_some_and(|axum::Extension(c)| !matches!(c, Caller::Ungated) && c.covers_fleet());
    if !fleet_wide {
        return forbidden("authenticated fleet view required");
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(state.metrics.usage().report())).into_response()
}

async fn require_fleet_view(State(state): State<AdminState>, req: Request, next: Next) -> Response {
    authorize(state, req, next, crate::tokens::AdminScope::View).await
}

#[derive(Default, Deserialize)]
struct ServicesQuery { after: Option<String> }

async fn services_snapshot(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Query(query): Query<ServicesQuery>) -> Response {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return forbidden("authenticated fleet view required");
    }
    let snapshot = state.views.as_ref().map(|views| views.snapshot());
    let Some(control) = snapshot.as_ref().and_then(|s| s.control_plane.as_ref()) else {
        return ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({"configured":false}))).into_response();
    };
    match control.inventory(query.after.as_deref()).await {
        Ok(inventory) => ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({
            "configured":true,"inventory":inventory,
        }))).into_response(),
        Err(error) => err(StatusCode::SERVICE_UNAVAILABLE, error).into_response(),
    }
}

async fn view_configuration(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>) -> Response {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() { return forbidden("authenticated fleet admin required"); }
    let Some(views) = &state.views else { return err(StatusCode::SERVICE_UNAVAILABLE, "view store unavailable").into_response(); };
    let mut body = serde_json::to_value(&*views.snapshot()).unwrap_or_default();
    let sync = state.token_sync.lock().map(|s| s.clone()).unwrap_or_default();
    if let Some(body) = body.as_object_mut() {
        body.insert("token_sync".into(), serde_json::to_value(sync).unwrap_or_default());
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// Seconds between pulls of the token authority's fleet tokens: how long a
/// fleet token minted or revoked at the control plane takes to reach a server.
const TOKEN_SYNC_SECS: u64 = 10;

/// The last pull, for `GET /control-plane/config`. A server keeps serving its
/// last mirror while pulls fail, so how stale it is has to be visible somewhere.
#[derive(Clone, Default, Serialize)]
struct TokenSyncStatus {
    /// The bound authority's id, or `None` when this server mirrors nothing.
    authority: Option<String>,
    /// Fleet tokens currently mirrored.
    tokens: usize,
    last_attempt_at: Option<u64>,
    last_success_at: Option<u64>,
    error: Option<String>,
}

/// `GET /fleet/tokens` — this control plane's fleet tokens, verifiers included,
/// for the servers that name it as their token authority. Never secrets.
async fn fleet_tokens_export(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>) -> Response {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return forbidden("authenticated fleet view required");
    }
    if !state.views.as_ref().is_some_and(|v| v.snapshot().fleet.is_some()) {
        return err(StatusCode::CONFLICT, "this app-lb has no gateways configured, so it is not a token authority").into_response();
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(state.tokens.fleet_export(now_secs()))).into_response()
}

/// One pull from the token authority. A failure keeps the last mirror; an
/// unbound authority drops it.
async fn sync_fleet_tokens(state: &AdminState) {
    let authority = state.views.as_ref().and_then(|v| v.snapshot().token_authority.clone());
    let now = now_secs();
    let Some(authority) = authority else {
        match state.tokens.clear_mirror() {
            Ok(true) => tracing::info!("token authority unconfigured; fleet tokens no longer accepted"),
            Ok(false) => {}
            Err(e) => tracing::error!(error = %e, "cannot remove the fleet token mirror"),
        }
        if let Ok(mut status) = state.token_sync.lock() { *status = TokenSyncStatus::default(); }
        return;
    };
    let result = match authority.fleet_tokens().await {
        Ok((id, export)) => state.tokens.replace_mirror(&id, export).map(|changed| (id, changed)).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let (mirrored_from, count) = state.tokens.mirror_status();
    let Ok(mut status) = state.token_sync.lock() else { return };
    status.last_attempt_at = Some(now);
    status.tokens = count;
    match result {
        Ok((id, changed)) => {
            if changed { tracing::info!(authority = %id, tokens = count, "fleet tokens updated"); }
            status.authority = Some(id);
            status.last_success_at = Some(now);
            status.error = None;
        }
        Err(e) => {
            // Only log a change of state, not every failed pull.
            if status.error.as_deref() != Some(e.as_str()) {
                tracing::warn!(error = %e, mirrored = count, "fleet token pull failed; keeping the last mirror");
            }
            status.authority = mirrored_from.or(status.authority.take());
            status.error = Some(e);
        }
    }
}

async fn configure_views(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>,
    Json(request): Json<crate::fleet::ConfigureViews>) -> Response {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() { return forbidden("authenticated fleet admin required"); }
    let Some(views) = &state.views else { return err(StatusCode::SERVICE_UNAVAILABLE, "view store unavailable").into_response(); };
    match views.configure(request) {
        Ok(snapshot) => ([(header::CACHE_CONTROL, "no-store")], Json(snapshot)).into_response(),
        Err((status, message)) => err(status, message).into_response(),
    }
}

fn router(state: AdminState) -> Router {
    // The dashboard view + its data source are always behind the optional gate.
    let view = Router::new()
        // The landing page. Same tier as the dashboard: it lists every hostname
        // this app-lb routes, which is the same inventory `/metrics` exposes.
        .route("/", get(directory))
        .route("/metrics", get(metrics_snapshot))
        .route("/capacity", get(capacity))
        .route("/dashboard", get(dashboard))
        // View tier, not CRUD: the dashboard is its consumer, so the browser's
        // cached view credentials have to work. It must never be ungated — it
        // enumerates attacker addresses and the probes that reached the fleet —
        // and this group is the one that is gated whenever a password is set.
        .route("/security", get(security_snapshot))
        // Billable traffic per deployment and owner. View tier so the platform's
        // view-scoped fleet credential can read it, but fleet-wide callers only:
        // it names every account this app-lb meters.
        .route("/usage", get(usage_report))
        // The console that reads it. View tier for the same reason the dashboard
        // is: it renders `/security`, so it must work with whatever credentials
        // the browser already has. The buttons on it post to the CRUD tier and
        // will be refused for a view-only caller — which is the intended split,
        // and the page says so rather than failing silently.
        .route("/siem", get(siem_console))
        // The disk inventory and the console that renders it, on the same tier
        // and for the same reason. Reading what is on the host is a view-tier
        // question; every route that *changes* it is on the CRUD side below.
        .route("/disks", get(disks))
        // View tier beside `/feeds`, and for a narrower reason than that one:
        // it names only namespaces whose deployments the caller can already
        // list, so it is the directory's own information regrouped.
        .route("/namespaces", get(namespaces))
        .route("/namespaces/:name/private-networks", get(private_networks::list))
        .route("/namespaces/:name/private-networks/:id", get(private_networks::get))
        // View tier, and it narrows itself to the caller's namespaces exactly as
        // `/namespaces` does — a scoped token gets its own providers rather than
        // a 403. The item reads and every write are on the CRUD side below.
        .route("/auth-providers", get(list_auth_providers))
        // The dashboard's "Get started" card. View tier, and it answers only
        // about a namespace the caller reaches; nothing in it is a secret.
        .route("/onboarding", get(onboarding))
        .route("/feeds", get(feeds_index))
        .route("/feeds/:namespace", get(feed_rss))
        // Where DNS should point. View tier: it is the answer to "what do I
        // put in the A record", which anyone who can read the directory of
        // hostnames may as well know.
        .route("/ingress", get(ingress))
        .route("/storage", get(storage_console))
        // The plugin console and the list it renders. Fleet-wide, like the
        // disk console: a plugin is a host-level capability, not a
        // deployment's.
        .route("/plugins", get(plugins_console))
        .route("/api/plugins", get(list_plugins))
        .route("/api/plugins/:id", get(get_plugin))
        .route("/api/plugins/:id/installs", get(plugin_installs))
        // heyvm's image catalog. Fleet-wide, like the disk inventory beside it.
        .route("/images", get(list_images))
        // A namespace's plugins: what it has installed, and the installed
        // plugins' own pages. Walled by the namespace in the path (see
        // `decide_access`), so a namespace token reaches these for its own
        // namespace. Every `GET` is view tier; the methods that change
        // something are on the CRUD side below.
        .route("/namespaces/:name/tunnels", get(namespace_tunnels))
        .route("/namespaces/:name/plugins", get(namespace_plugins))
        .route("/namespaces/:name/plugins/:id", get(namespace_plugin))
        .route("/namespaces/:name/plugins/:id/*rest", get(namespace_plugin_surface))
        // The pages over those: the namespace's plugin list and one plugin's
        // framed dashboard. A prefix of their own, so nothing here can
        // shadow a path on a plugin's surface.
        .route("/namespaces/:name/plugin-console", get(namespace_plugin_console))
        .route("/namespaces/:name/plugin-console/:id", get(namespace_plugin_frame))
        // The namespace's corner of the global artifact store. Reads are view
        // tier, walled by the namespace in the path; the writes are on the
        // CRUD side below and also need the whole namespace.
        .route("/namespaces/:name/artifacts", get(namespace_artifacts))
        .route(
            "/namespaces/:name/artifacts/*rest",
            get(read_namespace_artifact).head(read_namespace_artifact),
        )
        // The network topology console. View tier, like the dashboard it sits
        // beside: it renders `/metrics` and `/ingress`, so it must work with
        // the browser's cached view credentials.
        .route("/network", get(network_console));

    // The deployment CRUD API — register/edit/scale/delete/evict, plus the reads
    // that expose the spec (env vars can hold secrets). Gated too iff
    // `admin_auth` is on; otherwise it stays open, as before.
    let crud = Router::new()
        .route("/namespaces/:name/private-networks", post(private_networks::create).layer(axum::extract::DefaultBodyLimit::max(65536)))
        .route("/namespaces/:name/private-networks/:id", put(private_networks::update).delete(private_networks::delete).layer(axum::extract::DefaultBodyLimit::max(65536)))
        .route("/namespaces/:name/private-networks/:id/reconcile", post(private_networks::reconcile))
        .route("/deployments", post(register).get(list))
        .route("/deployments/:id/rollouts", post(start_rollout))
        .route("/deployments/:id/rollouts/:operation", get(get_rollout))
        .route("/deployments/:id", get(get_one).put(update).delete(deregister))
        .route("/deployments/:id/record", axum::routing::delete(deregister_record))
        .route("/deployments/:id/retired-record", axum::routing::delete(deregister_retired_record))
        .route("/deployments/:id/discovery-status", get(discovery_status))
        .route("/deployments/:id/scaling", patch(scale))
        .route("/deployments/:id/demand/:key", put(put_demand_lease).delete(delete_demand_lease))
        .route("/deployments/:id/wake", post(wake_deployment))
        .route("/deployments/:id/stop", post(stop_deployment))
        .route("/deployments/:id/start", post(start_deployment))
        .route("/deployments/:id/restart", post(restart_deployment))
        .route("/deployments/:id/rolling-restart", post(rolling_restart))
        .route("/deployments/:id/vms/:sandbox_id", delete(evict_vm))
        .route(
            "/deployments/:id/upstreams/:upstream/drain",
            put(drain_upstream).delete(uncordon_upstream),
        )
        // CRUD-tier on purpose: running a command in a VM is at least as
        // powerful as editing the spec that boots it.
        .route("/deployments/:id/exec", post(exec))
        .route(
            "/deployments/:id/operations",
            post(start_operation).get(list_operations),
        )
        .route(
            "/deployments/:id/operations/:op_id",
            get(get_operation).delete(cancel_operation),
        )
        .route(
            "/deployments/:id/files",
            get(read_guest_file)
                .put(write_guest_file)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::guest_files::MAX_WRITE_BYTES + 1024,
                )),
        )
        .route(
            "/deployments/:id/transfers",
            post(create_transfer).get(list_transfers),
        )
        .route(
            "/deployments/:id/transfers/:tid",
            get(get_transfer).delete(delete_transfer),
        )
        .route(
            "/deployments/:id/transfers/:tid/apply",
            post(apply_transfer),
        )
        .route("/deployments/:id/shell", get(shell))
        .route("/deployments/:id/vms/:sandbox_id/logs/stream", get(vm_log_stream))
        // Grouped with the CRUD routes so it inherits the `APP_LB_ADMIN_AUTH`
        // gate: it reports which hostnames app-lb holds keys for.
        .route("/certs", get(certs))
        // Blocking traffic is a mutation with more blast radius than most of the
        // ones above it, so it belongs on this side of the gate. Reads live on
        // `GET /security` with the alerts, which is why there is no `get` here.
        .route("/security/rules", post(create_rule))
        .route("/security/rules/:id", patch(patch_rule).delete(delete_rule))
        // Disk mutations. `DELETE /disks/:id` deletes gigabytes with no undo,
        // which puts it firmly on this side of the gate — it is the single most
        // destructive route app-lb exposes. `/disks/sweep` is registered as a
        // static segment and so cannot be reached by naming a sandbox `sweep`;
        // matchit prefers a literal over a parameter.
        .route("/disks/sweep", post(sweep_disks))
        // Also a static segment, shadowing any sandbox literally named
        // `purge-orphans` — the same trade `/disks/sweep` already makes.
        .route("/disks/purge-orphans", post(purge_orphan_disks))
        .route("/disks/:id", patch(patch_disk).delete(purge_disk))
        .route("/disks/:id/archive", post(archive_disk))
        // Secrets: write-only by design. `GET` returns key *names*, never values.
        // CRUD-tier: a workflow object decides what gets built and on whose
        // hardware, which is at least as consequential as a deployment spec.
        .route("/workflows", post(put_workflow).get(list_workflows))
        .route(
            "/workflows/:id",
            get(get_workflow).put(replace_workflow).delete(delete_workflow),
        )
        .route("/secrets", post(put_secret).get(list_secrets))
        .route(
            "/secrets/:id",
            get(get_secret)
                .put(replace_secret)
                .patch(patch_secret)
                .delete(delete_secret),
        )
        // Jobs. `build` runs `git` and `docker` on this host and `update` runs
        // the deployment's own commands, which is why they belong firmly on the
        // gated side of the API. One history covers both kinds: they have the
        // same lifecycle, and "what happened to this deployment lately?" should
        // have one answer.
        .route("/deployments/:id/build", post(start_build))
        .route("/deployments/:id/pull", post(start_pull))
        .route("/deployments/:id/publish-image", post(publish_image))
        .route("/deployments/:id/mounts/pull", post(start_mount_pull))
        .route("/deployments/:id/update", post(start_update))
        .route("/deployments/:id/update/rollouts", get(host_update_snapshot).post(start_host_rollout))
        .route("/deployments/:id/update/rollouts/:operation", get(get_host_rollout))
        .route("/deployments/:id/update/bootstrap/:operation", get(get_host_bootstrap))
        .route("/deployments/:id/jobs", get(deployment_jobs))
        .route("/jobs", get(list_jobs))
        .route("/jobs/:job_id", get(get_job))
        // App-tokens. Firmly CRUD-tier: minting one is minting a credential, so
        // the route that does it must be at least as protected as the things the
        // credential can reach.
        // Declaring and undeclaring namespaces. CRUD tier; the handlers add the
        // fleet-scope requirement the gate cannot express, because `GET
        // /namespaces` is a view-tier route that narrows itself and the gate
        // matches on path, not method.
        .route("/namespaces", post(create_namespace))
        .route("/namespaces/:name", delete(delete_namespace))
        .route("/namespaces/:name/owner", put(set_namespace_owner))
        .route(
            "/namespaces/:name/tunnels/:tunnel",
            put(register_tunnel).delete(release_namespace_tunnel),
        )
        // Auth providers. `POST` shares its path with the view-tier list above,
        // exactly as `/namespaces` does; the item read sits here beside its
        // delete so one path lives on one tier. The item GET is CRUD-tier out of
        // the same caution that keeps a deployment spec there.
        .route("/auth-providers", post(create_auth_provider))
        .route(
            "/auth-providers/:namespace/:name",
            get(get_auth_provider).delete(delete_auth_provider),
        )
        // Switching a plugin on can open a public hostname onto this host or
        // hand out database credentials, so it is CRUD-tier. The item `PUT`
        // shares its path with the view-tier `GET` above, as `/namespaces` does.
        .route("/api/plugins/:id", put(put_plugin))
        .route("/api/plugins/:id/enable", post(enable_plugin))
        .route("/api/plugins/:id/disable", post(disable_plugin))
        .route("/images/sweep", post(sweep_images))
        .route("/images/:name/offload", post(offload_image))
        .route("/images/:name", axum::routing::delete(delete_image).patch(patch_image))
        .route(
            "/namespaces/:name/plugins/:id",
            put(install_namespace_plugin).delete(uninstall_namespace_plugin),
        )
        .route(
            "/namespaces/:name/plugins/:id/*rest",
            post(namespace_plugin_surface)
                .put(namespace_plugin_surface)
                .patch(namespace_plugin_surface)
                .delete(namespace_plugin_surface),
        )
        .route(
            "/namespaces/:name/artifacts/*rest",
            put(write_namespace_artifact).delete(write_namespace_artifact),
        )
        .route("/tokens", post(mint_token).get(list_tokens))
        .route(
            "/tokens/:id",
            get(get_token).patch(patch_token).delete(revoke_token),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(),retirement_admission));

    // `route_layer` runs the auth middleware only for the routes it wraps, so a
    // 404 elsewhere never triggers a challenge. `/healthz` is always open.
    //
    // Two layers rather than one, because the tiers want different scopes: a
    // `view` token may read `/metrics`, and only an `admin` one may reach the
    // CRUD routes. When `gate_admin` is off the CRUD routes carry no layer at
    // all — the pre-existing behaviour, and what `main()` warns loudly about.
    let (crud, open) = if state.gate_admin {
        (
            crud.route_layer(middleware::from_fn_with_state(
                state.clone(),
                require_crud_auth,
            )),
            Router::new(),
        )
    } else {
        (Router::new(), crud)
    };
    let view = view.route_layer(middleware::from_fn_with_state(state.clone(), retirement_admission))
        .route_layer(middleware::from_fn_with_state(
        state.clone(),
        require_view_auth,
    ));

    // Self-introspection, on its own layer because it is the only route with no
    // tier requirement at all. It is never folded into `view`: `gate_view` off
    // would then make it answer `Ungated` to callers who did present a token,
    // which is the one answer it must never give wrongly.
    let whoami = Router::new()
        .route("/whoami", get(whoami))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_any_credential,
        ));

    // Unlike legacy CRUD, explicit data recovery is never available ungated.
    let recovery = Router::new()
        .route("/deployments/:id/rollouts/:operation/resume", post(resume_rollout))
        .route("/deployments/:id/rollouts/:operation/cleanup", post(recover_rollout_cleanup))
        .route("/deployments/:id/adoptions", get(list_adoptions).post(adopt_vm))
        .route("/deployments/:id/adoptions/:sandbox_id", delete(release_vm))
        .route("/deployments/:id/retirement", get(retirement_status).post(retire_deployment))
        .route("/deployments/:id/workspace/recoveries", post(recover_workspace))
        .route("/deployments/:id/workspace/recoveries/:operation_id", get(get_workspace_recovery))
        .route_layer(middleware::from_fn_with_state(state.clone(),retirement_admission))
        // DiskStore holds the retirement lease itself. Taking it twice can
        // deadlock when a retirement writer queues between the two reads.
        .route("/deployments/:id/disks/:sandbox_id", delete(purge_deployment_disk))
        .route("/deployments/:id/disks/:sandbox_id/tombstone", get(disk_tombstone_status).post(admit_disk_tombstone))
        .route("/deployments/:id/erasure", post(erase_company).get(company_deletion_status))
        .route("/company-deletions/reconcile", post(reconcile_company_deletions))
        .route("/company-deletions/archive-receipt", post(record_company_archive_receipt))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_crud_auth));

    let regional = Router::new()
        .route("/deployments/:id/regional-probe",post(regional_probe))
        .route("/deployments/:id/regional-active-probe",post(regional_active_probe))
        .route("/deployments/:id/route-handoff",post(prepare_route_handoff).get(inspect_route_handoff))
        .route("/deployments/:id/route-handoff/commit",post(commit_route_handoff))
        .route_layer(middleware::from_fn_with_state(state.clone(),retirement_admission))
        .route_layer(middleware::from_fn_with_state(state.clone(),require_crud_auth));

    // A fleet host's lifecycle (drain, maintenance, restore). Never ungated.
    let fleet_hosts = Router::new()
        .route("/fleet-hosts", get(list_fleet_hosts))
        .route("/fleet-hosts/:host", put(set_fleet_host_state))
        // app-obs's alert rules, and its evaluator's lease and send records.
        .route("/fleet/obs-alerts", get(list_obs_alerts))
        .route("/fleet/obs-alerts/:id", put(put_obs_alert).delete(delete_obs_alert))
        .route("/fleet/obs-alerts/:id/fired", post(claim_obs_alert))
        .route("/fleet/obs-alerts-lease", post(obs_alerts_lease))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_crud_auth));

    let fleet = Router::new()
        .route("/fleet", get(fleet_snapshot))
        .route("/fleet/deployments", get(fleet_deployments))
        .route("/fleet/gateways/:id/metrics", get(fleet_gateway_metrics))
        .route("/fleet/network", get(fleet_network))
        .route("/fleet/obs/:host/*rest", get(fleet_obs_shard))
        .route("/fleet/tokens", get(fleet_tokens_export))
        .route("/services", get(services_snapshot))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_fleet_view));

    let views = Router::new()
        .route("/control-plane/config", get(view_configuration).put(configure_views))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_crud_auth));

    let releases = Router::new()
        .route("/releases", get(release_console::page))
        .route("/api/releases/:resource", get(release_console::api).post(release_console::api))
        .layer(axum::extract::DefaultBodyLimit::max(8192))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_crud_auth));

    let vm_recovery = Router::new()
        .route("/vm-recovery", get(vm_recovery_console::page))
        .route("/api/vm-recovery/:vm/:resource", get(vm_recovery_console::api).post(vm_recovery_console::api).put(vm_recovery_console::api))
        .route("/api/vm-recovery/:vm/recoveries/:operation", get(vm_recovery_console::status))
        .layer(axum::extract::DefaultBodyLimit::max(8192))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_crud_auth));

    // Each plugin's own routes, under `/api/plugins/<id>/…`, on the same two
    // tiers. They carry no state of ours, so the gate goes on them here and
    // they are merged after `with_state` below.
    let (plugin_view, plugin_crud) = state.plugins.routers();
    let plugin_view = if plugin_view.has_routes() {
        plugin_view.route_layer(middleware::from_fn_with_state(state.clone(), require_view_auth))
    } else {
        plugin_view
    };
    let plugin_crud = if plugin_crud.has_routes() && state.gate_admin {
        plugin_crud.route_layer(middleware::from_fn_with_state(state.clone(), require_crud_auth))
    } else {
        plugin_crud
    };

    // Routes the services behind plugins call, under
    // `/api/plugins/<id>/machine/…`. Deliberately outside every gate above:
    // the caller holds the plugin's own token, not an app-lb credential, and
    // each route checks it itself. See `Plugin::machine_routes`.
    let plugin_machine = state.plugins.machine_router();

    let fleet_layer_state = state.clone();
    Router::new()
        .route("/healthz", get(healthz))
        // Embedded static assets contain no fleet state. Sign-in needs them
        // before the browser has a credential; inventory stays behind its gate.
        .route("/__ui/*path", get(ui_asset))
        .route("/login", get(browser_login::page).post(browser_login::login)
            .layer(axum::extract::DefaultBodyLimit::max(8192)))
        .route("/login/handoff", post(browser_login::handoff)
            .layer(axum::extract::DefaultBodyLimit::max(8192)))
        .route("/logout", post(browser_login::logout))
        // One-time transfer URLs. The token in the path is the credential, so
        // these sit outside every gate, with no body limit: the upload is
        // capped by the transfer's own max_bytes as it streams.
        .route(
            "/transfers/:token",
            get(transfer_get)
                .put(transfer_put)
                .layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .merge(releases)
        .merge(vm_recovery)
        .merge(views)
        .merge(fleet)
        .merge(fleet_hosts)
        .merge(regional)
        .merge(recovery)
        .merge(view)
        .merge(whoami)
        .merge(crud)
        .merge(open)
        .with_state(state)
        .merge(plugin_view)
        .merge(plugin_crud)
        .merge(plugin_machine)
        .layer(middleware::from_fn_with_state(fleet_layer_state.clone(), fleet_admission))
        // Outermost: a call that belongs to another host goes there before
        // this host's admission, gates or store state are consulted. The home
        // host runs all of them itself.
        .layer(middleware::from_fn_with_state(fleet_layer_state, fleet_forward))
}

/// Fleet mode: answer here, forward once to the host that owns the call, or
/// merge every member's answer (`fleet_admin`).
async fn fleet_forward(
    State(state): State<AdminState>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    match state.fleet_admin.clone() {
        Some(admin) => {
            if admin.may_leave(&req)
                && let Err(refused) = fleet_credential_check(&state, &req).await
            {
                return refused;
            }
            admin.handle(req, next).await
        }
        None => next.run(req).await,
    }
}

/// A deployment is registered, and changed, on the host that runs it — or
/// that will: until fleet hosts forward to each other (phase 6), registering
/// one here for another host would have this host write a record it has no
/// way to act on, and the same id is refused while another host holds it.
#[allow(clippy::result_large_err)]
fn check_placement(state: &AdminState, spec: &DeploymentSpec) -> Result<(), Response> {
    if !state.registry.placed_here(spec) {
        let home = spec.placement.as_ref().and_then(|p| p.home.clone()).unwrap_or_default();
        return Err(err(
            StatusCode::CONFLICT,
            format!("{} is placed on {home}; register and change it there", spec.id),
        )
        .into_response());
    }
    if let Some(theirs) = state.registry.foreign().get(&spec.id) {
        let home = theirs.placement.as_ref().and_then(|p| p.home.clone()).unwrap_or_default();
        return Err(err(
            StatusCode::CONFLICT,
            format!("{} is a fleet deployment placed on {home}; change it there", spec.id),
        )
        .into_response());
    }
    Ok(())
}

/// Whether a request changes fleet state: a mutation of anything the fleet
/// store holds. Sign-in, a sandbox's shell, regional probes and the
/// host-local surfaces (disks, images) are not, and keep working while the
/// store is away.
fn mutates_fleet_state(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    const FLEET: &[&str] = &[
        "/deployments",
        "/namespaces",
        "/auth-providers",
        "/workflows",
        "/secrets",
        "/tokens",
        "/security",
        "/api/plugins",
        "/fleet-hosts",
        "/fleet/obs-alerts",
    ];
    const HOST: &[&str] = &["/exec", "/shell", "/regional-probe", "/regional-active-probe"];
    // Routes that act on a VM on this host, matched by the segment after the
    // deployment id rather than by suffix: `DELETE …/operations/op_1` ends in
    // an id, not in `/operations`, and is no more a fleet write than its POST.
    const HOST_SEGMENTS: &[&str] = &["exec", "shell", "operations", "files", "transfers"];
    let host_segment = path
        .strip_prefix("/deployments/")
        .and_then(|rest| rest.split('/').nth(1))
        .is_some_and(|segment| HOST_SEGMENTS.contains(&segment));
    FLEET.iter().any(|p| {
        let base = p.trim_end_matches('/');
        path == base || path.strip_prefix(base).is_some_and(|rest| rest.starts_with('/'))
    }) && !HOST.iter().any(|h| path.ends_with(h))
        && !host_segment
        && !path.contains("/machine/")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FleetHostState {
    state: String,
}

// ---- app-obs alert rules (`obs_alerts`) ------------------------------------

/// The rule store, for a fleet-wide caller in fleet mode.
#[allow(clippy::result_large_err)]
fn obs_alerts_for(state: &AdminState, caller: &Caller) -> Result<Arc<crate::obs_alerts::ObsAlerts>, Response> {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return Err(forbidden("app-obs alert rules are fleet-wide"));
    }
    state
        .obs_alerts
        .clone()
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "this host is not in fleet mode").into_response())
}

fn obs_alert_error(e: crate::obs_alerts::RuleError) -> Response {
    use crate::obs_alerts::RuleError;
    match e {
        RuleError::BadId => err(StatusCode::BAD_REQUEST, "a rule id is 1–64 letters, digits, '-' or '_'").into_response(),
        RuleError::BadBody(why) => err(StatusCode::BAD_REQUEST, why).into_response(),
        RuleError::Exists => err(StatusCode::CONFLICT, "a rule with that id exists").into_response(),
        RuleError::Store(e) => err(StatusCode::SERVICE_UNAVAILABLE, format!("fleet store unavailable: {e}")).into_response(),
    }
}

/// `GET /fleet/obs-alerts` — every app-obs alert rule, as app-obs stored it.
async fn list_obs_alerts(State(state): State<AdminState>, axum::Extension(caller): axum::Extension<Caller>) -> Response {
    let alerts = match obs_alerts_for(&state, &caller) {
        Ok(a) => a,
        Err(r) => return r,
    };
    match alerts.list() {
        Ok(rules) => Json(rules).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, format!("could not read the rules: {e}")).into_response(),
    }
}

/// `PUT /fleet/obs-alerts/:id` — store a rule. `If-None-Match: *` creates
/// only, answering 409 if the rule exists (how app-obs imports its old file
/// without overwriting a rule changed since).
async fn put_obs_alert(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let alerts = match obs_alerts_for(&state, &caller) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let create_only = headers
        .get(axum::http::header::IF_NONE_MATCH)
        .is_some_and(|v| v.as_bytes() == b"*");
    match alerts.put(&id, &body, create_only) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => obs_alert_error(e),
    }
}

/// `DELETE /fleet/obs-alerts/:id` — remove a rule. 204 whether or not it was
/// there.
async fn delete_obs_alert(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>,
) -> Response {
    let alerts = match obs_alerts_for(&state, &caller) {
        Ok(a) => a,
        Err(r) => return r,
    };
    match alerts.delete(&id) {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => obs_alert_error(e),
    }
}

#[derive(Debug, Deserialize)]
struct ObsAlertClaim {
    /// Start of the minute evaluated, epoch ms.
    minute: i64,
}

/// `POST /fleet/obs-alerts/:id/fired` `{"minute": <ms>}` — claim the
/// notification for a rule and minute. 200 means send it; 409 means it was
/// already claimed (by this or another evaluator) and must not be sent; 404
/// means the rule is gone.
async fn claim_obs_alert(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(body): Json<ObsAlertClaim>,
) -> Response {
    use crate::obs_alerts::Claim;
    let alerts = match obs_alerts_for(&state, &caller) {
        Ok(a) => a,
        Err(r) => return r,
    };
    match alerts.claim(&id, body.minute) {
        Ok(Claim::Claimed) => Json(serde_json::json!({"claimed": true})).into_response(),
        Ok(Claim::AlreadySent) => err(StatusCode::CONFLICT, "already claimed for this minute").into_response(),
        Ok(Claim::NoRule) => err(StatusCode::NOT_FOUND, "no such rule").into_response(),
        Err(e) => obs_alert_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ObsAlertsLeaseRequest {
    /// The epoch the caller holds, to renew; absent to acquire.
    #[serde(default)]
    epoch: Option<u64>,
}

/// `POST /fleet/obs-alerts-lease` `{"epoch"?}` — take or renew the alert
/// evaluator's lease for this host's app-obs. 200 `{epoch, ttl_ms}` while
/// it is this host's; 409 while another host's app-obs holds it. The lease
/// lasts `ttl_ms` from the call, so it lapses soon after its app-obs stops
/// renewing it, whatever app-lb is doing.
async fn obs_alerts_lease(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    body: Option<Json<ObsAlertsLeaseRequest>>,
) -> Response {
    if let Err(r) = obs_alerts_for(&state, &caller) {
        return r;
    }
    let Some(fleet) = state.fleet_store.clone() else {
        return err(StatusCode::NOT_FOUND, "this host is not in fleet mode").into_response();
    };
    let pg = fleet.pg();
    let ttl = crate::fleet_sync::LEASE_TTL;
    let lease = crate::obs_alerts::LEASE;
    let held = match body.and_then(|Json(b)| b.epoch) {
        Some(epoch) => match pg.renew(lease, epoch, ttl).await {
            Ok(true) => Ok(Some(epoch)),
            Ok(false) => pg.acquire(lease, ttl).await,
            Err(e) => Err(e),
        },
        None => pg.acquire(lease, ttl).await,
    };
    match held {
        Ok(Some(epoch)) => Json(serde_json::json!({"epoch": epoch, "ttl_ms": ttl.as_millis() as u64})).into_response(),
        Ok(None) => err(StatusCode::CONFLICT, "another host's app-obs evaluates alerts").into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, format!("fleet store unavailable: {e}")).into_response(),
    }
}

/// `GET /fleet-hosts` — the fleet's hosts and their lifecycle states, and,
/// for this host, what a drain is still waiting for.
async fn list_fleet_hosts(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> Response {
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return forbidden("fleet hosts are fleet-wide");
    }
    let (Some(fleet), Some(placer)) = (state.fleet_store.clone(), crate::fleet_placement::placer()) else {
        return err(StatusCode::NOT_FOUND, "this host is not in fleet mode").into_response();
    };
    let live: std::collections::HashSet<String> = fleet.live_members().into_iter().map(|m| m.host).collect();
    let hosts = match fleet.pg().hosts().await {
        Ok(rows) => rows,
        Err(e) => return err(StatusCode::SERVICE_UNAVAILABLE, format!("fleet store unavailable: {e}")).into_response(),
    };
    let me = placer.host().to_string();
    // A drain moves `spread` replicas only; these stay, and are served here.
    let pinned: Vec<String> = state
        .registry
        .deployments()
        .values()
        .filter(|d| d.spec.placement.as_ref().is_none_or(|p| p.mode != crate::config::PlacementMode::Spread))
        .map(|d| d.spec.id.clone())
        .collect();
    let hosts: Vec<serde_json::Value> = hosts
        .into_iter()
        .map(|m| serde_json::json!({
            "host": m.host, "address": m.address, "state": m.state,
            "live": live.contains(&m.host), "heartbeat_age_secs": m.age_secs.round(),
        }))
        .collect();
    ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({
        "this_host": me,
        "hosts": hosts,
        "drain": {
            "spread_replicas_here": placer.spread_replicas(),
            "secs_since_direct_spread_request": placer.quiet_secs(),
            "quiet_secs_before_maintenance": placer.drain_quiet().as_secs(),
            "not_moved_by_a_drain": pinned,
        },
    }))).into_response()
}

/// `PUT /fleet-hosts/:host` `{"state": "draining" | "maintenance" | "active"}`
/// — drain a host (its `spread` replicas move to the active hosts, make
/// before break, and its `/fleet/v1/healthz` answers 503 so DNS health
/// checks withdraw it), or restore it. Any host may set any host's state.
async fn set_fleet_host_state(
    State(state): State<AdminState>,
    axum::Extension(caller): axum::Extension<Caller>,
    Path(host): Path<String>,
    Json(body): Json<FleetHostState>,
) -> Response {
    use crate::fleet_placement::{ACTIVE, DRAINING, MAINTENANCE};
    if matches!(caller, Caller::Ungated) || !caller.covers_fleet() {
        return forbidden("fleet hosts are fleet-wide");
    }
    let Some(fleet) = state.fleet_store.clone() else {
        return err(StatusCode::NOT_FOUND, "this host is not in fleet mode").into_response();
    };
    if ![ACTIVE, DRAINING, MAINTENANCE].contains(&body.state.as_str()) {
        return err(StatusCode::BAD_REQUEST, format!("state must be {ACTIVE:?}, {DRAINING:?} or {MAINTENANCE:?}, not {:?}", body.state)).into_response();
    }
    match fleet.set_host_state(&host, &body.state).await {
        Ok(true) => {
            tracing::info!(%host, state = %body.state, "fleet host state set");
            Json(serde_json::json!({"host": host, "state": body.state})).into_response()
        }
        Ok(false) => err(StatusCode::NOT_FOUND, format!("no fleet host {host:?} has ever joined")).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, format!("fleet store unavailable: {e}")).into_response(),
    }
}

/// Fleet mode only. Refuses a fleet-state mutation up front while the store
/// cannot be written (503), and answers for a write the store refused
/// mid-request whatever the handler made of it: 409 for a conflict with
/// another writer, 503 for an outage or a lease this host does not hold.
/// Handlers report their own write failures as 500, or only log them, and
/// none of that is right once the failure is the fleet's.
async fn fleet_admission(
    State(state): State<AdminState>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    let Some(fleet) = state.fleet_store.clone() else {
        return next.run(req).await;
    };
    if !mutates_fleet_state(req.method(), req.uri().path()) {
        return next.run(req).await;
    }
    if !fleet.writable() {
        let status = fleet.status();
        let reason = status
            .blocked
            .or(status.last_error)
            .unwrap_or_else(|| "not reachable".into());
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("fleet store unavailable: {reason}; this host is serving its last snapshot and accepts no changes until the store is back"),
        )
        .into_response();
    }
    let (response, failure) = crate::fleet_sync::capture(next.run(req)).await;
    match failure {
        None => response,
        Some(crate::fleet_sync::WriteFailure::Conflict(message)) => {
            err(StatusCode::CONFLICT, message).into_response()
        }
        Some(crate::fleet_sync::WriteFailure::Unavailable(message)) => {
            err(StatusCode::SERVICE_UNAVAILABLE, message).into_response()
        }
        Some(crate::fleet_sync::WriteFailure::Fenced(lease)) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("another fleet host holds the {lease:?} lease; this change is that host's to make"),
        )
        .into_response(),
    }
}

#[async_trait]
impl BackgroundService for AdminApi {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let listener = match tokio::net::TcpListener::bind(&self.addr).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(addr = %self.addr, error = %e, "admin API failed to bind");
                return;
            }
        };
        tracing::info!(addr = %self.addr, "admin API listening");
        let sync_state = self.state.clone();
        let mut sync_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(TOKEN_SYNC_SECS));
            loop { tokio::select! {
                _ = tick.tick() => sync_fleet_tokens(&sync_state).await,
                _ = sync_shutdown.changed() => break,
            } }
        });
        let rollouts = self.state.rollouts.clone();
        let mut rollout_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop { tokio::select! {
                _ = tick.tick() => rollouts.tick().await,
                _ = rollout_shutdown.changed() => break,
            } }
        });

        // `into_make_service_with_connect_info` rather than the bare router:
        // without it there is no `ConnectInfo` extension anywhere in the admin
        // plane, so every rejected credential would be recorded with no source
        // address and the brute-force rule could never fire. That failure is
        // silent — the SIEM looks healthy and detects nothing — which is why it
        // is worth a comment rather than just a call.
        //
        // The admin listener defaults to 127.0.0.1, so in the usual deployment
        // this is a loopback address and the *count* is the useful part; the
        // address only means something when the port is exposed directly.
        let served = axum::serve(
            listener,
            router(self.state.clone()).into_make_service_with_connect_info::<SocketAddr>(),
        )
            .with_graceful_shutdown(async move {
                while shutdown.changed().await.is_ok() {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            })
            .await;

        if let Err(e) = served {
            tracing::error!(error = %e, "admin API stopped");
        }
    }
}

// -- self-introspection ------------------------------------------------------

/// `GET /whoami` — what this credential is, and what it may do.
///
/// ## Why this route exists
///
/// A token's scope was, until this route, only readable through `GET /tokens`,
/// which needs `admin`. That is a circular dependency dressed as a permission
/// check: the caller who most needs to know their scope is the one whose scope
/// is too small to look it up, so the only way to answer "why am I getting a
/// 401" was to go and find a *second*, wider credential on another machine. A
/// client could not discover its own reach, and every scope problem therefore
/// presented as an authentication problem — which sends people to rotate a
/// token that was never the issue.
///
/// ## Why it discloses nothing
///
/// Every field describes the credential the caller already holds. There is no
/// registry read, no other token, and no fleet inventory here — `deployments`
/// is the token's own scope list as it was minted, not a list of things that
/// exist. Answering "you are `admin` over `["marketing"]`" tells the holder of
/// that token exactly what it could work out by trying two requests, minus the
/// afternoon.
///
/// The secret is never echoed, for the reason [`MintedToken`] gives: only its
/// hash is kept, and a route that could read one back would undo that.
async fn whoami(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    let now = now_secs();
    // The layer always inserts one; `None` would mean the route was reached
    // without the middleware, which is a wiring bug rather than a caller error.
    let Some(axum::Extension(caller)) = caller else {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "no caller on this request; /whoami was reached without its auth layer",
        )
        .into_response();
    };

    let mut body = serde_json::json!({
        // What kind of credential answered, spelled the way the rest of the API
        // spells them, so "app-token" here and `applb_…` in a header are
        // recognisably the same thing.
        "caller": match &caller {
            Caller::Ungated => "ungated",
            Caller::Operator => "operator",
            Caller::Token(_) => "app-token",
            Caller::Federated(_) => "federated",
        },
        // The two questions a refused request actually raises, answered
        // directly rather than left to be derived from the tier.
        "may": {
            "read_view_routes": caller.satisfies(crate::tokens::AdminScope::View),
            "use_admin_routes": caller.satisfies(crate::tokens::AdminScope::Admin),
        },
        // Whether this credential is confined to a namespace, which is the
        // other half of why a request gets refused and the half that does not
        // show up in the tier at all.
        "fleet": caller.covers_fleet(),
        "confined": caller.confined(),
    });
    // How fresh this host's view of the fleet is, in fleet mode: what a
    // revoked credential still being honoured would come down to.
    if let Some(fleet) = &state.fleet_store {
        body["fleet_store"] = serde_json::to_value(fleet.status()).unwrap_or_default();
    }

    match &caller {
        Caller::Ungated => {
            body["admin_scope"] = "unchecked".into();
            body["detail"] = "this listener has no credential configured, so every request                               is admitted and no scope is checked. APP_LB_DASHBOARD_PASSWORD is                               what turns the gate on."
                .into();
        }
        Caller::Operator => {
            body["admin_scope"] = "admin".into();
            body["detail"] = "the configured Basic credential, which is unscoped by                               definition — it is what mints tokens, so it outranks every                               token it could produce."
                .into();
        }
        Caller::Token(t) => {
            body["admin_scope"] = t.admin.as_str().into();
            body["token"] = serde_json::json!({ "id": t.id, "name": t.name });
            body["namespace"] = t.namespace.clone().into();
            // Verbatim, including `["*"]` and the empty list, because both are
            // meaningful and neither means what it looks like: `*` is every
            // deployment, and empty on a *namespace* token is everything in
            // that namespace rather than nothing.
            body["deployments"] = t.deployments.clone().into();
            body["expires_at"] = t.expires_at.into();
            body["expires_in_secs"] = t.expires_at.map(|e| e.saturating_sub(now)).into();
        }
        Caller::Federated(g) => {
            // A grant has a tier per namespace rather than one tier, so the
            // strongest is reported alongside the map instead of instead of it.
            body["admin_scope"] = if caller.satisfies(crate::tokens::AdminScope::Admin) {
                crate::tokens::AdminScope::Admin.as_str()
            } else if caller.satisfies(crate::tokens::AdminScope::View) {
                crate::tokens::AdminScope::View.as_str()
            } else {
                crate::tokens::AdminScope::None.as_str()
            }
            .into();
            body["subject"] = serde_json::json!({
                "user_id": g.subject.user_id,
                "email": g.subject.email,
                "account_id": g.subject.account_id,
            });
            body["namespaces"] = serde_json::json!(
                g.namespaces
                    .iter()
                    .map(|(ns, scope)| (ns.clone(), scope.as_str()))
                    .collect::<std::collections::BTreeMap<_, _>>()
            );
        }
    }

    // Named here rather than left to the caller to know: the gate in front of a
    // deployment and this API check *different* things, and a caller who has
    // only ever seen one of them will attribute a refusal to the wrong one.
    body["note"] = "A deployment's own gate checks whether this credential admits that                     deployment; it does not check the admin tier. This API checks the                     tier as well. A token can therefore pass a gate and still be refused                     here, and vice versa."
        .into();

    Json(body).into_response()
}

// -- app-tokens --------------------------------------------------------------

/// What `POST /tokens` answers with: the summary, plus the secret.
///
/// The secret appears here and in no other response, ever. There is no endpoint
/// that reads one back, because only its hash is kept — losing a token means
/// minting a replacement and revoking the old one, which is the behaviour you
/// want from a credential anyway.
#[derive(Serialize)]
struct MintedToken {
    #[serde(flatten)]
    summary: crate::tokens::TokenSummary,
    /// Store this now. It cannot be retrieved again.
    token: String,
}

fn token_error(e: crate::tokens::TokenError) -> Response {
    use crate::tokens::TokenError;
    let code = match &e {
        TokenError::NoToken(_) => StatusCode::NOT_FOUND,
        TokenError::EmptyName | TokenError::NameTooLong | TokenError::BadScope(_) => {
            StatusCode::BAD_REQUEST
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(code, e.to_string()).into_response()
}

/// Write the token file, turning a failure into a 500.
///
/// Unlike a deployment write — which logs and carries on, because the running
/// pool is the source of truth — a token that exists in memory but not on disk
/// is a credential that silently stops working at the next restart. The caller
/// is told instead.
/// `Box`ed because axum's `Response` is a large type, and this sits in the
/// `Err` half of a `Result` that several handlers thread through.
fn persist_tokens(state: &AdminState) -> Result<(), Box<Response>> {
    state.tokens.persist().map_err(|e| {
        tracing::error!(path = %state.tokens.path().display(), error = %e, "token file write failed");
        Box::new(
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the token was not saved: {e}"),
            )
            .into_response(),
        )
    })
}

/// The confined caller among those a token route was reached by, if any.
/// The operator, an ungated build and an unconfined token keep the token
/// routes exactly as they were: fleet-wide, with no namespace policy.
fn confined(caller: Option<&Caller>) -> Option<&Caller> {
    caller.filter(|c| c.confined())
}

/// What a namespace-confined caller may mint: a token walled into a namespace
/// it administers, that expires within the tenant cap. Fills in the cap when
/// no lifetime was asked for, so a tenant's token always runs out.
///
/// Nothing else needs checking. A token confined to a namespace can never
/// reach past it whatever its `deployments` say, and administering the whole
/// namespace is already the most any confined credential can hold — so the
/// new token cannot be wider than the one that minted it.
fn confine_new_token(
    caller: &Caller,
    req: &mut crate::tokens::NewToken,
    max_ttl: u64,
) -> Result<(), Response> {
    let ns = req
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|ns| !ns.is_empty())
        .map(str::to_string);
    let Some(ns) = ns else {
        return Err(err(
            StatusCode::FORBIDDEN,
            "a namespace credential mints namespace tokens: set `namespace` to the one you administer",
        )
        .into_response());
    };
    if !caller.administers_namespace(&ns) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("this credential cannot mint tokens for the \"{ns}\" namespace"),
        )
        .into_response());
    }
    req.namespace = Some(ns);
    match req.expires_in_secs {
        None => req.expires_in_secs = Some(max_ttl),
        Some(secs) if secs > max_ttl => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                format!(
                    "a namespace token may live at most {max_ttl} seconds ({} days)",
                    max_ttl / 86_400
                ),
            )
            .into_response());
        }
        Some(_) => {}
    }
    Ok(())
}

/// The same policy for a re-scope: the token must stay in a namespace the
/// caller administers and keep an expiry within the cap from now.
fn confine_token_patch(
    caller: &Caller,
    patch: &crate::tokens::TokenPatch,
    max_ttl: u64,
    now: u64,
) -> Result<(), Response> {
    match &patch.namespace {
        Some(None) => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "a namespace credential cannot lift a token's namespace wall",
            )
            .into_response());
        }
        Some(Some(ns)) if !caller.administers_namespace(ns.trim()) => {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!("this credential cannot move a token into the \"{}\" namespace", ns.trim()),
            )
            .into_response());
        }
        _ => {}
    }
    match patch.expires_at {
        Some(None) => Err(err(
            StatusCode::FORBIDDEN,
            "a namespace token must expire; this credential cannot clear the expiry",
        )
        .into_response()),
        Some(Some(at)) if at > now.saturating_add(max_ttl) => Err(err(
            StatusCode::BAD_REQUEST,
            format!(
                "a namespace token may expire at most {max_ttl} seconds ({} days) from now",
                max_ttl / 86_400
            ),
        )
        .into_response()),
        _ => Ok(()),
    }
}

/// Whether `caller` may see and handle `token`. A confined caller sees only the
/// tokens of namespaces it administers; everyone else sees them all.
fn token_visible(caller: Option<&Caller>, token: &crate::tokens::TokenSummary) -> bool {
    confined(caller).is_none_or(|c| {
        token
            .namespace
            .as_deref()
            .is_some_and(|ns| c.administers_namespace(ns))
    })
}

/// The refusal to change a fleet token where it is only mirrored. Asked only
/// once the caller is known to see the token.
fn mirrored_token(state: &AdminState, caller: Option<&Caller>, id: &str) -> Option<Response> {
    let authority = state.tokens.mirrored_from(id)?;
    if !state.tokens.summary(id).is_some_and(|t| token_visible(caller, &t)) {
        return Some(no_token(id));
    }
    Some(err(
        StatusCode::CONFLICT,
        format!("{id} is a fleet token mirrored from {authority}; change or revoke it there"),
    )
    .into_response())
}

/// The one refusal for a token id a caller cannot see, worded as the one for an
/// id that does not exist so the two cannot be told apart.
fn no_token(id: &str) -> Response {
    err(StatusCode::NOT_FOUND, format!("no token {id:?}")).into_response()
}

async fn mint_token(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Json(mut req): Json<crate::tokens::NewToken>,
) -> Response {
    let caller = caller.as_deref();
    let mut minted_by = None;
    if let Some(c) = confined(caller) {
        if let Err(refused) =
            confine_new_token(c, &mut req, state.onboarding.tenant_token_max_ttl_secs)
        {
            return refused;
        }
        minted_by = c.principal();
    }
    if req.fleet && !state.views.as_ref().is_some_and(|v| v.snapshot().fleet.is_some()) {
        return err(
            StatusCode::CONFLICT,
            "fleet tokens are minted on a control plane: this app-lb has no gateways configured",
        )
        .into_response();
    }
    let name = req.name.clone();
    let (summary, token) = match state.tokens.mint_by(req, now_secs(), minted_by) {
        Ok(v) => v,
        Err(e) => return token_error(e),
    };
    if let Err(e) = persist_tokens(&state) {
        // Roll back, so a token that could not be saved is not one that works
        // until the next restart and then mysteriously stops.
        state.tokens.revoke(&summary.id);
        return *e;
    }
    tracing::info!(
        token = %summary.id,
        name = %name,
        admin = ?summary.admin,
        namespace = ?summary.namespace,
        deployments = ?summary.deployments,
        minted_by = ?summary.minted_by,
        "app-token minted",
    );
    (StatusCode::CREATED, Json(MintedToken { summary, token })).into_response()
}

async fn list_tokens(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
) -> impl IntoResponse {
    // Expired tokens already fail verification; drop them here so the listing
    // shows live credentials rather than a graveyard that looks like one.
    if state.tokens.sweep_expired(now_secs()) > 0 {
        let _ = state.tokens.persist();
    }
    let caller = caller.as_deref();
    let tokens: Vec<_> = state
        .tokens
        .list()
        .into_iter()
        .filter(|t| token_visible(caller, t))
        .collect();
    Json(tokens)
}

async fn get_token(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Path(id): Path<String>,
) -> Response {
    match state.tokens.summary(&id) {
        Some(t) if token_visible(caller.as_deref(), &t) => Json(t).into_response(),
        _ => no_token(&id),
    }
}

async fn patch_token(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Path(id): Path<String>,
    Json(patch): Json<crate::tokens::TokenPatch>,
) -> Response {
    let caller = caller.as_deref();
    if let Some(refused) = mirrored_token(&state, caller, &id) {
        return refused;
    }
    let before = state.tokens.get(&id);
    if !before.as_ref().is_some_and(|t| token_visible(caller, &t.summary())) {
        return no_token(&id);
    }
    if let Some(c) = confined(caller)
        && let Err(refused) =
            confine_token_patch(c, &patch, state.onboarding.tenant_token_max_ttl_secs, now_secs())
    {
        return refused;
    }
    let summary = match state.tokens.patch(&id, patch) {
        Ok(s) => s,
        Err(e) => return token_error(e),
    };
    if let Err(e) = persist_tokens(&state) {
        if let Some(before) = before {
            state.tokens.restore(before);
        }
        return *e;
    }
    tracing::info!(token = %id, admin = ?summary.admin, namespace = ?summary.namespace, deployments = ?summary.deployments, "app-token updated");
    Json(summary).into_response()
}

async fn revoke_token(
    State(state): State<AdminState>,
    caller: Option<axum::Extension<Caller>>,
    Path(id): Path<String>,
) -> Response {
    if let Some(refused) = mirrored_token(&state, caller.as_deref(), &id) {
        return refused;
    }
    let before = state.tokens.get(&id);
    if !before.as_ref().is_some_and(|t| token_visible(caller.as_deref(), &t.summary())) {
        return no_token(&id);
    }
    if !state.tokens.revoke(&id) {
        return no_token(&id);
    }
    if let Err(e) = persist_tokens(&state) {
        // A revocation that did not reach disk would come back at the next
        // restart, which is the worst possible direction for this to fail in.
        if let Some(before) = before {
            state.tokens.restore(before);
        }
        return *e;
    }
    tracing::info!(token = %id, "app-token revoked");
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_request_with_a_field_it_does_not_know_is_refused_not_ignored() {
        assert_eq!(parse_build_request(b"").unwrap().timeout_secs, None, "no body is the defaults");
        assert!(!parse_build_request(b" \n").unwrap().force);
        let req = parse_build_request(br#"{"ref":"v2","force":true,"timeout_secs":5400}"#).unwrap();
        assert_eq!((req.git_ref.as_deref(), req.force, req.timeout_secs), (Some("v2"), true, Some(5400)));
        // What the customer sent before `timeout_secs` existed: a build that
        // silently ran under 1800s. It must be a 400 that says what is accepted.
        let e = parse_build_request(br#"{"timeout": 7200}"#).unwrap_err();
        assert!(e.contains("unknown field `timeout`") && e.contains("timeout_secs"), "{e}");
        assert!(parse_build_request(b"{not json").is_err(), "a malformed body is not the defaults");
        assert!(parse_build_request(br#"{"timeout_secs": -1}"#).is_err());
    }

    #[test]
    fn preset_tweaks_merge_over_the_heyo_jwks_policy() {
        let body: CreateProviderBody = serde_json::from_value(serde_json::json!({
            "name": "heyo", "namespace": "acme", "preset": "heyo-jwks",
            "require": {"accountId": ["acct-1"]}, "cookie": "heyo_token",
            "login_url": "https://auth.example/login",
            "authorize_url": "https://auth.example/oauth/authorize",
            "token_url": "https://auth.example/oauth/token"
        }))
        .unwrap();
        assert!(body.has_jwt_tweaks());
        let mut jwt = crate::config::JwtSpec::heyo_jwks("https://auth.example/.well-known/jwks.json".into());
        apply_jwt_tweaks(&mut jwt, JwtTweaks {
            require: body.require,
            cookie: body.cookie,
            login_url: body.login_url,
            login_redirect_param: body.login_redirect_param,
            authorize_url: body.authorize_url,
            token_url: body.token_url,
        });
        assert_eq!(
            jwt.scoped_signin(),
            Some(("https://auth.example/oauth/authorize", "https://auth.example/oauth/token")),
        );
        // The preset's role check survives; the account check is added.
        assert_eq!(jwt.require["role"], serde_json::json!(["user", "admin"]));
        assert_eq!(jwt.require["accountId"], serde_json::json!(["acct-1"]));
        assert_eq!(jwt.cookie.as_deref(), Some("heyo_token"));
        assert_eq!(jwt.login_url.as_deref(), Some("https://auth.example/login"));
        assert_eq!(jwt.audience.as_deref(), Some("heyo-gate"));

        let plain: CreateProviderBody =
            serde_json::from_value(serde_json::json!({"name": "heyo", "preset": "heyo-jwks"})).unwrap();
        assert!(!plain.has_jwt_tweaks());
    }

    #[test]
    fn discovery_bootstrap_cannot_shadow_another_route() {
        let registry = Registry::new("unused.json");
        let spec = |id: &str, host: &str, prefix: &str| -> DeploymentSpec {
            serde_json::from_value(serde_json::json!({"id":id,"discovery":{"service_id":id},
                "routes":[{"host":host,"path_prefix":prefix}]})).unwrap()
        };
        registry.upsert(spec("production", "app.example", "/api"));
        assert!(discovery_route_conflicts(&registry, &spec("new", "app.example", "/api/v2")));
        assert!(discovery_route_conflicts(&registry, &spec("new", "APP.example", "/")));
        assert!(!discovery_route_conflicts(&registry, &spec("new", "app.example", "/test")));
        assert!(!discovery_route_conflicts(&registry, &spec("new", "other.example", "/api")));
    }

    #[test]
    fn discovery_status_uses_durable_version_and_rejects_other_deployments() {
        let registry = Registry::new("unused-discovery-status.json");
        let ordinary: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id": "ordinary",
            "routes": [{"host": "ordinary.example"}],
            "upstreams": ["ordinary.example:80"]
        }))
        .unwrap();
        registry.upsert(ordinary);
        let rejected = discovery_status_locked(&registry, "ordinary").unwrap_err();
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);

        let discovered: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id": "cloud",
            "routes": [{"host": "cloud.example"}],
            "upstreams": ["cloud.example:80"],
            "discovery": {"service_id": "cloud-service"}
        }))
        .unwrap();
        let deployment = registry.upsert(discovered);
        let before = discovery_status_locked(&registry, "cloud").unwrap();
        assert_eq!(before.version, None);
        deployment.mutate_state(|state| state.discovery_version = Some(9));
        let after = discovery_status_locked(&registry, "cloud").unwrap();
        assert_eq!(after.version, Some(9));
        assert_eq!(
            serde_json::to_value(after).unwrap(),
            serde_json::json!({
                "serviceId": "cloud-service",
                "version": 9,
                "upstreams": [{"peer": "cloud.example:80", "draining": false, "inFlight": 0}]
            })
        );
    }

    #[tokio::test]
    async fn healthz_reports_compiled_revision() {
        let response = healthz().await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-heyo-revision"], env!("APP_LB_BUILD_REVISION"));
        let body = axum::body::to_bytes(response.into_body(), 32).await.unwrap();
        assert_eq!(body.as_ref(), b"ok\n");
    }

    #[test]
    fn discovery_status_tracks_removed_and_readded_peer_generations() {
        let registry = Registry::new("unused-discovery-generations.json");
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"svc", "routes":[{"host":"svc.example"}],
            "upstreams":["eu:8080"], "discovery":{"service_id":"svc"}
        })).unwrap();
        let first = registry.upsert(spec.clone());
        let old = first.backends()[0].clone();
        assert!(old.try_acquire());
        // Admin deletion/re-registration must not lose requests retained by
        // the old proxy generation, either.
        registry.remove("svc");
        assert!(!old.try_acquire());
        let replacement = registry.upsert(spec);
        replacement.mutate_state(|s| s.discovery_version = Some(12));
        let status = discovery_status_locked(&registry,"svc").unwrap();
        assert_eq!(status.upstreams.len(),1);
        assert_eq!(status.upstreams[0].in_flight,1);
        assert!(!status.upstreams[0].draining,"one accepting generation prevents a drained claim");
        registry.apply_discovery_upstreams(&replacement,vec![]);
        let withdrawn = discovery_status_locked(&registry,"svc").unwrap();
        assert!(withdrawn.upstreams[0].draining);
        assert_eq!(withdrawn.upstreams[0].in_flight,1);
        old.release();
        assert!(discovery_status_locked(&registry,"svc").unwrap().upstreams.is_empty());
    }

    mod deployment_etags {
        use super::*;

        fn spec(route: &str) -> DeploymentSpec {
            let mut spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
                "id": "web",
                "routes": [{"host": route}],
                "upstreams": ["127.0.0.1:8080"]
            }))
            .unwrap();
            spec.normalize();
            spec
        }

        fn headers(value: Option<&str>) -> axum::http::HeaderMap {
            let mut headers = axum::http::HeaderMap::new();
            if let Some(value) = value {
                headers.insert(header::IF_MATCH, value.parse().unwrap());
            }
            headers
        }

        #[test]
        fn validator_uses_lexical_keys_even_with_preserve_order() {
            // Independent canonical encoder: sort keys at each object, keeping
            // arrays ordered. Do not use the production sort_all_objects call.
            fn canonical(value: &serde_json::Value) -> String {
                match value {
                    serde_json::Value::Object(map) => {
                        let sorted: std::collections::BTreeMap<_, _> = map.iter().collect();
                        format!("{{{}}}", sorted.into_iter().map(|(k, v)|
                            format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(v))
                        ).collect::<Vec<_>>().join(","))
                    }
                    serde_json::Value::Array(items) => format!("[{}]", items.iter().map(canonical).collect::<Vec<_>>().join(",")),
                    other => other.to_string(),
                }
            }
            let current = spec("test.example.com");
            let expected = format!("\"{:x}\"", Sha256::digest(canonical(&serde_json::to_value(&current).unwrap()).as_bytes()));
            assert_eq!(deployment_etag(&current).unwrap(), expected);
        }

        #[test]
        fn matching_tag_succeeds_and_unconditioned_update_stays_compatible() {
            let current = spec("old.example.com");
            let tag = deployment_etag(&current).unwrap();
            assert!(check_etag_precondition(if_match(&headers(Some(&tag))).unwrap(), &current).is_ok());
            assert!(check_etag_precondition(if_match(&headers(None)).unwrap(), &current).is_ok());
        }

        #[tokio::test]
        async fn stale_tag_does_not_replace_the_deployment_or_its_pool() {
            let registry = crate::registry::Registry::new("unused-etag-test-state.json");
            let first = registry.upsert(spec("first.example.com"));
            let stale = deployment_etag(&first.spec).unwrap();
            let current = registry.upsert(spec("current.example.com"));

            let _change = registry.change_guard().await;
            let observed = registry.get("web").unwrap();
            assert_eq!(
                check_etag_precondition(Some(&stale), &observed.spec),
                Err(StatusCode::PRECONDITION_FAILED)
            );
            // The failed CAS never calls update/upsert: the exact Deployment
            // object (and therefore its backend pool) remains installed.
            assert!(Arc::ptr_eq(&current, &registry.get("web").unwrap()));
            assert_eq!(registry.get("web").unwrap().spec.routes[0].host.as_deref(), Some("current.example.com"));
        }

        #[test]
        fn malformed_weak_wildcard_and_list_tags_are_refused() {
            for value in [
                "not-an-etag",
                "W/\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
                "*",
                "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"",
                "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"",
            ] {
                assert_eq!(if_match(&headers(Some(value))).unwrap_err().status(), StatusCode::BAD_REQUEST, "{value}");
            }
        }

        #[test]
        fn tag_hashes_the_serialized_value_of_the_full_spec() {
            let spec = spec("hash.example.com");
            let mut value = serde_json::to_value(&spec).unwrap();
            value.sort_all_objects();
            let expected = format!("\"{:x}\"", Sha256::digest(serde_json::to_vec(&value).unwrap()));
            assert_eq!(deployment_etag(&spec).unwrap(), expected);
            assert_eq!(expected.len(), 66);
        }
    }

    mod record_only_deregistration {
        use super::*;
        use crate::deployment::PendingVm;
        use axum::{Json, body::Body, http::Request, routing::get};
        use std::path::{Path as FsPath, PathBuf};
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        use tower_service::Service;

        static FIXTURE: AtomicU64 = AtomicU64::new(0);

        struct Fixture {
            state: AdminState,
            registry: Arc<Registry>,
            root: PathBuf,
            mutations: Arc<AtomicUsize>,
            inactive: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
            storage: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
            purge_result: Arc<std::sync::Mutex<Option<serde_json::Value>>>,
            keep_storage: Arc<std::sync::atomic::AtomicBool>,
        }

        impl Drop for Fixture {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.root); }
        }

        async fn fixture(inventory_available: bool) -> Fixture {
            fixture_with_backend(inventory_available,Router::new(),None).await
        }

        async fn fixture_with_backend(inventory_available: bool, extra:Router, restore:Option<PathBuf>) -> Fixture {
            let reload=restore.is_some();
            let root = restore.unwrap_or_else(||std::env::temp_dir().join(format!(
                "app-lb-record-handler-{}-{}", std::process::id(),
                FIXTURE.fetch_add(1, Ordering::Relaxed),
            )));
            std::fs::create_dir_all(&root).unwrap();
            let mutations = Arc::new(AtomicUsize::new(0));
            let mutation_count = mutations.clone();
            let inactive = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
            let inactive_rows = inactive.clone();
            let storage = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
            let storage_rows = storage.clone();
            let purge_result = Arc::new(std::sync::Mutex::new(None::<serde_json::Value>));
            let purge_reply = purge_result.clone();
            let purge_rows = storage.clone();
            let purge_count = mutations.clone();
            let keep_storage = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let keep_rows = keep_storage.clone();
            let app = Router::new()
                .route("/deployed-sandboxes", get(move || async move {
                    if inventory_available { Json(serde_json::json!([])).into_response() }
                    else { StatusCode::SERVICE_UNAVAILABLE.into_response() }
                }))
                .route("/sandboxes/inactive", get(move || {
                    let rows = inactive_rows.lock().unwrap().clone();
                    async move { Json(serde_json::json!({"sandboxes": rows, "next_cursor": null})) }
                }))
                .route("/storage", get(move || {
                    let rows = storage_rows.lock().unwrap().clone();
                    async move { Json(serde_json::json!({
                        "data_dir": "/data", "tmp_dir": "/tmp",
                        "free_bytes": 10, "total_bytes": 20, "sandboxes": rows
                    })) }
                }))
                .route("/storage/sandboxes/:id", axum::routing::delete(move |Path(id): Path<String>| {
                    purge_count.fetch_add(1, Ordering::SeqCst);
                    let reply = purge_reply.lock().unwrap().clone();
                    if !keep_rows.load(Ordering::SeqCst)
                        && reply.as_ref().is_some_and(|r| r["failed"].as_array().is_some_and(|f| f.is_empty())) {
                        purge_rows.lock().unwrap().retain(|r| r["sandbox_id"] != id);
                    }
                    async move { match reply {
                        Some(value) => Json(value).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }}
                }))
                .merge(extra)
                .fallback(move |request: Request<Body>| {
                    let mutation_count = mutation_count.clone();
                    async move {
                        if request.method() != axum::http::Method::GET {
                            mutation_count.fetch_add(1, Ordering::SeqCst);
                        }
                        StatusCode::NOT_FOUND
                    }
                });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let daemon_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            let registry = Arc::new(Registry::new(root.join("deployments.json")));
            if reload {registry.load().unwrap(); registry.require_complete_load().unwrap();} else {
                registry.upsert(empty().spec.clone());
                registry.persist_one("obsolete").unwrap();
            }
            let mounts = crate::mounts::MountStore::new(root.join("mounts"), 0);
            let vms = crate::vm::VmManager::new(Some(daemon_url), Some("retirement-test-key".into()), mounts.clone()).unwrap();
            let secrets = Arc::new(crate::secrets::SecretStore::new(root.join("secrets.json"), None));
            let workspaces = Arc::new(crate::workspace::Workspaces::new(
                crate::workspace::WorkspaceConfig {
                    root: root.join("workspaces"), tar_bin: "tar".into(), aws_bin: "aws".into(),
                    art_bin: "art".into(), s3_endpoint: None, home: None,
                    timeout: std::time::Duration::from_secs(1),
                }, vms.clone(), registry.clone(), secrets.clone(),
            ));
            let metrics = Arc::new(Metrics::new());
            let feed = Arc::new(crate::feed::Feed::new());
            let autoscaler = Arc::new(Autoscaler::new(
                registry.clone(),
                crate::runtime::Runtime::new(vms.clone(), crate::config::LxcConfig { enabled: false, ..Default::default() }),
                metrics.clone(), feed.clone(), workspaces, secrets.clone(),
            ));
            let jobs = Arc::new(Jobs::new(crate::jobs::JobConfig {
                work_dir: root.join("jobs"), heyvm_bin: "heyvm".into(), art_bin: "art".into(),
                images_dir: root.join("images"), git_bin: "git".into(), mounts,
                shell: "sh".into(), timeout: std::time::Duration::ZERO,
                max_build_timeout: std::time::Duration::ZERO, home: None, sites_dir: None,
            }, registry.clone(), autoscaler.clone(), secrets.clone(), None));
            let disks = Arc::new(crate::disks::DiskStore::new(crate::disks::DiskConfig {
                state_path: root.join("disks.json"), ttl_secs: 0, sweep_secs: 60,
                aws_bin: "aws".into(), bucket: None, prefix: "test".into(), endpoint: None,
                archive_on_expire: false, archive_timeout: std::time::Duration::from_secs(60),
                orphan_ttl_secs: 0,
            }, vms, registry.clone()));
            let plugin_secrets = secrets.clone();
            let api = AdminApi::new(
                "127.0.0.1:0".into(), registry.clone(), autoscaler, metrics, "test".into(),
                None, None, false, false, None,
                Arc::new(crate::tls::CertStore::new(root.join("certs"), None)), None, secrets,
                Arc::new(crate::workflows::WorkflowStore::new(root.join("workflows"))),
                Arc::new(crate::namespaces::NamespaceStore::new(root.join("namespaces"))),
                Arc::new(crate::auth_providers::AuthProviderStore::new(root.join("providers"))),
                Arc::new(crate::tokens::TokenStore::new(root.join("tokens.json"))), jobs,
                None, None, Arc::new(crate::guard::Guard::new(root.join("guard.json"), false)),
                Some(disks), PublicUrl::from_config(false, "127.0.0.1:80", "127.0.0.1:443"),
                feed, &[], None,
                Arc::new(crate::plugins::PluginHost::new(
                    vec![
                        crate::plugins::obs::ObsPlugin::new(plugin_secrets.clone()),
                        crate::plugins::ci::CiPlugin::new(plugin_secrets.clone()),
                        crate::plugins::secrets::SecretsPlugin::new(plugin_secrets.clone()),
                        crate::plugins::alerting::AlertingPlugin::new(registry.clone(), plugin_secrets.clone(), root.join("plugins").join("state")),
                        crate::plugins::postgres::PostgresPlugin::new(plugin_secrets, root.join("plugins").join("state")),
                    ],
                    crate::plugins::PluginStore::new(root.join("plugins")),
                )),
            );
            Fixture { state: api.state, registry, root, mutations, inactive, storage, purge_result, keep_storage }
        }

        mod disk_tombstone_tests {
            use super::*;
            use serde_json::{json, Value};
            use std::sync::{Mutex, atomic::AtomicBool};

            fn target() -> Value {
                json!({"host":"native-host", "sandbox_id":"sb-disk", "account_id":"account-a",
                    "namespace":"team-a", "metadata_sha256":"a".repeat(64)})
            }

            fn request() -> Value { json!({"operation_id":"erase-one", "target":target()}) }

            async fn call(f: &Fixture, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
                call_as(f, method, path, body, &format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"))).await
            }

            async fn call_as(f: &Fixture, method: &str, path: &str, body: Value, auth: &str) -> (StatusCode, Value) {
                let mut app = router(f.state.clone());
                let req = Request::builder().method(method).uri(path)
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap();
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app,cx)).await.unwrap();
                let response = app.call(req).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
                (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
            }

            const PATH: &str = "/deployments/obsolete/disks/sb-disk/tombstone";

            async fn setup(available: bool) -> (Fixture, Arc<Mutex<Value>>, Arc<AtomicBool>, Arc<AtomicUsize>) {
                let receipt = Arc::new(Mutex::new(json!({"state":"live", "target":target()})));
                let fail = Arc::new(AtomicBool::new(false));
                let posts = Arc::new(AtomicUsize::new(0));
                let get_receipt = receipt.clone();
                let post_receipt = receipt.clone();
                let failure = fail.clone();
                let count = posts.clone();
                let native = Router::new().route("/storage/sandboxes/:id/tombstone", get(move |headers: HeaderMap| {
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer retirement-test-key");
                    let value = get_receipt.lock().unwrap().clone();
                    async move { Json(value) }
                }).post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer retirement-test-key");
                    count.fetch_add(1, Ordering::SeqCst);
                    let fail = failure.load(Ordering::SeqCst);
                    let mut stored = post_receipt.lock().unwrap();
                    if stored["state"] == "live" {
                        *stored = json!({"request":body, "requested_at":100, "purge_after":604900,
                            "state":"retaining", "erased_at":null,
                            "parts":[{"root":"run","device":1,"inode":42}]});
                    } else { assert_eq!(stored["request"], body); }
                    let value = stored.clone();
                    async move { if fail { StatusCode::SERVICE_UNAVAILABLE.into_response() } else { Json(value).into_response() } }
                }));
                let mut f = fixture_with_backend(available, native, None).await;
                f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                f.state.gate_admin = true; f.state.gate_view = true;
                let mut spec = empty().spec.clone();
                spec.account_id = Some("account-a".into()); spec.namespace = "team-a".into();
                spec.scaling.max_replicas = 0;
                let d = f.registry.upsert(spec);
                d.mutate_state(|s| s.suspended = vec!["sb-disk".into()]);
                f.registry.persist_one("obsolete").unwrap();
                f.storage.lock().unwrap().push(json!({"sandbox_id":"sb-disk", "parts":[{
                    "kind":"data", "path":"run/sb-disk/data.ext4", "bytes":4096,
                    "apparent_bytes":4096, "modified_at":1}]}));
                (f, receipt, fail, posts)
            }

            #[tokio::test]
            async fn disk_tombstone_exact_replay_status_unknown_outcome_and_restart() {
                let (f, receipt, fail, posts) = setup(true).await;
                let (status, live) = call(&f, "GET", PATH, Value::Null).await;
                assert_eq!(status, StatusCode::OK, "{live}");
                assert_eq!(live["native"]["target"], target());
                fail.store(true, Ordering::SeqCst);
                let (status, blocked) = call(&f, "POST", PATH, request()).await;
                assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
                assert_eq!(blocked["excluded"], true);
                assert_eq!(blocked["request"], request());
                assert_eq!(f.registry.get("obsolete").unwrap().state().suspended, ["sb-disk"]);
                let restarted = Registry::new(f.root.join("deployments.json"));
                restarted.load().unwrap();
                assert!(crate::disk_tombstone::excluded(&restarted, "sb-disk"));
                let old = crate::disk_tombstone::get(&restarted, "sb-disk").unwrap().unwrap();
                assert_eq!(serde_json::to_value(old.request).unwrap(), request());
                let mut changed = request(); changed["operation_id"] = json!("different");
                assert_eq!(call(&f, "POST", PATH, changed).await.0, StatusCode::CONFLICT);
                assert_eq!(posts.load(Ordering::SeqCst), 1);
                // GET recovers the accepted request without inventing another POST.
                let (status, admitted) = call(&f, "GET", PATH, Value::Null).await;
                assert_eq!(status, StatusCode::OK, "{admitted}");
                assert!(f.registry.get("obsolete").unwrap().state().suspended.is_empty());
                fail.store(false, Ordering::SeqCst);
                assert_eq!(call(&f, "POST", PATH, request()).await.1, admitted);
                receipt.lock().unwrap()["state"] = json!("erased");
                receipt.lock().unwrap()["erased_at"] = json!(604900);
                let (status, erased) = call(&f, "GET", PATH, Value::Null).await;
                assert_eq!(status, StatusCode::OK, "{erased}");
                assert_eq!(erased["state"], "erased");
                assert!(erased["scope"].as_str().unwrap().contains("backups and published images are not deleted"));
                assert!(crate::disk_tombstone::excluded(&f.registry, "sb-disk"));
                // A new deployment cannot steal the durable status or adopt/recover the ID.
                let mut other = f.registry.get("obsolete").unwrap().spec.clone(); other.id = "other".into();
                let d = f.registry.upsert(other); d.mutate_state(|s| s.suspended.push("sb-disk".into()));
                f.registry.persist_one("other").unwrap();
                assert_eq!(call(&f, "GET", "/deployments/other/disks/sb-disk/tombstone", Value::Null).await.0, StatusCode::NOT_FOUND);
                let (status, _) = call(&f, "POST", "/deployments/other/adoptions", json!({"sandbox_id":"sb-disk", "expect":{"name":"disk"}})).await;
                assert_eq!(status, StatusCode::CONFLICT);
                let result = f.state.autoscaler.workspaces().admit_recovery(&d, crate::workspace::RecoveryRequest {
                    operation_id:"recover".into(), source_sandbox_id:"sb-disk".into(), expected_snapshot:"a".repeat(64), confirm_replace:true,
                }).await;
                assert!(result.unwrap_err().contains("tombstone"));
            }

            #[tokio::test]
            async fn disk_tombstone_blockers_scoping_and_ordinary_delete() {
                let (f, native, _, posts) = setup(true).await;
                for namespace in ["team-a", "team-b"] {
                    let token = f.state.tokens.mint(crate::tokens::NewToken { tunnel:false, fleet:false,
                        name:"disk tombstone test".into(), admin:crate::tokens::AdminScope::Admin,
                        namespace:Some(namespace.into()), deployments:vec![], expires_in_secs:None,
                    }, now_secs()).unwrap().1;
                    let (status, body) = call_as(&f, "GET", PATH, Value::Null, &format!("Bearer {token}")).await;
                    if namespace == "team-a" { assert_eq!(status, StatusCode::OK, "{body}"); }
                    else { assert_eq!(status, StatusCode::FORBIDDEN, "{body}"); }
                }
                native.lock().unwrap()["target"]["account_id"] = json!("another-owner");
                assert_eq!(call(&f, "POST", PATH, request()).await.0, StatusCode::CONFLICT);
                assert!(!crate::disk_tombstone::excluded(&f.registry, "sb-disk"));
                native.lock().unwrap()["target"] = target();
                for field in ["host", "account_id", "namespace", "sandbox_id", "metadata_sha256"] {
                    let mut wrong = request(); wrong["target"][field] = json!(if field == "metadata_sha256" { "b".repeat(64) } else { "foreign".into() });
                    assert_eq!(call(&f, "POST", PATH, wrong).await.0, StatusCode::CONFLICT, "{field}");
                }
                let d = f.registry.get("obsolete").unwrap();
                d.set_pending(vec![PendingVm::new("sb-other".into())]);
                assert_eq!(call(&f, "POST", PATH, request()).await.0, StatusCode::CONFLICT);
                d.set_pending(vec![]);
                d.set_backends(vec![Arc::new(crate::deployment::VmBackend::new("sb-live".into(), "127.0.0.1:1".parse().unwrap()))]);
                assert_eq!(call(&f, "POST", PATH, request()).await.0, StatusCode::CONFLICT);
                d.set_backends(vec![]);
                let mut other = d.spec.clone(); other.id = "other".into();
                let other = f.registry.upsert(other); other.mutate_state(|s| s.suspended.push("sb-disk".into()));
                let (_, blocked) = call(&f, "POST", PATH, request()).await;
                assert!(blocked["reason"].as_str().unwrap().contains("shared disk"));
                other.mutate_state(|s| s.suspended.clear());
                let mut placed = d.spec.clone(); placed.placement = Some(crate::config::Placement::pinned("host-a"));
                let placed = f.registry.update(placed); f.registry.persist_one("obsolete").unwrap();
                let (_, blocked) = call(&f, "POST", PATH, request()).await;
                assert_eq!(blocked["state"], "blocked");
                assert!(blocked["reason"].as_str().unwrap().contains("serialization"));
                let _ = placed;
                f.registry.update(d.spec.clone()); f.registry.persist_one("obsolete").unwrap();
                assert_eq!(posts.load(Ordering::SeqCst), 0);
                assert!(!crate::disk_tombstone::excluded(&f.registry, "sb-disk"));
                *f.purge_result.lock().unwrap() = Some(json!({"removed":["disk"], "failed":[], "bytes":4096}));
                let (status, ordinary) = call(&f, "DELETE", "/deployments/obsolete/disks/sb-disk", Value::Null).await;
                assert_eq!(status, StatusCode::OK, "{ordinary}");
                assert_eq!(ordinary["complete"], true);
                assert!(!crate::disk_tombstone::excluded(&f.registry, "sb-disk"));
                assert_eq!(posts.load(Ordering::SeqCst), 0);
                let (incomplete, _, _, posts) = setup(false).await;
                let (status, blocked) = call(&incomplete, "POST", PATH, request()).await;
                assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
                assert_eq!(posts.load(Ordering::SeqCst), 0);
            }

            #[tokio::test]
            async fn disk_tombstone_invalid_receipt_and_unreadable_workspace_fail_closed() {
                let (f, receipt, _, posts) = setup(true).await;
                std::fs::create_dir_all(f.root.join("workspaces/unknown")).unwrap();
                std::fs::write(f.root.join("workspaces/unknown/state.json"), "invalid").unwrap();
                let (status, blocked) = call(&f, "POST", PATH, request()).await;
                assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
                assert_eq!(posts.load(Ordering::SeqCst), 0);
                std::fs::remove_dir_all(f.root.join("workspaces/unknown")).unwrap();
                assert_eq!(call(&f, "POST", PATH, request()).await.0, StatusCode::OK);
                receipt.lock().unwrap()["request"]["target"]["account_id"] = json!("another-owner");
                let (status, blocked) = call(&f, "GET", PATH, Value::Null).await;
                assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
                assert_eq!(blocked["excluded"], true);
                receipt.lock().unwrap()["request"] = request();
                receipt.lock().unwrap()["purge_after"] = json!(101);
                assert_eq!(call(&f, "GET", PATH, Value::Null).await.0, StatusCode::CONFLICT);
                receipt.lock().unwrap()["purge_after"] = json!(604900);
                receipt.lock().unwrap()["parts"] = json!([]);
                assert_eq!(call(&f, "GET", PATH, Value::Null).await.0, StatusCode::CONFLICT);
                std::fs::write(f.registry.state_dir().join("disk-tombstones/sb-disk.json"), "corrupt").unwrap();
                assert!(crate::disk_tombstone::excluded(&f.registry, "sb-disk"));
                assert_eq!(call(&f, "GET", PATH, Value::Null).await.0, StatusCode::CONFLICT);
            }
        }

        #[tokio::test]
        async fn company_soft_delete_retains_storage_blocks_access_and_survives_restart() {
            use serde_json::{json,Value};
            let stops = Arc::new(AtomicUsize::new(0));
            let stop_count = stops.clone();
            let daemon = Router::new().route("/sandbox/:id/stop", axum::routing::post(move || {
                stop_count.fetch_add(1,Ordering::SeqCst);
                async { Json(json!({})) }
            }));
            let mut f = fixture_with_backend(true,daemon,None).await;
            f.state.auth = Some(Arc::new(DashboardAuth::new("operator","password")));
            f.state.gate_admin = true; f.state.gate_view = true;
            let mut spec = empty().spec.clone();
            spec.id = "company-web".into(); spec.namespace = "team-a".into();
            spec.account_id = Some("account-a".into());
            spec.placement = Some(crate::config::Placement::pinned("us1"));
            spec.vm.as_mut().unwrap().correlated_creates = true;
            spec.vm.as_mut().unwrap().company_policy = Some(crate::config::CompanyPolicy {
                company:"alpha".into(),role:"web".into(),ingress:vec![],
            });
            spec.validate().unwrap();
            let d = f.registry.upsert(spec.clone());
            d.set_backends(vec![Arc::new(crate::deployment::VmBackend::new(
                "sb-retained".into(),"127.0.0.1:1".parse().unwrap()))]);
            f.registry.persist_one(&spec.id).unwrap();
            f.storage.lock().unwrap().push(json!({"sandbox_id":"sb-retained","parts":[{
                "kind":"data","path":"run/sb-retained/data.ext4","bytes":4096,
                "apparent_bytes":4096,"modified_at":1}]}));
            let transfers = crate::transfers::Transfers::open(crate::transfers::TransferConfig {
                public_url:"http://localhost".into(),guest_url:"http://localhost".into(),
                dir:f.root.join("transfers"),max_bytes:1024,budget_bytes:8192,
            },f.registry.clone(),f.state.autoscaler.vms().clone(),f.state.metrics.clone(),f.state.feed.clone()).unwrap();
            let (_, transfer) = transfers.create(&d,&serde_json::from_value(json!({
                "direction":"in","path":"/workspace/file","apply_on_upload":false
            })).unwrap()).unwrap();
            let upload_path = url::Url::parse(transfer.upload_url.as_ref().unwrap()).unwrap().path().to_string();
            assert!(transfers.claim(upload_path.strip_prefix("/transfers/").unwrap(),true).is_some());
            f.state.transfers = Some(transfers);
            async fn call(f:&Fixture, method:&str, path:&str, body:Value) -> (StatusCode,Value) {
                let mut app=router(f.state.clone());
                let req=Request::builder().method(method).uri(path)
                    .header(header::AUTHORIZATION,format!("Basic {}",base64::engine::general_purpose::STANDARD.encode("operator:password")))
                    .header(header::CONTENT_TYPE,"application/json")
                    .body(Body::from(body.to_string())).unwrap();
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app,cx)).await.unwrap();
                let response=app.call(req).await.unwrap(); let status=response.status();
                let bytes=axum::body::to_bytes(response.into_body(),usize::MAX).await.unwrap();
                (status,serde_json::from_slice(&bytes).unwrap_or(Value::Null))
            }
            let request=json!({"confirm_company_deletion":"company-web"});
            assert_eq!(call(&f,"POST","/deployments/company-web/erasure",request.clone()).await.0,StatusCode::GONE);
            assert_eq!(stops.load(Ordering::SeqCst),0);
            let identity = crate::company_deletion::Store::identity(&spec).unwrap();
            assert!(f.registry.company_deletions.get(&identity).unwrap().is_none());
            // A previously accepted request still freezes, retains and resumes
            // after an upgrade. New requests must never create this record.
            f.registry.company_deletions.begin(identity,"company-web".into(),now_secs()).unwrap();
            let (status,receipt)=call(&f,"POST","/deployments/company-web/erasure",request.clone()).await;
            assert_eq!(status,StatusCode::ACCEPTED,"{receipt}");
            assert_eq!(stops.load(Ordering::SeqCst),1);
            assert!(d.backends().is_empty());
            assert_eq!(d.state().suspended,vec!["sb-retained"]);
            assert!(matches!(f.state.jobs.start_build("company-web",None,false,None),
                Err(crate::jobs::StartError::BadRef(reason)) if reason.contains("company deletion")));
            let deadline=receipt["purge_after"].as_u64().unwrap();
            assert_eq!(deadline-receipt["requested_at"].as_u64().unwrap(),7*24*60*60);
            assert_eq!(call(&f,"GET","/deployments/company-web",Value::Null).await.0,StatusCode::GONE);
            assert_eq!(call(&f,"POST","/deployments/company-web/start",json!({})).await.0,StatusCode::GONE);
            assert_eq!(call(&f,"PUT",&upload_path,json!({})).await.0,StatusCode::NOT_FOUND,
                "previously issued HWS transfer capabilities must stop working");
            assert_eq!(call(&f,"DELETE","/deployments/company-web/disks/sb-retained",Value::Null).await.0,
                StatusCode::CONFLICT,"ordinary purge cannot bypass company retention");
            let (_,listed)=call(&f,"GET","/deployments",Value::Null).await;
            assert!(!listed.to_string().contains("company-web"));
            let mut new_role=spec.clone();new_role.id="new-role".into();
            assert_eq!(call(&f,"POST","/deployments",serde_json::to_value(new_role).unwrap()).await.0,StatusCode::CONFLICT);
            for _ in 0..2 {
                let (status,_)=call(&f,"POST","/company-deletions/reconcile",json!({})).await;
                assert_eq!(status,StatusCode::OK);
                assert_eq!(f.storage.lock().unwrap().len(),1);
                assert_eq!(f.mutations.load(Ordering::SeqCst),0,"retention must prohibit destructive cleanup");
            }
            let restarted=Registry::new(f.root.join("deployments.json"));
            restarted.load().unwrap();restarted.require_complete_load().unwrap();
            assert!(restarted.retirement_frozen("company-web"));
            let identity=crate::company_deletion::Store::identity(&spec).unwrap();
            assert_eq!(restarted.company_deletions.get(&identity).unwrap().unwrap().purge_after,deadline);
            assert_eq!(call(&f,"POST","/deployments/company-web/erasure",request).await.1["purge_after"],deadline);
        }

        #[tokio::test]
        async fn cleanup_reports_recorded_scope_without_certifying_untracked_copies() {
            for mode in ["empty", "external", "erased", "omitted", "shared", "archive-erased", "archive-shared", "archive-omitted"] {
                let blocked = matches!(mode, "external" | "omitted" | "shared" | "archive-shared" | "archive-omitted");
                let f = fixture(true).await;
                let mut spec = empty().spec.clone();
                spec.id = "company-empty".into();
                spec.account_id = Some("account-a".into());
                spec.vm.as_mut().unwrap().company_policy = Some(crate::config::CompanyPolicy {
                    company: "trial".into(), role: "web".into(), ingress: vec![],
                });
                let identity = crate::company_deletion::Store::identity(&spec).unwrap();
                let mut server = None;
                if mode.starts_with("archive-") {
                    spec.vm.as_mut().unwrap().workspace_archive = Some(crate::config::WorkspaceArchive {
                        archive_id: Some("owned-archive".into()), s3_key: Some("private/key".into()), size_bytes: None,
                    });
                }
                if matches!(mode, "erased" | "omitted" | "shared") {
                    let owner = crate::company_deletion::Store::key(&identity);
                    let digest = "a".repeat(64);
                    let rows = if mode == "omitted" { vec![] } else {
                        vec![serde_json::json!({"digest":digest,"status":if mode == "shared" {"blocked"} else {"erased"}})]
                    };
                    let app = Router::new()
                        .route("/companies/:owner/revocation", axum::routing::post(|Path(owner): Path<String>| async move {
                            Json(serde_json::json!({"owner":owner,"revoked":true}))
                        }))
                        .route("/companies/:owner/erasure", axum::routing::post(move |Path(requested): Path<String>| {
                            assert_eq!(requested, owner);
                            let rows = rows.clone();
                            async move { (if mode == "shared" {StatusCode::CONFLICT} else {StatusCode::OK},
                                Json(serde_json::json!({"owner":requested,"resources":rows,"recorded_blobs_erased":mode != "shared"}))) }
                        }));
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let url = format!("http://{}", listener.local_addr().unwrap());
                    server = Some(tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); }));
                    f.state.artifact_store.set_plugin(Some(Arc::new(crate::store_gateway::GlobalStore::new(&url, Some("test-service".into())).unwrap())));
                    spec.vm.as_mut().unwrap().image_artifact = Some(serde_json::from_value(serde_json::json!({
                        "store":url,"ref":digest
                    })).unwrap());
                    let reservation = f.registry.company_deletions.reserve(&spec, "image_publication", "local", vec![]).unwrap().unwrap();
                    f.registry.company_deletions.finish_artifact(&reservation, &url, &digest).unwrap();
                    f.registry.company_deletions.finish(&reservation, &[]).unwrap();
                }
                f.registry.upsert(spec.clone());
                f.registry.persist_one(&spec.id).unwrap();
                if mode == "external" {
                    let reservation = f.registry.company_deletions.reserve(&spec, "workspace_publication", "local",
                        vec!["external-store".into()]).unwrap().unwrap();
                    f.registry.company_deletions.finish(&reservation, &[]).unwrap();
                }
                let operation = f.registry.company_deletions.begin(identity.clone(), spec.id.clone(), 0).unwrap();
                if mode.starts_with("archive-") {
                    let rows = if mode == "archive-omitted" { vec![] } else {
                        vec![serde_json::json!({"archive_id":"owned-archive","erased":mode == "archive-erased"})]
                    };
                    let receipt = serde_json::json!({"account_id":identity.account_id,"namespace":identity.namespace,
                        "company":identity.company,"requested_at":operation.requested_at,"purge_after":operation.purge_after,
                        "archive_erasure_complete":mode != "archive-shared","fleet_frozen":true,"storage_writers_quiesced":true,
                        "resources":rows,"blockers":if mode == "archive-shared" {vec!["shared consumer"]} else {vec![]}});
                    let rejected = record_company_archive_receipt(State(f.state.clone()), axum::Extension(Caller::Ungated), Json(receipt.clone())).await;
                    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
                    let mut wrong = receipt.clone(); wrong["account_id"] = serde_json::json!("another-account");
                    assert_eq!(record_company_archive_receipt(State(f.state.clone()), axum::Extension(Caller::Operator), Json(wrong)).await.status(), StatusCode::CONFLICT);
                    assert_eq!(record_company_archive_receipt(State(f.state.clone()), axum::Extension(Caller::Operator), Json(receipt.clone())).await.status(), StatusCode::NO_CONTENT);
                    let restarted = crate::company_deletion::Store::new(&f.root.join("deployments.json"));
                    assert_eq!(restarted.archive_receipt(&identity).unwrap(), Some(receipt));
                }
                for _ in 0..2 {
                    let response = reconcile_company_deletions(State(f.state.clone()),
                        axum::Extension(Caller::Operator), HeaderMap::new()).await;
                    assert_eq!(response.status(), StatusCode::OK);
                    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
                    let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let result = &report["operations"][0];
                    assert_eq!(result["archive_request"]["identity"], serde_json::to_value(&identity).unwrap());
                    assert_eq!(result["archive_request"]["requested_at"], operation.requested_at);
                    assert_eq!(result["archive_request"]["fleet_frozen"], true);
                    assert_eq!(result["archive_request"]["storage_writers_quiesced"], false,
                        "host freeze cannot certify externally issued storage writes");
                    assert_eq!(result["archive_request"]["referenced_archives"],
                        serde_json::json!(if mode.starts_with("archive-") {vec!["owned-archive"]} else {vec![]}));
                    assert_eq!(result["status"], if blocked { 409 } else { 200 }, "{report}");
                    assert_eq!(result["receipt"]["recorded_resources_erased"], !blocked);
                    assert_eq!(result["receipt"]["company_erasure_complete"], false);
                    assert_eq!(result["receipt"]["blockers"].as_array().unwrap().is_empty(), !blocked);
                    let status = company_deletion_status(State(f.state.clone()),
                        axum::Extension(Caller::Operator), Path(spec.id.clone())).await;
                    let body = axum::body::to_bytes(status.into_body(), usize::MAX).await.unwrap();
                    let saved: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(saved["recorded_resources_erased"], !blocked);
                    assert_eq!(saved["company_erasure_complete"], false);
                }
                assert_eq!(f.mutations.load(Ordering::SeqCst), 0);
                if let Some(server) = server { server.abort(); }
            }
        }

        #[tokio::test]
        async fn namespace_disk_access_checks_recorded_ownership_and_stopped_pool() {
            use serde_json::{json, Value};
            use crate::tokens::{AdminScope, NewToken};
            let mut f = fixture(true).await;
            f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
            f.state.gate_admin = true;
            f.state.gate_view = true;
            for (id, ns, sandbox) in [("mine", "team-a", "sb-owned"), ("other", "team-b", "sb-other")] {
                let mut spec = empty().spec.clone();
                spec.id = id.into(); spec.namespace = ns.into(); spec.scaling.max_replicas = 0;
                spec.account_id = Some("account-a".into());
                spec.vm.as_mut().unwrap().company_policy = Some(crate::config::CompanyPolicy {
                    company: "trial-company".into(), role: "web".into(), ingress: vec![],
                });
                let d = f.registry.upsert(spec);
                d.mutate_state(|s| s.suspended.push(sandbox.into()));
                f.registry.persist_one(id).unwrap();
            }
            // An attacker-controlled name must not establish disk ownership.
            for (id, bytes) in [("sb-owned", 4096), ("sb-other", 8192), ("sb-forged", 16384)] {
                f.storage.lock().unwrap().push(json!({"sandbox_id":id,"parts":[{
                    "kind":"data","path":format!("run/{id}/data.ext4"),"bytes":bytes,
                    "apparent_bytes":bytes,"modified_at":1}]}));
                f.inactive.lock().unwrap().push(json!({"id":id,"name":"applb-mine-000000000001",
                    "status":"stopped","image":"private-image","uptime_secs":0,
                    "is_deployed":true,"status_changed_at":"","urls":[]}));
            }
            let mint = |admin, namespace: &str| f.state.tokens.mint(NewToken {
                tunnel:false,fleet:false,name:"test".into(),admin,namespace:Some(namespace.into()),
                deployments:vec![],expires_in_secs:None,
            },now_secs()).unwrap().1;
            let admin = mint(AdminScope::Admin,"team-a");
            let view = mint(AdminScope::View,"team-a");
            async fn request(f: &Fixture, method: &str, uri: &str, token: &str) -> (StatusCode, Value) {
                request_body(f,method,uri,token,Body::empty()).await
            }
            async fn request_body(f: &Fixture, method: &str, uri: &str, token: &str, body: Body) -> (StatusCode, Value) {
                let req = Request::builder().method(method).uri(uri)
                    .header(header::AUTHORIZATION,format!("Bearer {token}"))
                    .header(header::ACCEPT,"application/json")
                    .header(header::CONTENT_TYPE,"application/json").body(body).unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app,cx)).await.unwrap();
                let response = app.call(req).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(),usize::MAX).await.unwrap();
                (status,serde_json::from_slice(&bytes).unwrap_or(Value::Null))
            }
            let (status, inventory) = request(&f,"GET","/disks",&view).await;
            assert_eq!(status,StatusCode::OK);
            assert_eq!(inventory["disks"].as_array().unwrap().len(),1);
            assert_eq!(inventory["disks"][0]["sandbox_id"],"sb-owned");
            assert_eq!(inventory["totals"]["bytes"],4096);
            for secret in ["sb-other","sb-forged","/data","private-image"] { assert!(!inventory.to_string().contains(secret)); }
            assert!(inventory.get("free_bytes").is_none());
            let path = "/deployments/mine/disks/sb-owned";
            assert_eq!(request(&f,"DELETE",path,&view).await.0,StatusCode::FORBIDDEN);
            for id in ["sb-other","sb-forged","sb-missing"] {
                assert_eq!(request(&f,"DELETE",&format!("/deployments/mine/disks/{id}"),&admin).await.0,StatusCode::NOT_FOUND);
            }
            let d = f.registry.get("mine").unwrap();
            let mut spec = d.spec.clone(); spec.scaling.max_replicas = 1;
            let updated = f.registry.upsert(spec); updated.mutate_state(|s| s.suspended.push("sb-owned".into()));
            assert_eq!(request(&f,"DELETE",path,&admin).await.0,StatusCode::CONFLICT);
            let mut spec = updated.spec.clone(); spec.scaling.max_replicas = 0;
            let stopped = f.registry.upsert(spec); stopped.mutate_state(|s| s.suspended.push("sb-owned".into()));
            f.state.disks.as_ref().unwrap().set_policy("sb-owned",Some(true),None).unwrap();
            assert_eq!(request(&f,"DELETE",path,&admin).await.0,StatusCode::CONFLICT);
            assert_eq!(f.mutations.load(Ordering::SeqCst),0);
            f.state.disks.as_ref().unwrap().set_policy("sb-owned",Some(false),None).unwrap();
            *f.purge_result.lock().unwrap() = Some(json!({
                "removed":["/data/run/sb-owned/scratch"],
                "failed":[{"path":"/data/run/sb-owned/data.ext4","error":"denied"}],"bytes":512}));
            let (status,receipt) = request(&f,"DELETE",path,&admin).await;
            assert_eq!(status,StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(receipt["complete"],false);
            assert!(stopped.state().suspended.contains(&"sb-owned".to_string()));
            *f.purge_result.lock().unwrap() = Some(json!({
                "removed":["/data/run/sb-owned"],"failed":[],"bytes":4096}));
            // A successful daemon reply is insufficient if files remain.
            f.keep_storage.store(true, Ordering::SeqCst);
            let (status,receipt) = request(&f,"DELETE",path,&admin).await;
            assert_eq!(status,StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(receipt["complete"],false);
            assert!(stopped.state().suspended.contains(&"sb-owned".to_string()));
            f.keep_storage.store(false, Ordering::SeqCst);
            let (status,receipt) = request(&f,"DELETE",path,&admin).await;
            assert_eq!(status,StatusCode::OK,"{receipt}");
            assert_eq!(receipt["complete"],true);
            assert_eq!(receipt["bytes"],4096);
            assert!(stopped.state().suspended.is_empty());
            assert!(!receipt.to_string().contains("/data"));
            assert!(f.storage.lock().unwrap().iter().all(|r| r["sandbox_id"] != "sb-owned"));
            assert_eq!(f.storage.lock().unwrap().len(),2,"foreign and unattributed disks remain");
            stopped.mutate_state(|s| s.suspended.extend(["sb-other".into(),"sb-forged".into()]));
            // Same company/account/namespace includes every role. Changing
            // either account or company must leave that deployment untouched.
            for (role_id, account, company, sandbox) in [
                ("database", "account-a", "trial-company", "sb-database"),
                ("foreign-account", "account-b", "trial-company", "sb-foreign-account"),
                ("foreign-company", "account-a", "different-company", "sb-foreign-company"),
            ] {
                let mut spec = stopped.spec.clone();
                spec.id = role_id.into(); spec.account_id = Some(account.into());
                let policy = spec.vm.as_mut().unwrap().company_policy.as_mut().unwrap();
                policy.company = company.into(); policy.role = "database".into();
                let role = f.registry.upsert(spec);
                role.mutate_state(|s| s.suspended.push(sandbox.into()));
                f.registry.persist_one(role_id).unwrap();
                f.storage.lock().unwrap().push(json!({"sandbox_id":sandbox,"parts":[{
                    "kind":"data","path":format!("run/{sandbox}/data.ext4"),"bytes":2048,
                    "apparent_bytes":2048,"modified_at":1}]}));
            }
            let mut remote = stopped.spec.clone();
            remote.id = "remote-worker".into();
            remote.vm.as_mut().unwrap().company_policy.as_mut().unwrap().role = "worker".into();
            f.registry.set_foreign_for_test(vec![remote]);
            let erasure = "/deployments/mine/erasure";
            let confirm = || Body::from(json!({"confirm_company_deletion":"mine"}).to_string());
            assert_eq!(request_body(&f,"POST",erasure,&view,confirm()).await.0,StatusCode::FORBIDDEN);
            let before = f.mutations.load(Ordering::SeqCst);
            assert_eq!(request_body(&f,"POST",erasure,&admin,
                Body::from(json!({"confirm_company_deletion":"other"}).to_string())).await.0,StatusCode::BAD_REQUEST);
            assert_eq!(f.mutations.load(Ordering::SeqCst),before);
            let confined = f.state.tokens.mint(NewToken {
                tunnel:false,fleet:false,name:"single-role".into(),admin:AdminScope::Admin,
                namespace:Some("team-a".into()),deployments:vec!["mine".into()],expires_in_secs:None,
            },now_secs()).unwrap().1;
            assert_eq!(request_body(&f,"POST",erasure,&confined,confirm()).await.0,StatusCode::FORBIDDEN);
            assert_eq!(f.mutations.load(Ordering::SeqCst),before,"authorization must precede all deletion");
            for missing in ["account", "company"] {
                let mut spec = stopped.spec.clone();
                spec.id = format!("missing-{missing}");
                if missing == "account" { spec.account_id = None; }
                else { spec.vm.as_mut().unwrap().company_policy = None; }
                let id = spec.id.clone();
                f.registry.upsert(spec);
                assert_eq!(request_body(&f,"POST",&format!("/deployments/{id}/erasure"),&admin,
                    Body::from(json!({"confirm_company_deletion":id}).to_string())).await.0,StatusCode::CONFLICT);
                assert_eq!(f.mutations.load(Ordering::SeqCst),before);
            }
            // Backups outlive their source role. Only the recorded source tuple
            // assigns them to this request, never a reused sandbox or role name.
            let policy_path = f.root.join("disks.json");
            let mut saved: Value = serde_json::from_slice(&std::fs::read(&policy_path).unwrap()).unwrap();
            for (sandbox, account, ns, company) in [
                ("sb-history","account-a","team-a","trial-company"),
                ("sb-other-account-history","account-b","team-a","trial-company"),
                ("sb-other-namespace-history","account-a","team-b","trial-company"),
                ("sb-other-company-history","account-a","team-a","different-company"),
            ] {
                saved["disks"][sandbox] = json!({
                    "archive_objects":["s3://private/first","s3://private/second","s3://private/legacy"],
                    "archive_sources":[
                        {"uri":"s3://private/first","deployment":"retired-web",
                            "identity":{"account_id":account,"namespace":ns,"company":company}},
                        {"uri":"s3://private/second","deployment":"retired-web",
                            "identity":{"account_id":account,"namespace":ns,"company":company}}
                    ]
                });
            }
            std::fs::write(&policy_path,serde_json::to_vec(&saved).unwrap()).unwrap();
            f.state.disks.as_ref().unwrap().load().unwrap();
            let current_roles_only = f.state.tokens.mint(NewToken {
                tunnel:false,fleet:false,name:"current-roles-only".into(),admin:AdminScope::Admin,
                namespace:Some("team-a".into()),deployments:vec!["mine".into(),"database".into(),"remote-worker".into()],
                expires_in_secs:None,
            },now_secs()).unwrap().1;
            assert_eq!(request_body(&f,"POST",erasure,&current_roles_only,confirm()).await.0,StatusCode::FORBIDDEN);
            assert_eq!(f.mutations.load(Ordering::SeqCst),before);
            let identity = crate::company_deletion::Store::identity(&stopped.spec).unwrap();
            f.registry.company_deletions.begin(identity,"mine".into(),0).unwrap();
            let count = f.storage.lock().unwrap().len();
            let (status, _) = request_body(&f,"POST",erasure,&admin,confirm()).await;
            assert_eq!(status,StatusCode::ACCEPTED,"customer requests never perform permanent cleanup");
            assert_eq!(f.storage.lock().unwrap().len(),count);
            assert_eq!(request(&f,"GET","/deployments/mine",&admin).await.0,StatusCode::GONE);
            assert_eq!(request(&f,"GET",erasure,&admin).await.0,StatusCode::OK);
            assert_eq!(request_body(&f,"POST","/company-deletions/reconcile",&admin,Body::empty()).await.0,StatusCode::FORBIDDEN);
            let admin = f.state.tokens.mint(NewToken { tunnel:false,fleet:false,name:"cleanup worker".into(),
                admin:AdminScope::Admin,namespace:None,deployments:vec!["*".into()],expires_in_secs:None },now_secs()).unwrap().1;
            let erasure = "/deployments/mine/erasure?process=true";
            let (status, receipt) = request_body(&f,"POST",erasure,&admin,confirm()).await;
            assert_eq!(status,StatusCode::CONFLICT);
            assert_eq!(receipt["company_erasure_complete"],false);
            assert_eq!(receipt["deployments"],json!(["database","mine","remote-worker","retired-web"]));
            let rows = receipt["resources"].as_array().unwrap();
            let backup_rows: Vec<_> = rows.iter().filter(|r| r["kind"]=="disk_backup").collect();
            assert_eq!(backup_rows.len(),1);
            assert_eq!(backup_rows[0]["sandbox_id"],"sb-history");
            assert_eq!(backup_rows[0]["objects"],2,"legacy objects must not inherit a later source identity");
            assert_eq!(backup_rows[0]["status"],"blocked");
            assert!(!receipt.to_string().contains("s3://"));
            assert!(!receipt.to_string().contains("sb-other-account-history"));
            assert!(!receipt.to_string().contains("sb-other-namespace-history"));
            assert!(!receipt.to_string().contains("sb-other-company-history"));
            assert_eq!(rows.iter().find(|r| r["sandbox_id"]=="sb-database").unwrap()["status"],"erased");
            assert_eq!(rows.iter().find(|r| r["deployment"]=="remote-worker").unwrap()["status"],"blocked");
            assert_eq!(rows.iter().find(|r| r["sandbox_id"]=="sb-other").unwrap()["status"],"blocked");
            assert_eq!(rows.iter().find(|r| r["sandbox_id"]=="sb-forged").unwrap()["status"],"erased");
            assert_eq!(f.storage.lock().unwrap().len(),3);
            assert_eq!(f.storage.lock().unwrap()[0]["sandbox_id"],"sb-other");
            for sandbox in ["sb-foreign-account","sb-foreign-company"] {
                assert!(f.storage.lock().unwrap().iter().any(|r| r["sandbox_id"]==sandbox));
                assert!(!rows.iter().any(|r| r["sandbox_id"]==sandbox));
            }
            assert!(f.registry.get("other").unwrap().state().suspended.contains(&"sb-other".into()));
            // A fresh store must retain the result after purge removed its VM
            // claim. A retry still reports both the erased and shared targets.
            let restarted = Arc::new(crate::disks::DiskStore::new(
                f.state.disks.as_ref().unwrap().config().clone(),
                f.state.autoscaler.vms().clone(), f.registry.clone()));
            restarted.load().unwrap();
            f.state.disks = Some(restarted);
            let before = f.mutations.load(Ordering::SeqCst);
            let (status, retried) = request_body(&f,"POST",erasure,&admin,confirm()).await;
            assert_eq!(status,StatusCode::CONFLICT);
            assert_eq!(retried["resources"],receipt["resources"]);
            assert_eq!(f.mutations.load(Ordering::SeqCst),before);
            // Reappearance is not permission to erase an ID a second time.
            f.storage.lock().unwrap().push(json!({"sandbox_id":"sb-forged","parts":[{
                "kind":"data","path":"run/sb-forged/data.ext4","bytes":1024,
                "apparent_bytes":1024,"modified_at":2}]}));
            let (_, retried) = request_body(&f,"POST",erasure,&admin,confirm()).await;
            assert_eq!(retried["resources"].as_array().unwrap().iter()
                .find(|r| r["sandbox_id"]=="sb-forged").unwrap()["status"],"blocked");
            assert_eq!(f.mutations.load(Ordering::SeqCst),before);
            // Simulate interruption after deletion but before its receipt was
            // saved. Missing bytes cannot turn an uncertain outcome into success.
            f.storage.lock().unwrap().retain(|r| r["sandbox_id"] != "sb-forged");
            let path = f.root.join("disks.json");
            let mut saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            saved["disks"]["sb-forged"]["erasures"][0]["status"] = json!("pending");
            std::fs::write(&path,serde_json::to_vec(&saved).unwrap()).unwrap();
            f.state.disks.as_ref().unwrap().load().unwrap();
            let (_, uncertain) = request_body(&f,"POST",erasure,&admin,confirm()).await;
            assert_eq!(uncertain["resources"].as_array().unwrap().iter()
                .find(|r| r["sandbox_id"]=="sb-forged").unwrap()["status"],"blocked");
            assert_eq!(f.mutations.load(Ordering::SeqCst),before);
            // Failed history writes fail closed, including a subsequent retry
            // against in-memory state that could not be persisted.
            std::fs::create_dir(f.root.join("disks.json.tmp")).unwrap();
            for _ in 0..2 {
                assert_eq!(request_body(&f,"POST",erasure,&admin,confirm()).await.0,
                    StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(f.mutations.load(Ordering::SeqCst),before);
            }
        }

        /// Operations and files, end to end: the fake daemon runs every exec
        /// in a real local `sh`, with the guest's operation directory moved
        /// into the fixture's root.
        mod operations_and_files {
            use super::*;
            use axum::routing::post;
            use serde_json::{Value, json};

            fn local_daemon(root: PathBuf) -> Router {
                Router::new().route(
                    "/sandbox/:id/exec",
                    post(move |Json(body): Json<Value>| {
                        let root = root.clone();
                        async move {
                            let command = body["command"].as_str().unwrap().replace(
                                "/var/tmp/heyo-ops",
                                &root.join("ops").display().to_string(),
                            ).replace(
                                // A checkout mounted at /workspace selects
                                // the guest's persistent directory and cwd.
                                // Neither should refer to the real checkout.
                                "/workspace",
                                &root.display().to_string(),
                            );
                            let mut cmd = std::process::Command::new("sh");
                            cmd.arg("-c").arg(&command);
                            if let Some(env) = body["env"].as_object() {
                                for (k, v) in env {
                                    cmd.env(k, v.as_str().unwrap());
                                }
                            }
                            let out = cmd.output().unwrap();
                            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                            Json(json!({
                                "stdout": stdout, "stderr": stderr,
                                "output": format!("{stdout}{stderr}"),
                                "exit_code": out.status.code().unwrap_or(-1),
                            }))
                        }
                    }),
                )
            }

            async fn call(
                f: &Fixture,
                method: &str,
                path: &str,
                body: Body,
            ) -> (StatusCode, Value) {
                let req = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body)
                    .unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| {
                    <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)
                })
                .await
                .unwrap();
                let response = app.call(req).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                )
            }

            /// Removes the fake guest's directory with the test.
            struct GuestRoot(PathBuf);
            impl Drop for GuestRoot {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }

            async fn fixture_with_vm() -> (
                Fixture,
                Arc<crate::deployment::VmBackend>,
                Arc<crate::operations::Operations>,
                GuestRoot,
            ) {
                let root = std::env::temp_dir().join(format!(
                    "app-lb-ops-{}-{}",
                    std::process::id(),
                    FIXTURE.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&root).unwrap();
                let mut f = fixture_with_backend(true, local_daemon(root.clone()), None).await;
                let ops = crate::operations::Operations::open(
                    f.root.join("operations.json"),
                    f.registry.clone(),
                    f.state.autoscaler.vms().clone(),
                );
                f.state.operations = Some(ops.clone());
                let vm = Arc::new(crate::deployment::VmBackend::new(
                    "sb-1".into(),
                    "127.0.0.1:1".parse().unwrap(),
                ));
                f.registry
                    .get("obsolete")
                    .unwrap()
                    .set_backends(vec![vm.clone()]);
                (f, vm, ops, GuestRoot(root))
            }

            fn json_body(v: Value) -> Body {
                Body::from(v.to_string())
            }

            #[tokio::test]
            async fn an_operation_runs_detached_and_its_output_and_exit_code_come_back() {
                let (f, vm, ops, _guest) = fixture_with_vm().await;
                let (status, started) = call(
                    &f,
                    "POST",
                    "/deployments/obsolete/operations",
                    json_body(
                        json!({"command": "echo hi; echo \"$GREETING\"; sleep 1; echo bye; exit 4",
                                     "env": {"GREETING": "hello there"}}),
                    ),
                )
                .await;
                assert_eq!(status, StatusCode::CREATED, "{started}");
                assert_eq!(started["state"], "running");
                assert_eq!(started["env_keys"], json!(["GREETING"]));
                let id = started["id"].as_str().unwrap().to_string();
                assert_eq!(vm.in_flight(), 1, "a running operation holds its VM");

                tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
                ops.tick().await;
                assert_eq!(
                    vm.in_flight(),
                    0,
                    "the slot goes when the last operation ends"
                );

                let (status, read) = call(
                    &f,
                    "GET",
                    &format!("/deployments/obsolete/operations/{id}"),
                    Body::empty(),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{read}");
                assert_eq!(read["state"], "failed");
                assert_eq!(read["exit_code"], 4);
                assert_eq!(read["output"]["data"], "hi\nhello there\nbye\n");
                assert_eq!(read["output"]["next_offset"], read["output"]["total_bytes"]);

                let (_, page) = call(
                    &f,
                    "GET",
                    &format!("/deployments/obsolete/operations/{id}?offset=3&max_bytes=5"),
                    Body::empty(),
                )
                .await;
                assert_eq!(page["output"]["data"], "hello");
                assert_eq!(page["output"]["next_offset"], 8);

                // A tail is the last bytes as the guest has them now.
                let (_, tail) = call(
                    &f,
                    "GET",
                    &format!("/deployments/obsolete/operations/{id}?tail=true&max_bytes=4"),
                    Body::empty(),
                )
                .await;
                assert_eq!(tail["output"]["data"], "bye\n");
                assert_eq!(tail["output"]["offset"], 15);
                assert_eq!(tail["output"]["next_offset"], tail["output"]["total_bytes"]);

                let (_, list) =
                    call(&f, "GET", "/deployments/obsolete/operations", Body::empty()).await;
                assert_eq!(list["operations"].as_array().unwrap().len(), 1);
            }

            /// Regression: across an app-lb restart the watcher's first tick
            /// ran before the autoscaler re-adopted the VMs, saw an empty pool,
            /// and reported every running operation lost.
            #[tokio::test]
            #[cfg_attr(not(target_os = "linux"), ignore = "fake guest executes Linux /proc probes on the test host")]
            async fn a_vm_briefly_missing_from_its_pool_does_not_lose_its_operations() {
                let (f, vm, ops, _guest) = fixture_with_vm().await;
                let (_, started) = call(
                    &f,
                    "POST",
                    "/deployments/obsolete/operations",
                    json_body(json!({"command": "sleep 300"})),
                )
                .await;
                let id = started["id"].as_str().unwrap().to_string();
                f.registry.get("obsolete").unwrap().set_backends(vec![]);
                ops.tick().await;
                assert_eq!(
                    ops.get("obsolete", &id).unwrap().state,
                    crate::operations::OpState::Running
                );

                // Back in the pool (re-adopted): still running, and held again.
                f.registry
                    .get("obsolete")
                    .unwrap()
                    .set_backends(vec![vm.clone()]);
                ops.tick().await;
                assert_eq!(
                    ops.get("obsolete", &id).unwrap().state,
                    crate::operations::OpState::Running
                );

                // Gone for longer than the grace: lost.
                f.registry.get("obsolete").unwrap().set_backends(vec![]);
                ops.backdate_missing("sb-1", 120);
                ops.tick().await;
                let op = ops.get("obsolete", &id).unwrap();
                assert_eq!(op.state, crate::operations::OpState::Lost);
                let pid: i32 = std::fs::read_to_string(format!("{}/pid", op.dir))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let _ = std::process::Command::new("kill")
                    .args(["-s", "KILL", "--", &format!("-{pid}")])
                    .status();
            }

            #[tokio::test]
            async fn stop_refuses_running_operations_unless_forced() {
                let (f, _vm, ops, _guest) = fixture_with_vm().await;
                let (_, started) = call(
                    &f,
                    "POST",
                    "/deployments/obsolete/operations",
                    json_body(json!({"command": "sleep 300"})),
                )
                .await;
                let id = started["id"].as_str().unwrap().to_string();
                let (status, refused) = call(
                    &f,
                    "POST",
                    "/deployments/obsolete/stop",
                    json_body(json!({"wait_secs": 0})),
                )
                .await;
                assert_eq!(status, StatusCode::CONFLICT, "{refused}");
                assert!(
                    refused["error"].as_str().unwrap().contains("force"),
                    "{refused}"
                );
                assert_eq!(
                    f.registry
                        .get("obsolete")
                        .unwrap()
                        .spec
                        .scaling
                        .max_replicas,
                    5,
                    "nothing changed"
                );

                let (status, stopped) = call(
                    &f,
                    "POST",
                    "/deployments/obsolete/stop",
                    json_body(json!({"wait_secs": 0, "force": true})),
                )
                .await;
                assert!(status.is_success(), "{stopped}");
                let op = ops.get("obsolete", &id).unwrap();
                assert_eq!(op.state, crate::operations::OpState::Lost);
                assert!(op.error.unwrap().contains("stopped"));
                let pid: i32 = std::fs::read_to_string(format!("{}/pid", op.dir))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let _ = std::process::Command::new("kill")
                    .args(["-s", "KILL", "--", &format!("-{pid}")])
                    .status();
            }

            #[tokio::test]
            async fn a_cancelled_operation_and_its_children_stop() {
                let (f, _vm, ops, _guest) = fixture_with_vm().await;
                let (_, started) = call(
                    &f,
                    "POST",
                    "/deployments/obsolete/operations",
                    json_body(json!({"command": "sleep 300 & sleep 300"})),
                )
                .await;
                let id = started["id"].as_str().unwrap().to_string();
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                let (status, cancelled) = call(
                    &f,
                    "DELETE",
                    &format!("/deployments/obsolete/operations/{id}"),
                    Body::empty(),
                )
                .await;
                assert_eq!(status, StatusCode::ACCEPTED, "{cancelled}");
                assert_eq!(cancelled["state"], "cancelling");
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                ops.tick().await;
                let op = ops.get("obsolete", &id).unwrap();
                assert_eq!(op.state, crate::operations::OpState::Cancelled);
                let pid: i32 = std::fs::read_to_string(format!("{}/pid", op.dir))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let group = std::process::Command::new("ps")
                    .args(["-o", "pid=", "-g", &pid.to_string()])
                    .output()
                    .unwrap();
                assert!(
                    String::from_utf8_lossy(&group.stdout).trim().is_empty(),
                    "the whole group is gone"
                );

                let (status, _) = call(
                    &f,
                    "DELETE",
                    &format!("/deployments/obsolete/operations/{id}?purge=true"),
                    Body::empty(),
                )
                .await;
                assert_eq!(status, StatusCode::NO_CONTENT);
                assert!(!std::path::Path::new(&op.dir).exists());
            }

            #[tokio::test]
            async fn files_round_trip_through_the_console() {
                let (f, _vm, _ops, _guest) = fixture_with_vm().await;
                let path = f.root.join("guest").join("notes.txt").display().to_string();
                let (status, wrote) = call(
                    &f,
                    "PUT",
                    &format!("/deployments/obsolete/files?path={path}"),
                    Body::from("hello"),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{wrote}");
                assert_eq!(
                    (wrote["wrote"].as_u64(), wrote["size"].as_u64()),
                    (Some(5), Some(5))
                );
                call(
                    &f,
                    "PUT",
                    &format!("/deployments/obsolete/files?path={path}&append=true"),
                    Body::from(" world"),
                )
                .await;

                let (status, read) = call(
                    &f,
                    "GET",
                    &format!("/deployments/obsolete/files?path={path}&offset=6"),
                    Body::empty(),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{read}");
                assert_eq!(
                    (read["content"].as_str(), read["size"].as_u64()),
                    (Some("world"), Some(11))
                );
                assert!(read.get("next_offset").is_none());

                let (status, _) = call(
                    &f,
                    "GET",
                    "/deployments/obsolete/files?path=/no/such/file",
                    Body::empty(),
                )
                .await;
                assert_eq!(status, StatusCode::NOT_FOUND);
                let (status, _) = call(
                    &f,
                    "GET",
                    "/deployments/obsolete/files?path=relative",
                    Body::empty(),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
            }
        }

        /// Stop, start and capacity: the lifecycle an agent drives a sandbox
        /// through between steps.
        mod sandbox_lifecycle {
            use super::*;
            use serde_json::{Value, json};

            async fn call(
                f: &Fixture,
                method: &str,
                path: &str,
                body: Value,
            ) -> (StatusCode, Value) {
                let req = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| {
                    <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)
                })
                .await
                .unwrap();
                let response = app.call(req).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                )
            }

            fn sandbox(f: &Fixture) {
                f.registry.upsert(
                    serde_json::from_value(json!({
                        "id": "sb", "routes": [],
                        "vm": {"driver": "firecracker", "port": 8080, "disk_size_gb": 4},
                        "scaling": {"min_replicas": 0, "max_replicas": 3, "idle_action": "retain",
                                    "scale_to_zero_after_secs": 600}
                    }))
                    .unwrap(),
                );
            }

            #[tokio::test]
            async fn external_demand_lease_wakes_and_survives_restart_until_released() {
                let f = fixture(true).await;
                sandbox(&f);
                let d = f.registry.get("sb").unwrap();
                assert_eq!(d.desired_replicas(), 0);
                let path = "/deployments/sb/demand/ci-job";
                for ttl in [0, 3601] {
                    assert_eq!(call(&f, "PUT", path, json!({"ttl_secs":ttl})).await.0, StatusCode::BAD_REQUEST);
                }
                assert!(d.state().demand_leases.is_empty());
                for _ in 0..2 {
                    let (status, body) = call(&f, "PUT", path, json!({"ttl_secs":300})).await;
                    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
                }
                assert_eq!(d.demand(), 1);
                assert_eq!(d.desired_replicas(), 1);
                let reloaded = Registry::new(f.root.join("deployments.json"));
                reloaded.load().unwrap();
                assert_eq!(reloaded.get("sb").unwrap().desired_replicas(), 1);
                for _ in 0..2 {
                    assert_eq!(call(&f, "DELETE", path, Value::Null).await.0, StatusCode::NO_CONTENT);
                }
                assert_eq!(d.desired_replicas(), 0);
                assert_eq!(call(&f, "PUT", "/deployments/missing/demand/ci-job", json!({"ttl_secs":30})).await.0, StatusCode::NOT_FOUND);
            }

            /// `POST /deployments/:id/wake` holds a scaled-to-zero pool awake
            /// for the time asked, shows it in status, and never shortens a
            /// longer hold. Spread and unknown deployments are refused.
            #[tokio::test]
            async fn a_wake_holds_the_pool_awake_and_reports_until_when() {
                let f = fixture(true).await;
                sandbox(&f);
                let d = f.registry.get("sb").unwrap();
                assert_eq!(d.desired_replicas(), 0);
                for secs in [0, crate::schedule::MAX_MANUAL_SECS + 1] {
                    assert_eq!(call(&f, "POST", "/deployments/sb/wake", json!({"awake_for_secs": secs})).await.0, StatusCode::BAD_REQUEST);
                }
                let (status, body) = call(&f, "POST", "/deployments/sb/wake", json!({"awake_for_secs": 600})).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["delivered"], "local");
                let until = body["woken_until"].as_u64().unwrap();
                assert!(until >= now_secs() + 599, "{body}");
                assert_eq!(d.desired_replicas(), 1);
                // A shorter wake leaves the longer hold alone.
                call(&f, "POST", "/deployments/sb/wake", json!({"awake_for_secs": 60})).await;
                assert_eq!(d.demand_lease_until(crate::schedule::MANUAL_LEASE), Some(until));
                let (_, status_body) = call(&f, "GET", "/deployments/sb", Value::Null).await;
                assert_eq!(status_body["woken_until"].as_u64(), Some(until), "{status_body}");
                // Released like any demand lease.
                assert_eq!(call(&f, "DELETE", "/deployments/sb/demand/wake", Value::Null).await.0, StatusCode::NO_CONTENT);
                assert_eq!(d.desired_replicas(), 0);
                assert_eq!(call(&f, "POST", "/deployments/missing/wake", json!({"awake_for_secs": 60})).await.0, StatusCode::NOT_FOUND);
            }

            /// A deployment's schedules show in its status with their next wake.
            #[tokio::test]
            async fn schedules_show_their_next_wake_in_status() {
                let f = fixture(true).await;
                let (status, body) = call(&f, "POST", "/deployments", json!({
                    "id": "agent", "routes": [],
                    "vm": {"driver": "firecracker", "port": 8080},
                    "scaling": {"schedules": [{"name": "nightly", "cron": "0 3 * * *", "awake_for_secs": 900}]}
                })).await;
                assert!(status.is_success(), "{body}");
                let (_, view) = call(&f, "GET", "/deployments/agent", Value::Null).await;
                let schedule = &view["schedules"][0];
                assert_eq!(schedule["name"], "nightly", "{view}");
                assert!(schedule["next_wake_at"].as_i64().unwrap() > now_secs() as i64);
                let (status, body) = call(&f, "POST", "/deployments", json!({
                    "id": "bad", "routes": [],
                    "vm": {"driver": "firecracker", "port": 8080},
                    "scaling": {"schedules": [{"name": "nightly", "cron": "0 3 * *", "awake_for_secs": 900}]}
                })).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
                assert!(body.to_string().contains("five fields"), "{body}");
            }

            #[tokio::test]
            async fn an_inherited_image_reference_preserves_the_pool_and_response_etag() {
                let f = fixture(true).await;
                let digest = "a".repeat(64);
                let image = format!("published-{digest}");
                let spec = json!({
                    "id": "web", "routes": [],
                    "vm": {"driver": "firecracker", "port": 8080, "image": image,
                        "image_artifact": {"store": "https://art.example", "ref": digest,
                            "image_name": image}},
                    "scaling": {"min_replicas": 1}
                });
                assert_eq!(call(&f, "POST", "/deployments", spec).await.0, StatusCode::CREATED);
                let d = f.registry.get("web").unwrap();
                let old = Arc::new(crate::deployment::VmBackend::new(
                    "sb-old".into(), "127.0.0.1:9".parse().unwrap(),
                ));
                d.set_backends(vec![old.clone()]);
                let mut body = serde_json::to_value(&d.spec).unwrap();
                body["vm"].as_object_mut().unwrap().remove("image_artifact");
                let mut etag = deployment_etag(&d.spec).unwrap();
                for _ in 0..2 {
                    let request = Request::builder().method("PUT").uri("/deployments/web")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::IF_MATCH, &etag)
                        .body(Body::from(body.to_string())).unwrap();
                    let mut app = router(f.state.clone());
                    std::future::poll_fn(|cx| {
                        <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)
                    }).await.unwrap();
                    let response = app.call(request).await.unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    etag = response.headers()[header::ETAG].to_str().unwrap().to_owned();
                    let current = f.registry.get("web").unwrap();
                    assert!(current.state().rollout_progress.is_none(), "omission must not roll the VM");
                    assert!(Arc::ptr_eq(&current.backends()[0], &old));
                    assert!(current.spec.vm.as_ref().unwrap().image_artifact.is_some());
                    assert_eq!(etag, deployment_etag(&current.spec).unwrap());
                }
            }

            /// A new template keeps the pool and rolls it; a rollout-policy
            /// edit is not a template change at all. While it rolls, the
            /// candidate engine stays out, and a rolling restart starts a new
            /// generation.
            #[tokio::test]
            async fn a_template_edit_rolls_in_place_and_a_rollout_only_edit_is_not_a_rebuild() {
                let f = fixture(true).await;
                f.registry.upsert(
                    serde_json::from_value(json!({
                        "id": "web", "routes": [],
                        "vm": {"driver": "firecracker", "port": 8080},
                        "scaling": {"min_replicas": 1}
                    }))
                    .unwrap(),
                );
                let d = f.registry.get("web").unwrap();
                let old = Arc::new(crate::deployment::VmBackend::new(
                    "sb-old".into(),
                    "127.0.0.1:9".parse().unwrap(),
                ));
                d.set_backends(vec![old.clone()]);
                let mut spec = serde_json::to_value(&d.spec).unwrap();

                spec["rollout"] = json!({"max_surge": 2, "stop_grace_secs": 30});
                let (status, body) = call(&f, "PUT", "/deployments/web", spec.clone()).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                let d = f.registry.get("web").unwrap();
                assert!(Arc::ptr_eq(&d.backends()[0], &old), "pool preserved");
                assert!(d.state().rollout_progress.is_none(), "a policy edit starts no rollout");
                assert_eq!(d.spec.rollout.max_surge, Some(2));
                assert!(body.get("rollout").is_none());

                spec["vm"]["env_vars"] = json!({"RELEASE": "2"});
                let (status, body) = call(&f, "PUT", "/deployments/web", spec.clone()).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["rollout"]["phase"], "progressing", "{body}");
                assert_eq!(body["rollout"]["stale"], 1);
                let d = f.registry.get("web").unwrap();
                assert!(Arc::ptr_eq(&d.backends()[0], &old), "the old replica keeps serving");
                assert!(!old.is_draining());
                assert!(d.is_stale(old.revision().as_deref()));

                let (status, body) = call(&f, "POST", "/deployments/web/rollouts", json!({
                    "operation_id": "op-1",
                    "expected_revision": d.state().rollout_revision,
                    "spec": spec,
                }))
                .await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert!(body["error"].as_str().unwrap().contains("rolling replacement"), "{body}");

                let before = d.current_revision();
                let (status, body) = call(&f, "POST", "/deployments/web/rolling-restart", json!({})).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{body}");
                let d = f.registry.get("web").unwrap();
                assert_eq!(d.state().restart_nonce, 1);
                assert_ne!(d.current_revision(), before);
                assert_eq!(body["rollout"]["revision"], d.current_revision());
            }

            #[tokio::test]
            async fn stateful_stop_reports_pending_capture_and_refuses_a_lossy_policy_edit() {
                let f = fixture(true).await;
                sandbox(&f);
                let mut spec = f.registry.get("sb").unwrap().spec.clone();
                spec.scaling.idle_action = crate::config::IdleAction::Suspend;
                let d = f.registry.update(spec).unwrap();
                d.mutate_state(|s| s.suspending.push("sb-1".into()));
                let (status, body) = call(&f, "POST", "/deployments/sb/stop", json!({"wait_secs":0})).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{body}");
                assert_eq!(body["state"], "stopping");
                assert_eq!(body["idle_action"], "suspend");
                let (status, _) = call(&f, "PATCH", "/deployments/sb/scaling", json!({"idle_action":"retain"})).await;
                assert_eq!(status, StatusCode::CONFLICT);
                f.registry.get("sb").unwrap().mutate_state(|s| {
                    s.suspending.clear();
                    s.suspended.push("sb-1".into());
                });
                let (status, body) = call(&f, "POST", "/deployments/sb/stop", json!({"wait_secs":0})).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["state"], "stopped");
                assert_eq!(body["retained"], true);
            }

            #[tokio::test]
            async fn stop_holds_the_pool_at_zero_and_start_puts_the_policy_back() {
                let f = fixture(true).await;
                sandbox(&f);

                let (status, body) =
                    call(&f, "POST", "/deployments/sb/stop", json!({"wait_secs": 0})).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["state"], "stopped");
                assert_eq!(body["retained"], true);
                let d = f.registry.get("sb").unwrap();
                assert_eq!(d.spec.scaling.max_replicas, 0);
                assert_eq!(d.state().stopped_scaling.as_ref().unwrap().max_replicas, 3);

                // A second stop must not record the zero ceiling as the policy.
                call(&f, "POST", "/deployments/sb/stop", json!({"wait_secs": 0})).await;
                let d = f.registry.get("sb").unwrap();
                assert_eq!(d.state().stopped_scaling.as_ref().unwrap().max_replicas, 3);

                // Nothing wakes a stopped sandbox, and exec says so at once.
                let (status, body) = call(
                    &f,
                    "POST",
                    "/deployments/sb/exec",
                    json!({"command": "true"}),
                )
                .await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert!(body["error"].as_str().unwrap().contains("/start"), "{body}");

                let (status, body) =
                    call(&f, "POST", "/deployments/sb/start", json!({"wait_secs": 0})).await;
                assert_eq!(status, StatusCode::ACCEPTED, "no VM can boot here: {body}");
                assert_eq!(body["state"], "starting");
                let d = f.registry.get("sb").unwrap();
                assert_eq!(d.spec.scaling.max_replicas, 3);
                assert_eq!(d.spec.scaling.scale_to_zero_after_secs, 600);
                assert!(d.state().stopped_scaling.is_none());
                // Regression: the waiter died with the response, so the pool
                // saw no demand and a scale-to-zero sandbox never booted.
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert_eq!(d.waiters(), 1, "the start's demand must outlive the response");
                assert_eq!(d.desired_replicas(), 1);
            }

            /// Regression: stop answered "stopped" as soon as the VM left the
            /// pool, before its suspend was recorded, so a restart's start in
            /// that gap booted a new VM with an empty disk.
            #[tokio::test]
            async fn a_retained_stop_waits_for_the_suspend_to_be_recorded() {
                let f = fixture(true).await;
                sandbox(&f);
                let d = f.registry.get("sb").unwrap();
                d.set_backends(vec![Arc::new(crate::deployment::VmBackend::new(
                    "sb-1".into(),
                    "127.0.0.1:1".parse().unwrap(),
                ))]);
                let registry = f.registry.clone();
                let started = std::time::Instant::now();
                let reaper = tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    registry.get("sb").unwrap().set_backends(vec![]);
                    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                    registry
                        .get("sb")
                        .unwrap()
                        .mutate_state(|s| s.suspended.push("sb-1".into()));
                });
                let (status, body) =
                    call(&f, "POST", "/deployments/sb/stop", json!({"wait_secs": 5})).await;
                reaper.await.unwrap();
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["state"], "stopped");
                assert!(
                    started.elapsed() >= std::time::Duration::from_millis(1100),
                    "returned before the suspend landed"
                );
            }

            #[tokio::test]
            async fn a_stop_that_destroys_the_disk_says_so() {
                let f = fixture(true).await;
                let (status, body) = call(
                    &f,
                    "POST",
                    "/deployments/obsolete/stop",
                    json!({"wait_secs": 0}),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["retained"], false);
                assert!(
                    body["warning"].as_str().unwrap().contains("retain"),
                    "{body}"
                );
            }

            #[tokio::test]
            async fn capacity_reports_the_host_and_the_callers_pools() {
                let f = fixture(true).await;
                sandbox(&f);
                f.registry
                    .get("sb")
                    .unwrap()
                    .mutate_state(|s| s.suspended.push("sb-old".into()));
                let (status, body) = call(&f, "GET", "/capacity", Value::Null).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["deployments"], 2);
                assert_eq!(body["stopped_vms"], 1);
                assert_eq!(body["disk_free_bytes"], 10);
                assert!(body["host"].is_object());
            }
        }

        /// Transfers end to end: a listening admin API, and a fake daemon
        /// that runs each exec in a local `sh`, so the guest side really
        /// fetches and pushes with curl.
        mod transfers_end_to_end {
            use super::*;
            use axum::routing::post;
            use serde_json::{Value, json};

            fn local_daemon() -> Router {
                local_daemon_with_path(None)
            }

            /// With `path`, the guest's PATH is that directory alone: a guest
            /// image without curl or wget.
            fn local_daemon_with_path(path: Option<PathBuf>) -> Router {
                Router::new().route(
                    "/sandbox/:id/exec",
                    post(move |Json(body): Json<Value>| async move {
                        let mut cmd = std::process::Command::new("/bin/sh");
                        cmd.arg("-c").arg(body["command"].as_str().unwrap());
                        if let Some(path) = &path {
                            cmd.env("PATH", path);
                        }
                        if let Some(env) = body["env"].as_object() {
                            for (k, v) in env {
                                cmd.env(k, v.as_str().unwrap());
                            }
                        }
                        let out = tokio::task::spawn_blocking(move || cmd.output().unwrap()).await.unwrap();
                        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                        Json(json!({"stdout": stdout, "stderr": stderr, "output": format!("{stdout}{stderr}"),
                                    "exit_code": out.status.code().unwrap_or(-1)}))
                    }),
                )
            }

            struct Live {
                f: Fixture,
                base: String,
                http: reqwest::Client,
            }

            async fn live() -> Live {
                live_with(local_daemon()).await
            }

            async fn live_with(daemon: Router) -> Live {
                let mut f = fixture_with_backend(true, daemon, None).await;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let base = format!("http://{}", listener.local_addr().unwrap());
                let transfers = crate::transfers::Transfers::open(
                    crate::transfers::TransferConfig {
                        public_url: base.clone(),
                        guest_url: base.clone(),
                        dir: f.root.join("transfers"),
                        max_bytes: 1 << 20,
                        budget_bytes: 8 << 20,
                    },
                    f.registry.clone(),
                    f.state.autoscaler.vms().clone(),
                    f.state.metrics.clone(),
                    f.state.feed.clone(),
                )
                .unwrap();
                f.state.transfers = Some(transfers);
                let vm = Arc::new(crate::deployment::VmBackend::new(
                    "sb-1".into(),
                    "127.0.0.1:1".parse().unwrap(),
                ));
                f.registry.get("obsolete").unwrap().set_backends(vec![vm]);
                let app = router(f.state.clone())
                    .into_make_service_with_connect_info::<std::net::SocketAddr>();
                tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
                Live {
                    f,
                    base,
                    http: reqwest::Client::new(),
                }
            }

            async fn post_json(l: &Live, path: &str, body: Value) -> (StatusCode, Value) {
                let r = l
                    .http
                    .post(format!("{}{path}", l.base))
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                let status = StatusCode::from_u16(r.status().as_u16()).unwrap();
                (status, r.json().await.unwrap_or(Value::Null))
            }

            fn tarball(root: &FsPath) -> Vec<u8> {
                let src = root.join("src");
                std::fs::create_dir_all(src.join("lib")).unwrap();
                std::fs::write(src.join("README.md"), "hello").unwrap();
                std::fs::write(src.join("lib").join("a.bin"), vec![0u8, 1, 2, 255]).unwrap();
                let out = std::process::Command::new("tar")
                    .args(["-czf", "-", "-C"])
                    .arg(&src)
                    .arg(".")
                    .output()
                    .unwrap();
                out.stdout
            }

            /// A bin directory with what the guest scripts need, and no curl or wget.
            fn bare_bin(root: &FsPath) -> PathBuf {
                let bin = root.join("bare-bin");
                std::fs::create_dir_all(&bin).unwrap();
                for tool in [
                    "sh",
                    "tar",
                    "gzip",
                    "base64",
                    "wc",
                    "tr",
                    "head",
                    "tail",
                    "mkdir",
                    "mv",
                    "rm",
                    "od",
                    "cut",
                    "sha256sum",
                    "dirname",
                    "cat",
                    "touch",
                ] {
                    if let Ok(found) = which(tool) {
                        let _ = std::os::unix::fs::symlink(found, bin.join(tool));
                    }
                }
                bin
            }

            fn which(tool: &str) -> Result<PathBuf, ()> {
                for dir in ["/usr/bin", "/bin", "/usr/local/bin"] {
                    let p = FsPath::new(dir).join(tool);
                    if p.exists() {
                        return Ok(p);
                    }
                }
                Err(())
            }

            #[tokio::test]
            async fn without_curl_or_wget_small_transfers_go_over_the_console() {
                let scratch = std::env::temp_dir().join(format!(
                    "app-lb-bare-{}-{}",
                    std::process::id(),
                    FIXTURE.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&scratch).unwrap();
                let bin = bare_bin(&scratch);
                let l = live_with(local_daemon_with_path(Some(bin))).await;
                let dest = l.f.root.join("guest").join("app");
                let (status, created) = post_json(
                    &l,
                    "/deployments/obsolete/transfers",
                    json!({"direction": "in", "path": dest.display().to_string(), "extract": "tar.gz"}),
                )
                .await;
                assert_eq!(status, StatusCode::CREATED, "{created}");
                let upload = created["upload_url"].as_str().unwrap().to_string();
                let r = l
                    .http
                    .put(&upload)
                    .body(tarball(&l.f.root))
                    .send()
                    .await
                    .unwrap();
                let applied: Value = r.json().await.unwrap();
                assert_eq!(applied["state"], "applied", "{applied}");
                assert_eq!(
                    std::fs::read(dest.join("lib").join("a.bin")).unwrap(),
                    vec![0u8, 1, 2, 255]
                );

                let (status, out) = post_json(
                    &l,
                    "/deployments/obsolete/transfers",
                    json!({"direction": "out", "path": dest.display().to_string()}),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{out}");
                assert_eq!(out["state"], "ready");
                let r = l
                    .http
                    .get(out["download_url"].as_str().unwrap())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), 200);
                let tgz = r.bytes().await.unwrap();
                assert_eq!(
                    &tgz[..2],
                    &[0x1f, 0x8b],
                    "a directory comes out as a tar.gz"
                );
                let _ = std::fs::remove_dir_all(scratch);
            }

            #[tokio::test]
            async fn an_archive_goes_in_and_a_directory_comes_out() {
                if std::process::Command::new("curl")
                    .arg("--version")
                    .output()
                    .is_err()
                {
                    eprintln!("no curl on this machine; skipping");
                    return;
                }
                let l = live().await;
                let dest = l.f.root.join("guest").join("app");
                let (status, created) = post_json(
                    &l,
                    "/deployments/obsolete/transfers",
                    json!({"direction": "in", "path": dest.display().to_string(), "extract": "auto"}),
                )
                .await;
                assert_eq!(status, StatusCode::CREATED, "{created}");
                let upload = created["upload_url"].as_str().unwrap().to_string();

                let bytes = tarball(&l.f.root);
                let r = l
                    .http
                    .put(&upload)
                    .body(bytes.clone())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), 200);
                let applied: Value = r.json().await.unwrap();
                assert_eq!(applied["state"], "applied", "{applied}");
                assert_eq!(
                    std::fs::read_to_string(dest.join("README.md")).unwrap(),
                    "hello"
                );
                assert_eq!(
                    std::fs::read(dest.join("lib").join("a.bin")).unwrap(),
                    vec![0u8, 1, 2, 255]
                );
                assert!(
                    !dest
                        .join(format!(
                            ".heyo-transfer-{}",
                            created["id"].as_str().unwrap()
                        ))
                        .exists()
                );

                // The upload URL was spent by the complete body.
                assert_eq!(
                    l.http
                        .put(&upload)
                        .body(bytes)
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    404
                );

                let (status, out) = post_json(
                    &l,
                    "/deployments/obsolete/transfers",
                    json!({"direction": "out", "path": dest.display().to_string()}),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{out}");
                assert_eq!(out["state"], "ready");
                let download = out["download_url"].as_str().unwrap().to_string();
                for _ in 0..3 {
                    let r = l.http.get(&download).send().await.unwrap();
                    assert_eq!(r.status(), 200);
                    let tgz = r.bytes().await.unwrap();
                    let listing = std::process::Command::new("sh")
                        .arg("-c")
                        .arg("tar -tzf -")
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .spawn()
                        .and_then(|mut c| {
                            use std::io::Write as _;
                            c.stdin.take().unwrap().write_all(&tgz)?;
                            c.wait_with_output()
                        })
                        .unwrap();
                    assert!(String::from_utf8_lossy(&listing.stdout).contains("lib/a.bin"));
                }
                assert_eq!(
                    l.http.get(&download).send().await.unwrap().status(),
                    404,
                    "three downloads, then gone"
                );
                assert_eq!(
                    l.http
                        .get(format!("{}/transfers/nope", l.base))
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    404
                );
            }

            #[tokio::test]
            async fn an_upload_past_its_cap_is_refused_and_leaves_nothing() {
                let l = live().await;
                let (_, created) = post_json(
                    &l,
                    "/deployments/obsolete/transfers",
                    json!({"direction": "in", "path": "/workspace/big", "max_bytes": 10, "apply_on_upload": false}),
                )
                .await;
                let upload = created["upload_url"].as_str().unwrap().to_string();
                let r = l
                    .http
                    .put(&upload)
                    .body(vec![0u8; 11])
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), 413);
                let r = l
                    .http
                    .put(&upload)
                    .body(vec![1u8; 10])
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), 200, "a refused upload leaves the token usable");
                let stored: Value = r.json().await.unwrap();
                assert_eq!(
                    (stored["state"].as_str(), stored["size"].as_u64()),
                    (Some("uploaded"), Some(10))
                );
                assert!(
                    stored.get("upload_url").is_none(),
                    "a view never repeats a URL"
                );
            }

            #[tokio::test]
            async fn without_a_public_url_transfers_are_off() {
                let f = fixture(true).await;
                let req = Request::builder()
                    .method("POST")
                    .uri("/deployments/obsolete/transfers")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"direction": "in", "path": "/w"}).to_string(),
                    ))
                    .unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| {
                    <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)
                })
                .await
                .unwrap();
                let response = app.call(req).await.unwrap();
                assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
            }
        }

        /// Fleet tokens: minted only where gateways are configured, exported
        /// only to fleet-wide callers, and read-only where they are mirrored.
        mod fleet_tokens {
            use super::*;
            use crate::tokens::{AdminScope, NewToken};

            fn new(name: &str, fleet: bool) -> NewToken {
                NewToken { tunnel: false, fleet, name: name.into(), admin: AdminScope::Admin, namespace: None,
                    deployments: vec!["*".into()], expires_in_secs: None }
            }

            /// Make the fixture a control plane with one configured gateway.
            fn control_plane(f: &mut Fixture) {
                let path = f.root.join("views.json");
                std::fs::write(&path, serde_json::to_vec(&serde_json::json!({"revision":1,"config":{
                    "gateways":[{"id":"us4","region":"US4","url":"https://admin.us4.example",
                        "auth":{"secret":"fleet-observer-us4","key":"token"}}],
                    "control_plane":[]}})).unwrap()).unwrap();
                let views = crate::fleet::ViewStore::open(path, f.state.secrets.clone(), [None, None]).unwrap();
                f.state.views = Some(Arc::new(views));
            }

            async fn body(r: Response) -> (StatusCode, serde_json::Value) {
                let status = r.status();
                let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
                (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
            }

            fn operator(f: &Fixture) -> Caller {
                let (summary, _) = f.state.tokens.mint(new("operator", false), now_secs()).unwrap();
                Caller::Token(f.state.tokens.get(&summary.id).unwrap())
            }

            #[tokio::test]
            async fn only_a_control_plane_mints_fleet_tokens() {
                let mut f = fixture(true).await;
                let (status, v) = body(mint_token(State(f.state.clone()), None, Json(new("deploy", true))).await).await;
                assert_eq!(status, StatusCode::CONFLICT, "{v}");
                assert!(f.state.tokens.list().is_empty(), "a refused mint leaves nothing behind");

                control_plane(&mut f);
                let (status, v) = body(mint_token(State(f.state.clone()), None, Json(new("deploy", true))).await).await;
                assert_eq!(status, StatusCode::CREATED, "{v}");
                assert_eq!(v["fleet"], true);
            }

            #[tokio::test]
            async fn the_export_carries_only_fleet_tokens_to_fleet_wide_callers() {
                let mut f = fixture(true).await;
                control_plane(&mut f);
                let op = operator(&f);
                f.state.tokens.mint(new("deploy", true), now_secs()).unwrap();

                let (status, v) = body(fleet_tokens_export(State(f.state.clone()), axum::Extension(op)).await).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                let tokens = v["tokens"].as_array().unwrap();
                assert_eq!(tokens.len(), 1, "the operator's own token is not exported");
                assert_eq!(tokens[0]["name"], "deploy");
                assert_eq!(tokens[0]["secret_sha256"].as_str().unwrap().len(), 64);
                assert!(!v.to_string().contains("applb_"), "never a secret");

                let (summary, _) = f.state.tokens.mint(NewToken { namespace: Some("team-a".into()), ..new("ns", false) }, now_secs()).unwrap();
                let confined = Caller::Token(f.state.tokens.get(&summary.id).unwrap());
                let (status, _) = body(fleet_tokens_export(State(f.state.clone()), axum::Extension(confined)).await).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                let (status, _) = body(fleet_tokens_export(State(f.state.clone()), axum::Extension(Caller::Ungated)).await).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
            }

            #[tokio::test]
            async fn a_server_that_is_not_a_control_plane_exports_nothing() {
                let f = fixture(true).await;
                let op = operator(&f);
                let (status, _) = body(fleet_tokens_export(State(f.state.clone()), axum::Extension(op)).await).await;
                assert_eq!(status, StatusCode::CONFLICT);
            }

            #[tokio::test]
            async fn a_mirrored_token_is_listed_but_changed_and_revoked_only_at_its_control_plane() {
                let f = fixture(true).await;
                let cp = crate::tokens::TokenStore::new(f.root.join("cp-tokens.json"));
                let (t, secret) = cp.mint(new("deploy", true), now_secs()).unwrap();
                f.state.tokens.replace_mirror("us2", cp.fleet_export(now_secs())).unwrap();

                let (status, v) = body(get_token(State(f.state.clone()), None, Path(t.id.clone())).await).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                assert_eq!(v["mirrored_from"], "us2");

                let (status, v) = body(revoke_token(State(f.state.clone()), None, Path(t.id.clone())).await).await;
                assert_eq!(status, StatusCode::CONFLICT, "{v}");
                assert!(v.to_string().contains("us2"), "the refusal names where to go: {v}");
                let patch: crate::tokens::TokenPatch = serde_json::from_value(serde_json::json!({"name":"renamed"})).unwrap();
                let (status, _) = body(patch_token(State(f.state.clone()), None, Path(t.id.clone()), Json(patch)).await).await;
                assert_eq!(status, StatusCode::CONFLICT);
                assert!(f.state.tokens.verify(&secret, now_secs()).is_some(), "still accepted after the refusals");
            }

            #[tokio::test]
            async fn unbinding_the_authority_stops_accepting_its_tokens() {
                let f = fixture(true).await;
                let cp = crate::tokens::TokenStore::new(f.root.join("cp-tokens.json"));
                let (_, secret) = cp.mint(new("deploy", true), now_secs()).unwrap();
                f.state.tokens.replace_mirror("us2", cp.fleet_export(now_secs())).unwrap();
                // No views at all: nothing names a token authority.
                sync_fleet_tokens(&f.state).await;
                assert!(f.state.tokens.verify(&secret, now_secs()).is_none());
                assert_eq!(f.state.token_sync.lock().unwrap().authority, None);
            }
        }

        /// The token routes for a namespace-confined caller, end to end through
        /// the handlers: what it may mint, see, re-scope and revoke.
        /// `/namespaces/:name/artifacts`, end to end through the real router and
        /// gate, against a fake `art serve` that records what reached it.
        mod artifact_gateway {
            use super::*;
            use crate::store_gateway::GlobalStore;
            use crate::tokens::{AdminScope, NewToken};

            const D: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            const KEY: &str = "the-store-key";

            #[derive(Default)]
            struct Seen {
                requests: std::sync::Mutex<Vec<(String, String, Option<String>, Vec<u8>)>>,
            }

            /// A store that answers only to `KEY`, like `art serve` with `ART_API_KEY`.
            async fn fake_store() -> (String, Arc<Seen>) {
                let seen = Arc::new(Seen::default());
                let rec = seen.clone();
                let app = Router::new().fallback(move |req: Request<Body>| {
                    let rec = rec.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let auth = parts.headers.get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok()).map(str::to_string);
                        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap().to_vec();
                        let path = parts.uri.path().to_string();
                        rec.requests.lock().unwrap().push((parts.method.to_string(), path.clone(), auth.clone(), bytes));
                        if auth.as_deref() != Some(&format!("Bearer {KEY}")) {
                            return (StatusCode::UNAUTHORIZED, "bad key").into_response();
                        }
                        match (parts.method.as_str(), path.as_str()) {
                            ("GET", "/tags") => Json(serde_json::json!([
                                {"tag": "us5/app:v1", "digest": D},
                                {"tag": "us50/app:v1", "digest": D},
                                {"tag": "team-b/secret:v1", "digest": D},
                            ])).into_response(),
                            ("PUT", p) if p.starts_with("/blobs/") => StatusCode::CREATED.into_response(),
                            ("GET", p) if p.starts_with("/blobs/") => "hello".into_response(),
                            ("PUT", p) if p.starts_with("/tags/") => {
                                Json(serde_json::json!({"tag": &p[6..], "digest": D})).into_response()
                            }
                            _ => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                });
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
                (url, seen)
            }

            async fn gated(store: Option<GlobalStore>) -> Fixture {
                let mut f = fixture(true).await;
                f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                f.state.gate_admin = true;
                f.state.gate_view = true;
                f.state.artifact_store = Arc::new(crate::store_gateway::StoreSlot::new(store));
                f
            }

            fn token(f: &Fixture, ns: &str, admin: AdminScope, deployments: &[&str]) -> String {
                f.state.tokens.mint(NewToken { tunnel: false,
                    fleet: false,
                    name: "artifact test".into(),
                    admin,
                    namespace: Some(ns.into()),
                    deployments: deployments.iter().map(|d| d.to_string()).collect(),
                    expires_in_secs: None,
                }, now_secs()).unwrap().1
            }

            async fn send(f: &Fixture, method: &str, path: &str, bearer: &str, body: &'static [u8]) -> (StatusCode, Vec<u8>) {
                let req = Request::builder().method(method).uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::from(body)).unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                let response = app.call(req).await.unwrap();
                let status = response.status();
                (status, axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec())
            }

            #[tokio::test]
            async fn a_namespace_publishes_and_reads_its_own_artifacts_with_app_lbs_key() {
                let (url, seen) = fake_store().await;
                let f = gated(Some(GlobalStore::new(&url, Some(KEY.into())).unwrap())).await;
                let admin = token(&f, "us5", AdminScope::Admin, &[]);

                let (status, body) = send(&f, "GET", "/namespaces/us5/artifacts", &admin, b"").await;
                assert_eq!(status, StatusCode::OK);
                let summary: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(summary["available"], true);
                assert_eq!(summary["prefix"], "us5/");
                assert!(!String::from_utf8_lossy(&body).contains(&url), "the store's URL is app-lb's business");

                let (status, _) = send(&f, "PUT", &format!("/namespaces/us5/artifacts/blobs/{D}"), &admin, b"hello").await;
                assert_eq!(status, StatusCode::CREATED);
                let (status, _) = send(&f, "PUT", "/namespaces/us5/artifacts/tags/us5/app:v2", &admin, D.as_bytes()).await;
                assert_eq!(status, StatusCode::OK);
                // One percent-encoded segment, as the MCP server sends it,
                // reaches the same store path as the spelled-out form.
                let (status, _) = send(&f, "PUT", "/namespaces/us5/artifacts/tags/us5%2Fapp%3Av3", &admin, D.as_bytes()).await;
                assert_eq!(status, StatusCode::OK);
                let (status, _) = send(&f, "PUT", "/namespaces/us5/artifacts/tags/team-b%2Fsecret%3Av1", &admin, D.as_bytes()).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "encoding does not smuggle a ref past the wall");
                let (status, bytes) = send(&f, "GET", &format!("/namespaces/us5/artifacts/blobs/{D}"), &admin, b"").await;
                assert_eq!((status, bytes.as_slice()), (StatusCode::OK, &b"hello"[..]));

                let (status, body) = send(&f, "GET", "/namespaces/us5/artifacts/tags", &admin, b"").await;
                assert_eq!(status, StatusCode::OK);
                let tags: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
                assert_eq!(tags.len(), 1, "only us5/ survives: {tags:?}");
                assert_eq!(tags[0]["tag"], "us5/app:v1");

                let reqs = seen.requests.lock().unwrap();
                assert!(reqs.iter().all(|(_, _, auth, _)| auth.as_deref() == Some(&format!("Bearer {KEY}")[..])),
                    "every forwarded request carries app-lb's key, never the caller's token");
                assert!(reqs.iter().any(|(m, p, _, b)| m == "PUT" && p == &format!("/blobs/{D}") && b == b"hello"));
                assert!(reqs.iter().any(|(m, p, _, b)| m == "PUT" && p == "/tags/us5/app:v2" && b == D.as_bytes()));
                assert!(reqs.iter().any(|(m, p, _, _)| m == "PUT" && p == "/tags/us5/app:v3"));
                assert!(!reqs.iter().any(|(_, p, _, _)| p.contains("team-b")));
            }

            #[tokio::test]
            async fn nothing_outside_the_namespace_reaches_the_store() {
                let (url, seen) = fake_store().await;
                let f = gated(Some(GlobalStore::new(&url, Some(KEY.into())).unwrap())).await;
                let us5_admin = token(&f, "us5", AdminScope::Admin, &[]);
                let us5_view = token(&f, "us5", AdminScope::View, &[]);
                let us5_narrow = token(&f, "us5", AdminScope::Admin, &["web"]);
                let team_b = token(&f, "team-b", AdminScope::Admin, &[]);

                for (who, method, path, want) in [
                    // Another namespace's tag, named from inside this one.
                    (&us5_admin, "PUT", "/namespaces/us5/artifacts/tags/team-b/secret:v1", StatusCode::FORBIDDEN),
                    (&us5_admin, "GET", "/namespaces/us5/artifacts/manifests/team-b/secret:v1", StatusCode::FORBIDDEN),
                    // Store-wide routes do not exist here.
                    (&us5_admin, "GET", "/namespaces/us5/artifacts/usage", StatusCode::FORBIDDEN),
                    (&us5_admin, "GET", "/namespaces/us5/artifacts/blobs", StatusCode::FORBIDDEN),
                    // Another namespace's path entirely.
                    (&us5_admin, "GET", "/namespaces/team-b/artifacts/tags", StatusCode::FORBIDDEN),
                    (&team_b, "PUT", "/namespaces/us5/artifacts/tags/us5/app:v1", StatusCode::FORBIDDEN),
                    // Read-only callers: a view token, and one narrowed to some deployments.
                    (&us5_view, "PUT", "/namespaces/us5/artifacts/tags/us5/app:v1", StatusCode::FORBIDDEN),
                    (&us5_narrow, "PUT", "/namespaces/us5/artifacts/tags/us5/app:v1", StatusCode::FORBIDDEN),
                    (&us5_narrow, "DELETE", "/namespaces/us5/artifacts/tags/us5/app:v1", StatusCode::FORBIDDEN),
                ] {
                    let (status, body) = send(&f, method, path, who, D.as_bytes()).await;
                    assert_eq!(status, want, "{method} {path}: {}", String::from_utf8_lossy(&body));
                }
                assert!(seen.requests.lock().unwrap().is_empty(), "every refusal happened before the store");

                // Both read-only callers may still read.
                for who in [&us5_view, &us5_narrow] {
                    assert_eq!(send(&f, "GET", "/namespaces/us5/artifacts/tags", who, b"").await.0, StatusCode::OK);
                }
                // And no credential at all is a 401, as on every gated route.
                let req = Request::builder().uri("/namespaces/us5/artifacts/tags").body(Body::empty()).unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                assert_eq!(app.call(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);
            }

            #[tokio::test]
            async fn a_missing_or_misconfigured_store_is_app_lbs_problem_not_the_callers() {
                let f = gated(None).await;
                let admin = token(&f, "us5", AdminScope::Admin, &[]);
                assert_eq!(send(&f, "GET", "/namespaces/us5/artifacts/tags", &admin, b"").await.0, StatusCode::SERVICE_UNAVAILABLE);
                let (_, body) = send(&f, "GET", "/namespaces/us5/artifacts", &admin, b"").await;
                assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["available"], false);

                // The store refuses app-lb's key: a 502, so the caller does not
                // go chasing their own (perfectly good) token.
                let (url, _) = fake_store().await;
                let f = gated(Some(GlobalStore::new(&url, Some("wrong".into())).unwrap())).await;
                let admin = token(&f, "us5", AdminScope::Admin, &[]);
                for (method, path) in [("GET", "/namespaces/us5/artifacts/tags"), ("PUT", "/namespaces/us5/artifacts/tags/us5/app:v1")] {
                    assert_eq!(send(&f, method, path, &admin, D.as_bytes()).await.0, StatusCode::BAD_GATEWAY, "{method} {path}");
                }

                // No key at all: reads go anonymously, writes are refused here.
                let f = gated(Some(GlobalStore::new(&url, None).unwrap())).await;
                let admin = token(&f, "us5", AdminScope::Admin, &[]);
                assert_eq!(send(&f, "PUT", "/namespaces/us5/artifacts/tags/us5/app:v1", &admin, D.as_bytes()).await.0, StatusCode::SERVICE_UNAVAILABLE);
            }
        }

        /// Hostnames a namespace may claim, and tunnels registered through
        /// the namespace surface.
        /// app-obs's alert rules, evaluator lease and send records
        /// (`/fleet/obs-alerts`): fleet-wide callers only, fleet mode only.
        mod obs_alert_routes {
            use super::*;
            use crate::fleet_store::{FileCollection, FileOptions};
            use crate::tokens::{AdminScope, NewToken};

            async fn gated(fleet: bool) -> Fixture {
                let mut f = fixture(true).await;
                f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                f.state.gate_admin = true;
                f.state.gate_view = true;
                if fleet {
                    f.state.obs_alerts = Some(Arc::new(crate::obs_alerts::ObsAlerts::new(
                        Arc::new(FileCollection::new(f.root.join("obs-alerts"), ".json", FileOptions::PLAIN)),
                        Arc::new(FileCollection::new(f.root.join("obs-alerts/fired"), ".json", FileOptions::PLAIN)),
                    )));
                }
                f
            }

            fn operator() -> String {
                use base64::Engine;
                format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"))
            }

            fn namespace_token(f: &Fixture) -> String {
                let token = f.state.tokens.mint(NewToken { tunnel: false,
                    fleet: false,
                    name: "obs alerts test".into(),
                    admin: AdminScope::Admin,
                    namespace: Some("team-a".into()),
                    deployments: vec![],
                    expires_in_secs: None,
                }, now_secs()).unwrap().1;
                format!("Bearer {token}")
            }

            async fn send(f: &Fixture, method: &str, path: &str, auth: &str, headers: &[(&str, &str)], body: String) -> (StatusCode, serde_json::Value) {
                let mut req = Request::builder().method(method).uri(path)
                    .header(header::AUTHORIZATION, auth)
                    .header(header::HOST, "admin.test:9090")
                    .header(header::CONTENT_TYPE, "application/json");
                for (k, v) in headers {
                    req = req.header(*k, *v);
                }
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                let response = app.call(req.body(Body::from(body)).unwrap()).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
                (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
            }

            fn rule(id: &str) -> String {
                serde_json::json!({"id": id, "deployment": "web", "metric": "errors", "threshold": 0}).to_string()
            }

            #[tokio::test]
            async fn rules_are_kept_claimed_once_and_deleted() {
                let f = gated(true).await;
                let op = operator();
                let (status, v) = send(&f, "PUT", "/fleet/obs-alerts/r1", &op, &[], rule("r1")).await;
                assert_eq!(status, StatusCode::NO_CONTENT, "{v}");
                let (status, v) = send(&f, "GET", "/fleet/obs-alerts", &op, &[], String::new()).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(v[0]["id"], "r1");
                assert_eq!(v[0]["threshold"], 0, "the body comes back as stored");

                // Create-only never overwrites: how app-obs imports its old file.
                let (status, _) = send(&f, "PUT", "/fleet/obs-alerts/r1", &op, &[("if-none-match", "*")], rule("r1")).await;
                assert_eq!(status, StatusCode::CONFLICT);
                let (status, _) = send(&f, "PUT", "/fleet/obs-alerts/r1", &op, &[], rule("r2")).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "the body names another rule");

                let claim = |m: i64| serde_json::json!({"minute": m}).to_string();
                let (status, v) = send(&f, "POST", "/fleet/obs-alerts/r1/fired", &op, &[], claim(60_000)).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                let (status, _) = send(&f, "POST", "/fleet/obs-alerts/r1/fired", &op, &[], claim(60_000)).await;
                assert_eq!(status, StatusCode::CONFLICT, "a minute is sent once");
                let (status, _) = send(&f, "POST", "/fleet/obs-alerts/nope/fired", &op, &[], claim(60_000)).await;
                assert_eq!(status, StatusCode::NOT_FOUND);

                let (status, _) = send(&f, "DELETE", "/fleet/obs-alerts/r1", &op, &[], String::new()).await;
                assert_eq!(status, StatusCode::NO_CONTENT);
                let (status, _) = send(&f, "DELETE", "/fleet/obs-alerts/r1", &op, &[], String::new()).await;
                assert_eq!(status, StatusCode::NO_CONTENT, "idempotent");
                let (_, v) = send(&f, "GET", "/fleet/obs-alerts", &op, &[], String::new()).await;
                assert_eq!(v, serde_json::json!([]));
            }

            #[tokio::test]
            async fn a_namespace_token_cannot_touch_the_fleets_rules() {
                let f = gated(true).await;
                let ns = namespace_token(&f);
                for (method, path, body) in [
                    ("GET", "/fleet/obs-alerts", String::new()),
                    ("PUT", "/fleet/obs-alerts/r1", rule("r1")),
                    ("DELETE", "/fleet/obs-alerts/r1", String::new()),
                    ("POST", "/fleet/obs-alerts/r1/fired", r#"{"minute":0}"#.to_string()),
                    ("POST", "/fleet/obs-alerts-lease", "{}".to_string()),
                ] {
                    let (status, _) = send(&f, method, path, &ns, &[], body).await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
                }
            }

            #[tokio::test]
            async fn outside_a_fleet_there_are_no_fleet_rules() {
                let f = gated(false).await;
                let (status, _) = send(&f, "GET", "/fleet/obs-alerts", &operator(), &[], String::new()).await;
                assert_eq!(status, StatusCode::NOT_FOUND);
                let (status, _) = send(&f, "POST", "/fleet/obs-alerts-lease", &operator(), &[], "{}".into()).await;
                assert_eq!(status, StatusCode::NOT_FOUND);
            }

            /// Against a real PostgreSQL (`APP_LB_FLEET_TEST_DATABASE_URL`):
            /// one host's app-obs holds the lease and renews it; the other's
            /// is refused until the holder stops renewing.
            #[tokio::test(flavor = "multi_thread")]
            async fn the_evaluator_lease_follows_whichever_app_obs_renews_it() {
                let Some(pg_a) = crate::fleet_pg::tests::test_store("obsalerts", "host-a") else {
                    eprintln!("skipped: no test database");
                    return;
                };
                let pg_b = crate::fleet_pg::tests::peer(&pg_a, "host-b");
                let mut a = gated(true).await;
                a.state.fleet_store = Some(crate::fleet_sync::Fleet::new(pg_a, a.root.join("meta.json"), vec![0; 32]));
                let mut b = gated(true).await;
                b.state.fleet_store = Some(crate::fleet_sync::Fleet::new(pg_b, b.root.join("meta.json"), vec![0; 32]));
                let op = operator();

                let (status, v) = send(&a, "POST", "/fleet/obs-alerts-lease", &op, &[], "{}".into()).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                let epoch = v["epoch"].as_u64().unwrap();
                assert_eq!(v["ttl_ms"], crate::fleet_sync::LEASE_TTL.as_millis() as u64);
                let (status, _) = send(&b, "POST", "/fleet/obs-alerts-lease", &op, &[], "{}".into()).await;
                assert_eq!(status, StatusCode::CONFLICT, "held by host-a's app-obs");
                let renew = serde_json::json!({"epoch": epoch}).to_string();
                let (status, v) = send(&a, "POST", "/fleet/obs-alerts-lease", &op, &[], renew.clone()).await;
                assert_eq!((status, v["epoch"].as_u64()), (StatusCode::OK, Some(epoch)), "renewed at the same epoch");
                // Someone else's epoch renews nothing.
                let wrong = serde_json::json!({"epoch": epoch + 7}).to_string();
                let (status, _) = send(&b, "POST", "/fleet/obs-alerts-lease", &op, &[], wrong).await;
                assert_eq!(status, StatusCode::CONFLICT);
            }
        }

        mod namespace_hosts {
            use super::*;
            use crate::tokens::{AdminScope, NewToken};

            async fn gated() -> Fixture {
                let mut f = fixture(true).await;
                f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                f.state.gate_admin = true;
                f.state.gate_view = true;
                f
            }

            fn token(f: &Fixture, ns: &str) -> String {
                f.state.tokens.mint(NewToken { tunnel: false,
                    fleet: false,
                    name: "hosts test".into(),
                    admin: AdminScope::Admin,
                    namespace: Some(ns.into()),
                    deployments: vec![],
                    expires_in_secs: None,
                }, now_secs()).unwrap().1
            }

            async fn send(f: &Fixture, method: &str, path: &str, auth: &str, body: String) -> (StatusCode, String) {
                let req = Request::builder().method(method).uri(path)
                    .header(header::AUTHORIZATION, auth)
                    .header(header::HOST, "admin.test:9090")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body)).unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                let response = app.call(req).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }

            fn operator() -> String {
                use base64::Engine;
                format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"))
            }

            fn static_spec(id: &str, ns: &str, host: &str) -> String {
                serde_json::json!({"id": id, "namespace": ns, "routes": [{"host": host}], "upstreams": ["127.0.0.1:1"]}).to_string()
            }

            #[tokio::test]
            async fn private_network_routes_enforce_namespace_and_write_permissions() {
                let f = gated().await;
                let (status, body) = send(&f, "PUT", "/namespaces/team-a/owner", &operator(),
                    serde_json::json!({"owner_account":"account-a"}).to_string()).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                let admin = format!("Bearer {}", token(&f, "team-a"));
                let viewer = format!("Bearer {}", f.state.tokens.mint(NewToken {
                    tunnel: false, fleet: false, name: "network viewer".into(),
                    admin: AdminScope::View, namespace: Some("team-a".into()),
                    deployments: vec![], expires_in_secs: None,
                }, now_secs()).unwrap().1);
                let base = "/namespaces/team-a/private-networks";
                for (method, suffix, body) in [
                    ("GET", "", ""), ("GET", "/backend", ""),
                    ("POST", "", r#"{"id":"backend","subnet":"10.42.0.0/24","groups":[]}"#),
                    ("PUT", "/backend", r#"{"revision":1,"groups":[]}"#),
                    ("DELETE", "/backend?revision=1", ""),
                    ("POST", "/backend/reconcile", ""),
                ] {
                    let path = format!("{base}{suffix}");
                    assert_eq!(send(&f, method, &path, "", body.into()).await.0, StatusCode::UNAUTHORIZED);
                    assert_eq!(send(&f, method, &path.replace("team-a", "team-b"), &admin, body.into()).await.0,
                        StatusCode::FORBIDDEN);
                    let admitted = if method == "GET" && suffix.is_empty() { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
                    let expected = if method == "GET" { admitted } else { StatusCode::FORBIDDEN };
                    assert_eq!(send(&f, method, &path, &viewer, body.into()).await.0, expected, "{method} {path}");
                    assert_eq!(send(&f, method, &path, &admin, body.into()).await.0,
                        admitted, "authorized request must reach the network handler");
                }
                let injected = r#"{"id":"backend","subnet":"10.42.0.0/24","groups":[],"account":"other"}"#;
                assert_eq!(send(&f, "POST", base, &admin, injected.into()).await.0, StatusCode::UNPROCESSABLE_ENTITY);
                let ungated = fixture(true).await;
                assert_eq!(send(&ungated, "GET", base, "", String::new()).await.0, StatusCode::UNAUTHORIZED);
            }

            #[tokio::test]
            async fn private_network_authority_uses_recorded_owner_and_blocks_namespace_removal() {
                use serde_json::{json, Value};
                let mut f = gated().await;
                assert_eq!(send(&f, "PUT", "/namespaces/team-a/owner", &operator(),
                    json!({"owner_account":"account-a"}).to_string()).await.0, StatusCode::OK);
                let authority = Router::new().route("/private-network-v1/control", axum::routing::post(
                    |headers: HeaderMap, Json(request): Json<Value>| async move {
                        assert_eq!(headers[header::AUTHORIZATION], "Bearer local-test-only");
                        assert_eq!(request["scope"], json!({"account":"account-a","namespace":"team-a"}));
                        match request["action"]["action"].as_str().unwrap() {
                            "list" => Json(json!([{"id":"backend"}])).into_response(),
                            "get" => Json(json!({"id":"backend","status":"ready","groups":[{"id":"app","rules":[]}]})).into_response(),
                            _ => (StatusCode::CONFLICT, "sensitive controller stderr").into_response(),
                        }
                    }));
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let server = tokio::spawn(async move { axum::serve(listener, authority).await.unwrap() });
                f.state.secrets.put(serde_json::from_value(json!({
                    "id":"network-authority", "data":{"token":"local-test-only"}
                })).unwrap());
                f.state.private_network_controller = Some(serde_json::from_value(json!({
                    "url":url, "auth":{"secret":"network-authority"}
                })).unwrap());
                let auth = format!("Bearer {}", token(&f, "team-a"));
                let (status, body) = send(&f, "GET", "/namespaces/team-a/private-networks", &auth, String::new()).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!([{"id":"backend"}]));
                assert_eq!(send(&f, "DELETE", "/namespaces/team-a", &operator(), String::new()).await.0, StatusCode::CONFLICT);
                assert_eq!(send(&f, "PUT", "/namespaces/team-a/owner", &operator(),
                    json!({"owner_account":"account-b"}).to_string()).await.0, StatusCode::CONFLICT);
                let (status, body) = send(&f, "POST", "/namespaces/team-a/private-networks/backend/reconcile", &auth, String::new()).await;
                assert_eq!(status, StatusCode::CONFLICT);
                assert!(!body.contains("sensitive"));
                assert_eq!(f.state.namespaces.get("team-a").unwrap().owner_account.as_deref(), Some("account-a"));
                server.abort();
            }

            #[tokio::test]
            async fn namespace_token_billing_uses_recorded_owner_on_create_and_update() {
                use serde_json::{Value, json};
                let f = gated().await;
                let (status, body) = send(&f, "PUT", "/namespaces/team-a/owner", &operator(),
                    json!({"owner_account": "acc-team-a"}).to_string()).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                let auth = format!("Bearer {}", token(&f, "team-a"));

                // Missing ownership, explicit nulls, and fabricated identities
                // all resolve to the recorded owner, even with an inferred namespace.
                for ownership in [json!({}), json!({"account_id": null, "user_id": null}),
                    json!({"account_id": "acc-other", "user_id": "user-other"})] {
                    let mut spec = json!({"id": "billed", "routes": [{"host": "billed.example"}],
                        "upstreams": ["127.0.0.1:1"]});
                    spec.as_object_mut().unwrap().extend(ownership.as_object().unwrap().clone());
                    for (method, path) in [("POST", "/deployments"), ("PUT", "/deployments/billed")] {
                        let (status, body) = send(&f, method, path, &auth, spec.to_string()).await;
                        assert!(status.is_success(), "{method}: {status} {body}");
                        let (status, body) = send(&f, "GET", "/deployments/billed", &auth, String::new()).await;
                        assert_eq!(status, StatusCode::OK, "{body}");
                        let body: Value = serde_json::from_str(&body).unwrap();
                        assert_eq!(body["spec"]["namespace"], "team-a");
                        assert_eq!(body["spec"]["account_id"], "acc-team-a");
                        assert!(body["spec"]["user_id"].is_null());
                    }
                }
                // A pre-fix record is unchanged by merely reading it. A normal
                // spec update through the namespace token supplies attribution.
                let legacy = static_spec("legacy", "team-a", "legacy.example");
                assert!(send(&f, "POST", "/deployments", &operator(), legacy.clone()).await.0.is_success());
                let (_, body) = send(&f, "GET", "/deployments/legacy", &auth, String::new()).await;
                assert!(serde_json::from_str::<Value>(&body).unwrap()["spec"]["account_id"].is_null());
                assert!(send(&f, "PUT", "/deployments/legacy", &auth, legacy).await.0.is_success());
                let (_, body) = send(&f, "GET", "/deployments/legacy", &auth, String::new()).await;
                assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["spec"]["account_id"], "acc-team-a");

                let (status, _) = send(&f, "PUT", "/namespaces/team-a/owner", &auth,
                    json!({"owner_account": "acc-other"}).to_string()).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
            }

            #[tokio::test]
            async fn namespace_policy_admission_uses_authoritative_owner() {
                use serde_json::{Value, json};
                let f = gated().await;
                let (status, body) = send(&f, "PUT", "/namespaces/team-a/owner", &operator(),
                    json!({"owner_account": "acc-team-a"}).to_string()).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                let auth = format!("Bearer {}", token(&f, "team-a"));
                for account in [Value::Null, json!("forged-account")] {
                    let spec = json!({"id":"protected", "namespace":"team-a", "account_id":account,
                        "routes":[{"host":"protected.example"}], "placement":{"mode":"pinned","home":"test"},
                        "vm":{"driver":"firecracker","port":80,"correlated_creates":true,
                            "company_policy":{"company":"alpha","role":"api"}},
                        "scaling":{"min_replicas":0,"max_replicas":1}});
                    for (method, path) in [("POST", "/deployments"), ("PUT", "/deployments/protected")] {
                        let (status, body) = send(&f, method, path, &auth, spec.to_string()).await;
                        assert!(status.is_success(), "{method}: {status} {body}");
                        let (_, body) = send(&f, "GET", "/deployments/protected", &auth, String::new()).await;
                        let body: Value = serde_json::from_str(&body).unwrap();
                        assert_eq!(body["spec"]["account_id"], "acc-team-a");
                        assert_eq!(body["spec"]["vm"]["company_policy"]["company"], "alpha");
                    }
                }
            }

            #[tokio::test]
            async fn namespace_token_billing_without_owner_never_accepts_body_identity() {
                use serde_json::{Value, json};
                let f = gated().await;
                for ns in ["undeclared", "unowned", "default"] {
                    if ns == "unowned" {
                        assert!(send(&f, "POST", "/namespaces", &operator(),
                            json!({"name": ns}).to_string()).await.0.is_success());
                    }
                    let auth = format!("Bearer {}", token(&f, ns));
                    let mut spec: Value = serde_json::from_str(&static_spec(ns, ns, &format!("{ns}.example"))).unwrap();
                    spec["account_id"] = json!("acc-other");
                    spec["user_id"] = json!("user-other");
                    for method in ["POST", "PUT"] {
                        let path = if method == "POST" { "/deployments".into() } else { format!("/deployments/{ns}") };
                        let (status, body) = send(&f, method, &path, &auth, spec.to_string()).await;
                        assert!(status.is_success(), "{status} {body}");
                        let (_, body) = send(&f, "GET", &format!("/deployments/{ns}"), &auth, String::new()).await;
                        let body: Value = serde_json::from_str(&body).unwrap();
                        assert!(body["spec"]["account_id"].is_null(), "{body}");
                        assert!(body["spec"]["user_id"].is_null(), "{body}");
                    }
                }
            }

            #[tokio::test]
            async fn operator_and_unconfined_token_billing_remains_explicit() {
                use serde_json::{Value, json};
                let mut f = gated().await;
                let (_, raw) = f.state.tokens.mint(NewToken { tunnel: false, fleet: false,
                    name: "operator automation".into(), admin: AdminScope::Admin,
                    namespace: None, deployments: vec!["*".into()], expires_in_secs: None,
                }, now_secs()).unwrap();
                for auth in [operator(), format!("Bearer {raw}"), String::new()] {
                    if auth.is_empty() { f.state.gate_admin = false; f.state.gate_view = false; }
                    let mut spec: Value = serde_json::from_str(&static_spec("explicit", "team-a", "explicit.example")).unwrap();
                    spec["account_id"] = json!("acc-explicit");
                    spec["user_id"] = json!("user-explicit");
                    for (method, path) in [("POST", "/deployments"), ("PUT", "/deployments/explicit")] {
                        let (status, body) = send(&f, method, path, &auth, spec.to_string()).await;
                        assert!(status.is_success(), "{status} {body}");
                        let (_, body) = send(&f, "GET", "/deployments/explicit", &auth, String::new()).await;
                        let body: Value = serde_json::from_str(&body).unwrap();
                        assert_eq!(body["spec"]["account_id"], "acc-explicit");
                        assert_eq!(body["spec"]["user_id"], "user-explicit");
                    }
                }
            }

            #[tokio::test]
            async fn a_namespace_cannot_route_a_host_another_namespace_routes() {
                let f = gated().await;
                let (status, body) = send(&f, "POST", "/deployments", &operator(), static_spec("shop", "team-a", "shop.example.com")).await;
                assert!(status.is_success(), "{status} {body}");
                let bob = format!("Bearer {}", token(&f, "team-b"));
                let (status, body) = send(&f, "POST", "/deployments", &bob, static_spec("copy", "team-b", "SHOP.example.com")).await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                let (status, body) = send(&f, "POST", "/deployments", &bob, static_spec("mine", "team-b", "bob.example.com")).await;
                assert!(status.is_success(), "{status} {body}");
                // The operator may share a host across namespaces on purpose.
                let (status, body) = send(&f, "POST", "/deployments", &operator(), static_spec("shared", "team-b", "shop.example.com")).await;
                assert!(status.is_success(), "{status} {body}");
            }

            async fn with_tunnels() -> Fixture {
                let mut f = gated().await;
                f.state.deploy_base_domain = Some("us2.heyo.work".into());
                let dialer = crate::tunnel_dialer::TunnelDialer::open(&f.root.join("dialer.key"), f.registry.clone()).unwrap();
                f.state.tunnels = Some(dialer);
                f
            }

            fn tunnel_token(f: &Fixture, ns: &str, names: &[&str]) -> String {
                let raw = f.state.tokens.mint(NewToken {
                    fleet: false, tunnel: true, name: "desktop".into(), admin: AdminScope::None,
                    namespace: Some(ns.into()), deployments: names.iter().map(|n| n.to_string()).collect(),
                    expires_in_secs: None,
                }, now_secs()).unwrap().1;
                format!("Bearer {raw}")
            }

            fn registration(key: &iroh::SecretKey, signer: &iroh::SecretKey, ns: &str, name: &str, host: &str, hosts: &[&str]) -> String {
                let ts = now_secs();
                let node = key.public().to_string();
                let msg = crate::tunnel_dialer::proof_message(ns, name, &node, ts, host);
                serde_json::json!({
                    "node_id": node, "hostnames": hosts,
                    "proof": {"ts": ts, "sig": crate::tunnel_dialer::sign_proof(signer, &msg)},
                }).to_string()
            }

            #[tokio::test]
            async fn a_tunnel_token_registers_its_tunnel_and_nothing_else() {
                let f = with_tunnels().await;
                let (status, out) = send(&f, "PUT", "/namespaces/sam/owner", &operator(),
                    serde_json::json!({"owner_account": "acc-sam"}).to_string()).await;
                assert_eq!(status, StatusCode::OK, "{out}");
                let auth = tunnel_token(&f, "sam", &["desktop"]);
                let key = iroh::SecretKey::generate();
                let body = registration(&key, &key, "sam", "desktop", "admin.test", &["desktop--sam.us2.heyo.work"]);
                let (status, out) = send(&f, "PUT", "/namespaces/sam/tunnels/desktop", &auth, body).await;
                assert_eq!(status, StatusCode::OK, "{out}");
                let out: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(out["urls"][0], "https://desktop--sam.us2.heyo.work");
                assert_eq!(out["dialer_ids"][0], f.state.tunnels.as_ref().unwrap().id());
                let (_, out) = send(&f, "GET", "/deployments/desktop", &operator(), String::new()).await;
                let out: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(out["spec"]["account_id"], "acc-sam");
                assert!(out["spec"]["user_id"].is_null());
                let d = f.registry.get("desktop").unwrap();
                assert_eq!(d.spec.namespace, "sam");
                assert_eq!(d.spec.tunnel.as_ref().unwrap().node_id, key.public().to_string());
                assert_eq!(d.spec.health.path.as_deref(), Some(crate::proxy::TUNNEL_HEALTH_PATH));
                assert_eq!(d.backends().len(), 1, "the dialer gave it its bridge");
                assert!(d.backends()[0].peer.starts_with("127.0.0.1:"));

                // A refresh keeps the live pool: no gap while it re-bridges.
                let again = registration(&key, &key, "sam", "desktop", "admin.test", &["desktop--sam.us2.heyo.work"]);
                let (status, _) = send(&f, "PUT", "/namespaces/sam/tunnels/desktop", &auth, again).await;
                assert_eq!(status, StatusCode::OK);
                assert!(Arc::ptr_eq(&d.backends()[0], &f.registry.get("desktop").unwrap().backends()[0]));

                // Nothing else: not the deployment API, not another name, not
                // another namespace.
                let (status, _) = send(&f, "GET", "/deployments", &auth, String::new()).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                let other = registration(&key, &key, "sam", "laptop", "admin.test", &["laptop--sam.us2.heyo.work"]);
                let (status, _) = send(&f, "PUT", "/namespaces/sam/tunnels/laptop", &auth, other).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                let elsewhere = registration(&key, &key, "bob", "desktop", "admin.test", &["desktop--bob.us2.heyo.work"]);
                let (status, _) = send(&f, "PUT", "/namespaces/bob/tunnels/desktop", &auth, elsewhere).await;
                assert_eq!(status, StatusCode::FORBIDDEN);

                let (status, _) = send(&f, "DELETE", "/namespaces/sam/tunnels/desktop", &auth, String::new()).await;
                assert_eq!(status, StatusCode::NO_CONTENT);
                assert!(f.registry.get("desktop").is_none());
            }

            /// The whole public side over real (loopback, relay-less) iroh: a
            /// node registers, the dialer bridges a plain TCP request to it,
            /// and the ordinary static health probe passes through the bridge.
            #[tokio::test]
            async fn a_registered_tunnel_is_bridged_to_its_node() {
                use iroh::endpoint::presets::Minimal;
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let bind = |alpn: bool| async move {
                    let mut b = iroh::Endpoint::builder(Minimal).relay_mode(iroh::RelayMode::Disabled);
                    if alpn {
                        b = b.alpns(vec![crate::plugins::tunnel::ALPN.to_vec()]);
                    }
                    b.bind().await.unwrap()
                };
                // The node: answers every request on every stream with what it saw.
                let node = bind(true).await;
                let serving = node.clone();
                tokio::spawn(async move {
                    while let Some(incoming) = serving.accept().await {
                        let Ok(conn) = incoming.await else { continue };
                        tokio::spawn(async move {
                            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                                tokio::spawn(async move {
                                    let mut buf = vec![0u8; 4096];
                                    let mut got = Vec::new();
                                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                                        let Ok(Some(n)) = recv.read(&mut buf).await else { return };
                                        got.extend_from_slice(&buf[..n]);
                                    }
                                    let head = String::from_utf8_lossy(&got).to_string();
                                    let line = head.lines().next().unwrap_or_default().to_string();
                                    let body = format!("node saw {line}");
                                    let _ = send.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                                    let _ = send.finish();
                                });
                            }
                        });
                    }
                });

                let mut f = gated().await;
                f.state.deploy_base_domain = Some("us2.heyo.work".into());
                let dialer = crate::tunnel_dialer::TunnelDialer::for_test(f.registry.clone(), bind(false).await, vec![node.addr()]);
                f.state.tunnels = Some(dialer.clone());

                let auth = tunnel_token(&f, "sam", &[]);
                let key = node.secret_key().clone();
                let body = registration(&key, &key, "sam", "desktop", "admin.test", &["desktop--sam.us2.heyo.work"]);
                let (status, out) = send(&f, "PUT", "/namespaces/sam/tunnels/desktop", &auth, body).await;
                assert_eq!(status, StatusCode::OK, "{out}");

                let d = f.registry.get("desktop").unwrap();
                let bridge: std::net::SocketAddr = d.backends()[0].address.parse().unwrap();
                let mut tcp = tokio::net::TcpStream::connect(bridge).await.unwrap();
                tcp.write_all(b"GET /hello HTTP/1.1\r\nhost: desktop--sam.us2.heyo.work\r\n\r\n").await.unwrap();
                let mut answer = String::new();
                tokio::time::timeout(std::time::Duration::from_secs(10), tcp.read_to_string(&mut answer)).await.unwrap().unwrap();
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
                assert!(answer.ends_with("node saw GET /hello HTTP/1.1"), "{answer}");

                assert!(crate::health::probe(bridge, &d.spec.health).await, "the static probe reaches the node's health path");
            }

            #[tokio::test]
            async fn a_namespace_holds_at_most_its_limit_of_tunnels() {
                let mut f = with_tunnels().await;
                f.state.tunnels_per_namespace = 2;
                let auth = tunnel_token(&f, "sam", &[]);
                let key = iroh::SecretKey::generate();
                for (name, want) in [("a", StatusCode::OK), ("b", StatusCode::OK), ("c", StatusCode::TOO_MANY_REQUESTS)] {
                    let host = format!("{name}--sam.us2.heyo.work");
                    let body = registration(&key, &key, "sam", name, "admin.test", &[host.as_str()]);
                    let (status, out) = send(&f, "PUT", &format!("/namespaces/sam/tunnels/{name}"), &auth, body).await;
                    assert_eq!(status, want, "{name}: {out}");
                }
                // A refresh of one it holds is not a new one.
                let body = registration(&key, &key, "sam", "a", "admin.test", &["a--sam.us2.heyo.work"]);
                let (status, _) = send(&f, "PUT", "/namespaces/sam/tunnels/a", &auth, body).await;
                assert_eq!(status, StatusCode::OK);
            }

            #[tokio::test]
            async fn a_registration_must_be_the_nodes_own_for_this_app_lb_and_within_policy() {
                let f = with_tunnels().await;
                let auth = tunnel_token(&f, "sam", &[]);
                let key = iroh::SecretKey::generate();
                let thief = iroh::SecretKey::generate();
                let path = "/namespaces/sam/tunnels/desktop";
                for (body, want) in [
                    // Signed by someone else: pointing a hostname at a node it does not hold.
                    (registration(&key, &thief, "sam", "desktop", "admin.test", &["desktop--sam.us2.heyo.work"]), StatusCode::FORBIDDEN),
                    // Signed for another app-lb: a replay.
                    (registration(&key, &key, "sam", "desktop", "admin.eu1.test", &["desktop--sam.us2.heyo.work"]), StatusCode::FORBIDDEN),
                    // Outside the namespace's default `*--sam.us2.heyo.work`.
                    (registration(&key, &key, "sam", "desktop", "admin.test", &["desktop.us2.heyo.work"]), StatusCode::FORBIDDEN),
                    (registration(&key, &key, "sam", "desktop", "admin.test", &["desktop--bob.us2.heyo.work"]), StatusCode::FORBIDDEN),
                ] {
                    let (status, out) = send(&f, "PUT", path, &auth, body).await;
                    assert_eq!(status, want, "{out}");
                }
                assert!(f.registry.get("desktop").is_none());
                // An ordinary deployment's id is not a tunnel's to take.
                let (status, _) = send(&f, "POST", "/deployments", &operator(), static_spec("desktop", "sam", "x.example.com")).await;
                assert!(status.is_success());
                let body = registration(&key, &key, "sam", "desktop", "admin.test", &["desktop--sam.us2.heyo.work"]);
                let (status, _) = send(&f, "PUT", path, &auth, body).await;
                assert_eq!(status, StatusCode::CONFLICT);
            }

            #[tokio::test]
            async fn a_declared_policy_confines_a_namespace_and_only_the_operator_sets_it() {
                let f = gated().await;
                let ns = serde_json::json!({"name": "team-a", "hosts": ["*--team-a.example.com"]}).to_string();
                let (status, body) = send(&f, "POST", "/namespaces", &operator(), ns).await;
                assert!(status.is_success(), "{status} {body}");
                let alice = format!("Bearer {}", token(&f, "team-a"));
                let (status, _) = send(&f, "POST", "/deployments", &alice, static_spec("a", "team-a", "web--team-a.example.com")).await;
                assert!(status.is_success());
                let (status, _) = send(&f, "POST", "/deployments", &alice, static_spec("b", "team-a", "web.example.com")).await;
                assert_eq!(status, StatusCode::CONFLICT);

                // A fleet-scoped token is not the operator: it cannot widen the
                // policy, and re-declaring keeps it.
                let fleet = f.state.tokens.mint(NewToken { tunnel: false,
                    fleet: false, name: "fleet".into(), admin: AdminScope::Admin,
                    namespace: None, deployments: vec!["*".into()], expires_in_secs: None,
                }, now_secs()).unwrap().1;
                let wider = serde_json::json!({"name": "team-a", "hosts": ["*.example.com"]}).to_string();
                let (status, _) = send(&f, "POST", "/namespaces", &format!("Bearer {fleet}"), wider).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                let plain = serde_json::json!({"name": "team-a", "description": "relabelled"}).to_string();
                let (status, _) = send(&f, "POST", "/namespaces", &format!("Bearer {fleet}"), plain).await;
                assert!(status.is_success());
                assert_eq!(f.state.namespaces.get("team-a").unwrap().hosts, vec!["*--team-a.example.com".to_string()]);
            }
        }

        mod tenant_tokens {
            use super::*;
            use crate::tokens::{AdminScope, NewToken, TokenPatch};

            fn new(name: &str, ns: Option<&str>, admin: AdminScope, ttl: Option<u64>) -> NewToken {
                NewToken { tunnel: false,
                    fleet: false,
                    name: name.into(),
                    admin,
                    namespace: ns.map(str::to_string),
                    deployments: vec![],
                    expires_in_secs: ttl,
                }
            }

            /// A token in the store, as the caller that presents it.
            fn token_caller(f: &Fixture, req: NewToken) -> (Caller, String) {
                let (summary, _) = f.state.tokens.mint(req, now_secs()).unwrap();
                (Caller::Token(f.state.tokens.get(&summary.id).unwrap()), summary.id)
            }

            fn federated(ns: &[(&str, AdminScope)]) -> Caller {
                Caller::Federated(Arc::new(crate::federated::Grant {
                    subject: serde_json::from_value(serde_json::json!({"userId": "u1"})).unwrap(),
                    namespaces: ns.iter().map(|(n, s)| (n.to_string(), *s)).collect(),
                    accounts: Default::default(),
                    fleet: false,
                }))
            }

            async fn body(r: Response) -> (StatusCode, serde_json::Value) {
                let status = r.status();
                let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
                (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
            }

            async fn mint_as(f: &Fixture, c: Option<&Caller>, req: NewToken) -> (StatusCode, serde_json::Value) {
                body(mint_token(State(f.state.clone()), c.cloned().map(axum::Extension), Json(req)).await).await
            }

            #[tokio::test]
            async fn a_namespace_admin_mints_into_its_own_namespace_with_an_expiry() {
                let f = fixture(true).await;
                let (c, id) = token_caller(&f, new("ops", Some("team-a"), AdminScope::Admin, None));
                let (status, v) = mint_as(&f, Some(&c), new("claude-code", Some("team-a"), AdminScope::Admin, None)).await;
                assert_eq!(status, StatusCode::CREATED, "{v}");
                assert_eq!(v["namespace"], "team-a");
                assert_eq!(v["minted_by"], format!("token:{id}"));
                let max = f.state.onboarding.tenant_token_max_ttl_secs;
                let lifetime = v["expires_at"].as_u64().unwrap() - v["created_at"].as_u64().unwrap();
                assert_eq!(lifetime, max, "an unasked-for lifetime is the cap, never forever");
                assert!(v["token"].as_str().unwrap().starts_with("applb_"));
            }

            #[tokio::test]
            async fn a_namespace_admin_cannot_mint_past_its_wall() {
                let f = fixture(true).await;
                let (c, _) = token_caller(&f, new("ops", Some("team-a"), AdminScope::Admin, None));
                let max = f.state.onboarding.tenant_token_max_ttl_secs;
                for (req, want) in [
                    (new("x", Some("team-b"), AdminScope::Admin, None), StatusCode::FORBIDDEN),
                    (new("x", None, AdminScope::Admin, None), StatusCode::FORBIDDEN),
                    (new("x", Some(" "), AdminScope::View, None), StatusCode::FORBIDDEN),
                    (new("x", Some("team-a"), AdminScope::Admin, Some(max + 1)), StatusCode::BAD_REQUEST),
                ] {
                    let (status, v) = mint_as(&f, Some(&c), req).await;
                    assert_eq!(status, want, "{v}");
                }
                // `"*"` inside a namespace is still only that namespace.
                let mut star = new("x", Some("team-a"), AdminScope::Admin, Some(60));
                star.deployments = vec!["*".into()];
                let (status, v) = mint_as(&f, Some(&c), star).await;
                assert_eq!(status, StatusCode::CREATED);
                let minted = f.state.tokens.get(v["id"].as_str().unwrap()).unwrap();
                assert!(!minted.covers_fleet());
            }

            #[tokio::test]
            async fn only_a_whole_namespace_admin_may_mint() {
                let f = fixture(true).await;
                let (viewer, _) = token_caller(&f, new("v", Some("team-a"), AdminScope::View, None));
                let mut narrow = new("n", Some("team-a"), AdminScope::Admin, None);
                narrow.deployments = vec!["web".into()];
                let (narrow, _) = token_caller(&f, narrow);
                for c in [viewer, narrow] {
                    let (status, _) = mint_as(&f, Some(&c), new("x", Some("team-a"), AdminScope::None, None)).await;
                    assert_eq!(status, StatusCode::FORBIDDEN);
                }
            }

            #[tokio::test]
            async fn a_federated_user_mints_where_it_is_admin() {
                let f = fixture(true).await;
                let c = federated(&[("team-a", AdminScope::Admin), ("team-b", AdminScope::View)]);
                let (status, v) = mint_as(&f, Some(&c), new("x", Some("team-a"), AdminScope::Admin, None)).await;
                assert_eq!(status, StatusCode::CREATED);
                assert_eq!(v["minted_by"], "user:u1");
                let (status, _) = mint_as(&f, Some(&c), new("x", Some("team-b"), AdminScope::View, None)).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
            }

            #[tokio::test]
            async fn the_operator_is_unchanged() {
                let f = fixture(true).await;
                let (status, v) = mint_as(&f, Some(&Caller::Operator), new("fleet", None, AdminScope::Admin, None)).await;
                assert_eq!(status, StatusCode::CREATED);
                assert!(v.get("expires_at").is_none(), "the operator still chooses no expiry");
                assert!(v.get("minted_by").is_none());
                let (status, _) = mint_as(&f, None, new("ungated", None, AdminScope::Admin, None)).await;
                assert_eq!(status, StatusCode::CREATED);
            }

            #[tokio::test]
            async fn a_namespace_admin_sees_and_handles_only_its_own_tokens() {
                let f = fixture(true).await;
                let (c, own_id) = token_caller(&f, new("ops", Some("team-a"), AdminScope::Admin, None));
                let (other, _) = f.state.tokens.mint(new("b", Some("team-b"), AdminScope::Admin, None), now_secs()).unwrap();
                let (fleet, _) = f.state.tokens.mint(new("fleet", None, AdminScope::Admin, None), now_secs()).unwrap();
                let ext = || Some(axum::Extension(c.clone()));

                let listed = list_tokens(State(f.state.clone()), ext()).await.into_response();
                let (_, v) = body(listed).await;
                let ids: Vec<_> = v.as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap().to_string()).collect();
                assert_eq!(ids, vec![own_id.clone()]);

                // The operator still sees all three.
                let (_, v) = body(list_tokens(State(f.state.clone()), None).await.into_response()).await;
                assert_eq!(v.as_array().unwrap().len(), 3);

                // Another namespace's token and a fleet token read as missing.
                for id in [other.id.clone(), fleet.id.clone(), "nope".into()] {
                    let (status, v) = body(get_token(State(f.state.clone()), ext(), Path(id.clone())).await).await;
                    assert_eq!(status, StatusCode::NOT_FOUND);
                    assert_eq!(v["error"], format!("no token {id:?}"));
                    let (status, _) = body(revoke_token(State(f.state.clone()), ext(), Path(id.clone())).await).await;
                    assert_eq!(status, StatusCode::NOT_FOUND);
                    let rename = TokenPatch { name: Some("mine now".into()), ..Default::default() };
                    let (status, _) = body(patch_token(State(f.state.clone()), ext(), Path(id), Json(rename)).await).await;
                    assert_eq!(status, StatusCode::NOT_FOUND);
                }
                assert!(f.state.tokens.get(&other.id).is_some());
                assert!(f.state.tokens.get(&fleet.id).is_some());
            }

            #[tokio::test]
            async fn a_re_scope_cannot_widen_a_namespace_token() {
                let f = fixture(true).await;
                let (c, _) = token_caller(&f, new("ops", Some("team-a"), AdminScope::Admin, None));
                let (target, _) = f.state.tokens.mint(new("t", Some("team-a"), AdminScope::View, Some(60)), now_secs()).unwrap();
                let max = f.state.onboarding.tenant_token_max_ttl_secs;
                let patch = |p: TokenPatch| {
                    let state = f.state.clone();
                    let c = c.clone();
                    let id = target.id.clone();
                    async move { body(patch_token(State(state), Some(axum::Extension(c)), Path(id), Json(p)).await).await.0 }
                };
                assert_eq!(patch(TokenPatch { namespace: Some(None), ..Default::default() }).await, StatusCode::FORBIDDEN);
                assert_eq!(patch(TokenPatch { namespace: Some(Some("team-b".into())), ..Default::default() }).await, StatusCode::FORBIDDEN);
                assert_eq!(patch(TokenPatch { expires_at: Some(None), ..Default::default() }).await, StatusCode::FORBIDDEN);
                assert_eq!(
                    patch(TokenPatch { expires_at: Some(Some(now_secs() + max + 60)), ..Default::default() }).await,
                    StatusCode::BAD_REQUEST
                );
                assert_eq!(patch(TokenPatch { admin: Some(AdminScope::Admin), ..Default::default() }).await, StatusCode::OK);
                assert_eq!(f.state.tokens.get(&target.id).unwrap().namespace.as_deref(), Some("team-a"));
            }

            #[tokio::test]
            async fn a_namespace_admin_revokes_its_own_tokens() {
                let f = fixture(true).await;
                let (c, _) = token_caller(&f, new("ops", Some("team-a"), AdminScope::Admin, None));
                let (target, _) = f.state.tokens.mint(new("t", Some("team-a"), AdminScope::View, Some(60)), now_secs()).unwrap();
                let r = revoke_token(State(f.state.clone()), Some(axum::Extension(c)), Path(target.id.clone())).await;
                assert_eq!(r.status(), StatusCode::NO_CONTENT);
                assert!(f.state.tokens.get(&target.id).is_none());
            }

            #[tokio::test]
            async fn onboarding_answers_about_a_reachable_namespace_only() {
                let f = fixture(true).await;
                let c = federated(&[("team-a", AdminScope::Admin)]);
                let ask = |c: Option<Caller>, ns: Option<&str>| {
                    let state = f.state.clone();
                    let q = OnboardingQuery { namespace: ns.map(str::to_string) };
                    async move { body(onboarding(State(state), c.map(axum::Extension), Query(q)).await).await }
                };
                // The namespace defaults to the caller's only one.
                let (status, v) = ask(Some(c.clone()), None).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                assert_eq!(v["namespace"], "team-a");
                assert_eq!(v["deployments"], 0);
                assert_eq!(v["can_mint"], true);
                assert_eq!(v["fastcar"]["id"], "fastcar-team-a");
                assert_eq!(v["fastcar"]["spec"]["namespace"], "team-a");
                // No catalog in the test environment, and it says so.
                assert_eq!(v["fastcar"]["image"], "unconfigured");
                let spec: crate::config::DeploymentSpec =
                    serde_json::from_value(v["fastcar"]["spec"].clone()).unwrap();
                spec.validate().unwrap();

                let (status, _) = ask(Some(c.clone()), Some("team-b")).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                let (status, _) = ask(Some(Caller::Operator), None).await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
                let (status, _) = ask(Some(Caller::Operator), Some("../x")).await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
            }
        }

        mod log_stream_tests {
            use super::*;
            use futures::{SinkExt, StreamExt};
            use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, Message as Ws};

            /// A daemon whose log stream answers with one frame naming what it
            /// was asked for: the sandbox, the backlog, and the bearer.
            fn daemon() -> Router {
                Router::new().route(
                    "/sandboxes/:id/logs/stream",
                    get(|Path(id): Path<String>,
                         Query(q): Query<std::collections::HashMap<String, String>>,
                         headers: axum::http::HeaderMap,
                         ws: axum::extract::WebSocketUpgrade| async move {
                        let bearer = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string);
                        ws.on_upgrade(move |mut socket| async move {
                            let frame = serde_json::json!({"id": id, "backlog": q.get("backlog"), "bearer": bearer});
                            let _ = socket.send(axum::extract::ws::Message::Text(frame.to_string())).await;
                            let _ = socket.send(axum::extract::ws::Message::Close(None)).await;
                        })
                    }),
                )
            }

            async fn serve(f: &Fixture) -> String {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let app = router(f.state.clone());
                tokio::spawn(async move {
                    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap()
                });
                format!("ws://{addr}")
            }

            async fn open(
                base: &str,
                path: &str,
            ) -> Result<
                tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
                tungstenite::Error,
            > {
                let mut request = format!("{base}{path}").into_client_request().unwrap();
                request
                    .headers_mut()
                    .insert(header::AUTHORIZATION, "Basic b3BlcmF0b3I6cGFzc3dvcmQ=".parse().unwrap());
                tokio_tungstenite::connect_async(request).await.map(|(ws, _)| ws)
            }

            fn status(e: tungstenite::Error) -> StatusCode {
                match e {
                    tungstenite::Error::Http(response) => response.status(),
                    other => panic!("expected an HTTP refusal, got {other}"),
                }
            }

            #[tokio::test]
            async fn a_deployments_vm_log_stream_is_relayed_from_the_daemon() {
                let mut f = fixture_with_backend(true, daemon(), None).await;
                f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                f.state.gate_admin = true;
                f.registry.get("obsolete").unwrap().set_backends(vec![Arc::new(
                    crate::deployment::VmBackend::new("sb-1".into(), "127.0.0.1:1".parse().unwrap()),
                )]);
                let base = serve(&f).await;

                let mut ws = open(&base, "/deployments/obsolete/vms/sb-1/logs/stream?backlog=5").await.unwrap();
                let Some(Ok(Ws::Text(text))) = ws.next().await else { panic!("expected the daemon's frame") };
                let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(frame["id"], "sb-1");
                assert_eq!(frame["backlog"], "5");
                assert_eq!(frame["bearer"], "Bearer retirement-test-key", "app-lb's own daemon key, not the caller's");
                assert!(matches!(ws.next().await, Some(Ok(Ws::Close(_))) | None), "the daemon's close is passed on");

                // The backlog is capped at what the daemon keeps, and defaults to it.
                let mut ws = open(&base, "/deployments/obsolete/vms/sb-1/logs/stream?backlog=999999").await.unwrap();
                let Some(Ok(Ws::Text(text))) = ws.next().await else { panic!() };
                assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap()["backlog"], "1000");
                let mut ws = open(&base, "/deployments/obsolete/vms/sb-1/logs/stream").await.unwrap();
                let Some(Ok(Ws::Text(text))) = ws.next().await else { panic!() };
                assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap()["backlog"], "1000");
            }

            #[tokio::test]
            async fn only_this_deployments_vms_on_this_host_are_streamed() {
                let mut f = fixture_with_backend(true, daemon(), None).await;
                f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                f.state.gate_admin = true;
                f.registry.get("obsolete").unwrap().set_backends(vec![Arc::new(
                    crate::deployment::VmBackend::new("sb-1".into(), "127.0.0.1:1".parse().unwrap()),
                )]);
                let base = serve(&f).await;

                // Another sandbox on the daemon is not this deployment's to read.
                let e = open(&base, "/deployments/obsolete/vms/sb-other/logs/stream").await.unwrap_err();
                assert_eq!(status(e), StatusCode::NOT_FOUND);
                let e = open(&base, "/deployments/missing/vms/sb-1/logs/stream").await.unwrap_err();
                assert_eq!(status(e), StatusCode::NOT_FOUND);

                // CRUD tier: no credential, no stream.
                let request = format!("{base}/deployments/obsolete/vms/sb-1/logs/stream").into_client_request().unwrap();
                let e = tokio_tungstenite::connect_async(request).await.unwrap_err();
                assert_eq!(status(e), StatusCode::UNAUTHORIZED);
            }
        }

        mod adoption_tests {
            use super::*;
            use serde_json::{Value, json};

            fn auth(f: &mut Fixture) {
                f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                f.state.gate_admin = true;
            }

            async fn call(f: &Fixture, method: &str, path: &str, body: Value, credential: bool) -> (StatusCode, Value) {
                let mut req = Request::builder().method(method).uri(path).header(header::CONTENT_TYPE, "application/json");
                if credential {
                    req = req.header(header::AUTHORIZATION, "Basic b3BlcmF0b3I6cGFzc3dvcmQ=");
                }
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                let response = app.call(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
                (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
            }

            /// A libvirt pool of one, exec-only, and a customer VM it has not
            /// adopted yet: stopped, so it is found through the inactive walk.
            fn legacy(f: &Fixture) -> Value {
                let spec: DeploymentSpec = serde_json::from_value(json!({
                    "id": "legacy", "routes": [],
                    "vm": {"driver": "libvirt", "port": 8080, "ttl_seconds": 0},
                    "scaling": {"min_replicas": 1, "max_replicas": 1}
                })).unwrap();
                f.registry.upsert(spec);
                f.registry.persist_one("legacy").unwrap();
                f.inactive.lock().unwrap().push(json!({
                    "id": "sb-cafe0001", "name": "customer-crm", "status": "stopped", "image": "",
                    "backend_type": "libvirt", "created_at": "2026-10-01T00:00:00Z", "ttl_seconds": 0
                }));
                json!({"sandbox_id": "sb-cafe0001", "expect": {"name": "customer-crm", "backend_type": "libvirt"}})
            }

            /// Adopting and releasing are bookkeeping: across a dry run, the
            /// adoption, every refused operation, a full reconcile, both sweeps,
            /// a reload from disk and the release, the daemon is never asked to
            /// change anything.
            #[tokio::test]
            async fn adoption_and_release_never_touch_the_daemon() {
                let mut f = fixture_with_backend(true, Router::new(), None).await;
                auth(&mut f);
                let body = legacy(&f);
                let path = "/deployments/legacy/adoptions";

                assert_eq!(call(&f, "POST", path, body.clone(), false).await.0, StatusCode::UNAUTHORIZED);

                let mut dry = body.clone();
                dry["dry_run"] = json!(true);
                let (status, report) = call(&f, "POST", path, dry, true).await;
                assert_eq!(status, StatusCode::OK, "{report}");
                assert_eq!(report["ok"], true, "{report}");
                assert!(report["warnings"].to_string().contains("will not start it"), "{report}");
                assert!(f.registry.get("legacy").unwrap().state().adopted.is_empty(), "a dry run adopts nothing");

                let mut wrong = body.clone();
                wrong["expect"]["name"] = json!("customer-crm-2");
                let (status, report) = call(&f, "POST", path, wrong, true).await;
                assert_eq!(status, StatusCode::CONFLICT);
                assert!(report["checks"].as_array().unwrap().iter().any(|c| c["check"] == "expect" && c["ok"] == false));

                let (status, report) = call(&f, "POST", path, body.clone(), true).await;
                assert_eq!(status, StatusCode::CREATED, "{report}");
                assert_eq!(report["adoption"]["name"], "customer-crm");
                assert!(f.state.autoscaler.vms().is_protected("sb-cafe0001"));
                let d = f.registry.get("legacy").unwrap();
                assert_eq!(
                    d.state().revisions.get("sb-cafe0001"),
                    Some(&d.current_revision()),
                    "adopted at the current revision, so no rollout counts it stale",
                );
                let (status, again) = call(&f, "POST", path, body.clone(), true).await;
                assert_eq!(status, StatusCode::CONFLICT, "{again}");

                let (_, listed) = call(&f, "GET", path, json!({}), true).await;
                assert_eq!(listed[0]["sandbox_id"], "sb-cafe0001");
                assert_eq!(listed[0]["in_pool"], false);

                // Everything that would end it is refused while it is adopted.
                for (method, uri) in [
                    ("POST", "/deployments/legacy/stop"),
                    ("POST", "/deployments/legacy/restart"),
                    ("POST", "/deployments/legacy/rolling-restart"),
                    ("DELETE", "/deployments/legacy/vms/sb-cafe0001"),
                    ("DELETE", "/deployments/legacy"),
                ] {
                    assert_eq!(call(&f, method, uri, json!({}), true).await.0, StatusCode::CONFLICT, "{method} {uri}");
                }
                let mut rebuilt = serde_json::to_value(&f.registry.get("legacy").unwrap().spec).unwrap();
                rebuilt["vm"]["size_class"] = json!("large");
                assert_eq!(call(&f, "PUT", "/deployments/legacy", rebuilt, true).await.0, StatusCode::CONFLICT);

                f.state.autoscaler.adopt_existing().await;
                f.state.autoscaler.reconcile().await;
                f.state.autoscaler.sweep_suspended().await;
                assert!(f.registry.get("legacy").unwrap().is_adopted("sb-cafe0001"));

                // The record is durable, and a restart protects it before anything runs.
                let mut restarted = fixture_with_backend(true, Router::new(), Some(f.root.clone())).await;
                auth(&mut restarted);
                assert!(restarted.registry.get("legacy").unwrap().is_adopted("sb-cafe0001"));
                assert!(!restarted.state.autoscaler.vms().is_protected("sb-cafe0001"));
                restarted.state.autoscaler.adopt_existing().await;
                assert!(restarted.state.autoscaler.vms().is_protected("sb-cafe0001"));

                let (status, released) = call(&restarted, "DELETE", "/deployments/legacy/adoptions/sb-cafe0001", json!({}), true).await;
                assert_eq!(status, StatusCode::OK, "{released}");
                assert!(released["warning"].as_str().is_some_and(|w| w.contains("min_replicas 1")), "{released}");
                assert!(!restarted.state.autoscaler.vms().is_protected("sb-cafe0001"));
                assert!(restarted.registry.get("legacy").unwrap().state().adopted.is_empty());
                assert_eq!(
                    call(&restarted, "DELETE", "/deployments/legacy/adoptions/sb-cafe0001", json!({}), true).await.0,
                    StatusCode::NOT_FOUND
                );
                assert_eq!(call(&restarted, "DELETE", "/deployments/legacy", json!({}), true).await.0, StatusCode::NO_CONTENT);

                assert_eq!(f.mutations.load(Ordering::SeqCst), 0, "no create, stop, DELETE or storage mutation");
                assert_eq!(restarted.mutations.load(Ordering::SeqCst), 0);
            }

            #[test]
            fn created_at_is_compared_as_an_instant() {
                let precise = "2026-11-04T18:53:11.587258009+00:00";
                assert!(same_instant(Some(precise), "2026-11-04T18:53:11+00:00"), "the daemon's reload truncates");
                assert!(same_instant(Some("2026-11-04T19:53:11+01:00"), precise));
                assert!(!same_instant(Some(precise), "2026-11-04T18:53:12+00:00"));
                assert!(!same_instant(None, precise));
                assert!(same_instant(Some("not a time"), "not a time"));
            }

            /// `?release=true` hands every adoption back untouched and deregisters.
            #[tokio::test]
            async fn deregistering_with_release_hands_the_vms_back() {
                let mut f = fixture_with_backend(true, Router::new(), None).await;
                auth(&mut f);
                let body = legacy(&f);
                assert_eq!(call(&f, "POST", "/deployments/legacy/adoptions", body, true).await.0, StatusCode::CREATED);
                assert_eq!(call(&f, "DELETE", "/deployments/legacy?release=true", json!({}), true).await.0, StatusCode::NO_CONTENT);
                assert!(f.registry.get("legacy").is_none());
                assert!(!f.state.autoscaler.vms().is_protected("sb-cafe0001"));
                assert_eq!(f.mutations.load(Ordering::SeqCst), 0);
            }

            /// An adoption reaches a VM no namespace owns yet, so the routes are
            /// never open: a build with no credential gate refuses them outright.
            #[tokio::test]
            async fn an_ungated_build_never_adopts() {
                let f = fixture_with_backend(true, Router::new(), None).await;
                let body = legacy(&f);
                assert_eq!(call(&f, "POST", "/deployments/legacy/adoptions", body, false).await.0, StatusCode::FORBIDDEN);
                assert!(f.registry.get("legacy").unwrap().state().adopted.is_empty());
            }

            #[tokio::test]
            async fn rollout_source_recovery_requires_operator_authentication() {
                for (suffix, body) in [
                    ("resume", json!({"expected_revision":"before"})),
                    ("cleanup", json!({"expected_revision":"before","retained_source_ids":[]})),
                ] {
                let mut f = fixture_with_backend(true, Router::new(), None).await;
                legacy(&f);
                let path = format!("/deployments/legacy/rollouts/release-1/{suffix}");
                let path = path.as_str();
                assert_eq!(call(&f, "POST", path, body.clone(), false).await.0, StatusCode::FORBIDDEN);
                auth(&mut f);
                assert_eq!(call(&f, "POST", path, body.clone(), false).await.0, StatusCode::UNAUTHORIZED);
                let (status, response) = call(&f, "POST", path, body, true).await;
                assert_eq!(status, StatusCode::CONFLICT);
                assert_eq!(response["error"], "rollout not found");
                assert_eq!(f.mutations.load(Ordering::SeqCst), 0);
                }
            }
        }

        mod retirement_tests {
            use super::*;
            use crate::retirement::{CreateAttempt,Request as RetirementRequest,Target};
            use serde_json::{Value,json};
            use std::sync::Mutex;
            use std::time::Duration;

            #[derive(Default)]
            struct Backend {
                mode: AtomicUsize,
                posts: AtomicUsize,
                reads: AtomicUsize,
                receipt: Mutex<Option<Value>>,
                requests: Mutex<Vec<Value>>,
            }

            fn target() -> Target {
                Target {backend_server_id:"host-us3".into(),backend_sandbox_id:"sb-12345678".into(),
                    created_at_unix_nanos:"1780000000123456789".into(),libvirt_connection_uri:"qemu:///system".into(),
                    libvirt_domain_uuid:"3a7bfa82-b791-4e9d-8be4-4a0bef8c4470".into()}
            }

            fn backend_router(b:Arc<Backend>) -> Router {
                let read=b.clone();
                Router::new().route("/sandboxes/:id/retirement",get(move |headers:axum::http::HeaderMap| {
                    let b=read.clone(); async move {
                        assert_eq!(headers[header::AUTHORIZATION],"Bearer retirement-test-key");
                        b.reads.fetch_add(1,Ordering::SeqCst);
                        let mut t=target();
                        if b.mode.load(Ordering::SeqCst)==3 {t.created_at_unix_nanos="1780000000123456790".into();}
                        let receipt=b.receipt.lock().unwrap().clone();
                        Json(json!({"target":t,"state":if receipt.is_some() {"retired"} else {"active"},"receipt":receipt}))
                    }
                }).post(move |headers:axum::http::HeaderMap,Json(request):Json<Value>| {
                    let b=b.clone(); async move {
                        assert_eq!(headers[header::AUTHORIZATION],"Bearer retirement-test-key");
                        b.posts.fetch_add(1,Ordering::SeqCst);
                        b.requests.lock().unwrap().push(request.clone());
                        match b.mode.load(Ordering::SeqCst) {
                            1=>return (StatusCode::ACCEPTED,Json(json!({"target":target(),"state":"retiring","receipt":null}))).into_response(),
                            5=>return (StatusCode::TEMPORARY_REDIRECT,[(header::LOCATION,"/must-not-follow")]).into_response(),
                            _=>{}
                        }
                        let mut record=json!({"request":request,"state":"retired","retiredAt":"2026-09-25T10:00:00Z"});
                        if b.mode.load(Ordering::SeqCst)==4 {record["request"]["operationId"]=json!("different-operation");}
                        *b.receipt.lock().unwrap()=Some(record.clone());
                        if b.mode.load(Ordering::SeqCst)==2 {return StatusCode::SERVICE_UNAVAILABLE.into_response();}
                        Json(record).into_response()
                    }
                }))
            }

            fn auth(f:&mut Fixture) {
                f.state.auth=Some(Arc::new(DashboardAuth::new("operator","password")));
                f.state.gate_admin=true;
            }

            fn approve(f:&Fixture) -> RetirementRequest {
                let d=f.registry.get("obsolete").unwrap();
                RetirementRequest {operation_id:"retire-1".into(),expected_revision:d.state().rollout_revision.clone(),
                    expected_spec_sha256:crate::rollout::fingerprint(&d.spec),targets:vec![target()]}
            }

            fn tracked(f:&Fixture) {
                let d=f.registry.get("obsolete").unwrap();
                d.set_pending(vec![PendingVm::new(target().backend_sandbox_id.clone())]);
                d.mutate_state(|s|s.create_attempts.push(CreateAttempt {
                    name:"applb-obsolete-000000000001".into(),sandbox_id:Some(target().backend_sandbox_id),..Default::default()}));
                f.registry.persist_one("obsolete").unwrap();
            }

            async fn call(f:&Fixture,method:&str,path:&str,body:Value,credential:bool) -> (StatusCode,Value) {
                let mut req=Request::builder().method(method).uri(path).header(header::CONTENT_TYPE,"application/json");
                if credential {req=req.header(header::AUTHORIZATION,"Basic b3BlcmF0b3I6cGFzc3dvcmQ=");}
                let mut app=router(f.state.clone());
                std::future::poll_fn(|cx|<Router as Service<Request<Body>>>::poll_ready(&mut app,cx)).await.unwrap();
                let response=app.call(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
                let status=response.status();
                let bytes=axum::body::to_bytes(response.into_body(),1<<20).await.unwrap();
                (status,serde_json::from_slice(&bytes).unwrap_or(Value::Null))
            }

            async fn retire(f:&Fixture,r:&RetirementRequest)->(StatusCode,Value) {
                call(f,"POST","/deployments/obsolete/retirement",serde_json::to_value(r).unwrap(),true).await
            }

            #[tokio::test]
            async fn lost_receipt_restart_replay_and_controller_mutations_preserve_state() {
                let b=Arc::new(Backend::default()); b.mode.store(2,Ordering::SeqCst);
                let mut f=fixture_with_backend(true,backend_router(b.clone()),None).await;
                auth(&mut f); tracked(&f);
                let r=approve(&f);
                let preserved=f.root.join("retained-workspace.ext4");
                std::fs::write(&preserved,b"retained bytes").unwrap();
                assert_eq!(retire(&f,&r).await.0,StatusCode::ACCEPTED);
                assert_eq!(b.posts.load(Ordering::SeqCst),1);
                assert_eq!(f.registry.get("obsolete").unwrap().state().retirement.as_ref().unwrap().state,"retiring");
                // Reconstruct controller, workers and registry from the actual files.
                let mut restarted=fixture_with_backend(true,backend_router(b.clone()),Some(f.root.clone())).await;
                auth(&mut restarted);
                let (status,result)=retire(&restarted,&r).await;
                assert_eq!(status,StatusCode::OK,"{result}");
                assert_eq!(result["state"],"retired");
                assert_eq!(b.posts.load(Ordering::SeqCst),1,"lost response must be recovered by exact receipt, not another POST");
                assert_eq!(retire(&restarted,&r).await.1,result);
                let mut changed=r.clone(); changed.targets[0].libvirt_domain_uuid.push('0');
                assert_eq!(retire(&restarted,&changed).await.0,StatusCode::CONFLICT);
                for (method,path) in [("DELETE","/deployments/obsolete"),("DELETE","/deployments/obsolete/record"),
                    ("POST","/deployments/obsolete/update"),("POST","/deployments/obsolete/build"),
                    ("POST","/deployments/obsolete/exec"),("PATCH","/deployments/obsolete")] {
                    assert_eq!(call(&restarted,method,path,json!({}),true).await.0,StatusCode::CONFLICT,"{method} {path}");
                }
                // An intentionally ungated legacy CRUD listener must also refuse.
                restarted.state.gate_admin=false;
                assert_eq!(call(&restarted,"DELETE","/deployments/obsolete",json!({}),false).await.0,StatusCode::CONFLICT);
                assert_eq!(call(&restarted,"POST","/deployments",serde_json::to_value(empty().spec.clone()).unwrap(),false).await.0,StatusCode::CONFLICT);
                restarted.state.autoscaler.adopt_existing().await;
                restarted.state.autoscaler.reconcile().await;
                restarted.state.autoscaler.sweep_suspended().await;
                restarted.state.rollouts.tick().await;
                assert_eq!(std::fs::read(&preserved).unwrap(),b"retained bytes");
                assert!(persisted(&restarted.registry.state_dir()));
                assert_eq!(restarted.mutations.load(Ordering::SeqCst),0,"no create, stop, DELETE or storage mutation");
                assert_eq!(b.posts.load(Ordering::SeqCst),1);
            }

            #[tokio::test]
            async fn pending_replays_exact_request_and_identity_mismatch_never_retargets() {
                for mode in [1,3,4,5] {
                    let b=Arc::new(Backend::default()); b.mode.store(mode,Ordering::SeqCst);
                    let mut f=fixture_with_backend(true,backend_router(b.clone()),None).await;
                    auth(&mut f); tracked(&f); let r=approve(&f);
                    assert_eq!(retire(&f,&r).await.0,StatusCode::ACCEPTED);
                    assert_ne!(f.registry.get("obsolete").unwrap().state().retirement.as_ref().unwrap().state,"retired");
                    assert_eq!(retire(&f,&r).await.0,StatusCode::ACCEPTED);
                    let requests=b.requests.lock().unwrap();
                    assert!(requests.iter().all(|v|*v==json!({"operationId":"retire-1","target":target()})));
                    if mode==3 {assert_eq!(requests.len(),0,"wrong backend creation identity must never receive retirement POST");}
                    if mode==1 {assert_eq!(requests.len(),2,"only explicit retries may replay pending intent");}
                    assert_eq!(f.mutations.load(Ordering::SeqCst),0,"redirects must not be followed");
                }
            }

            #[tokio::test]
            async fn authentication_stale_spec_legacy_history_and_unknown_create_fail_closed() {
                for legacy in [false,true] {
                    let b=Arc::new(Backend::default());
                    let mut f=fixture_with_backend(true,backend_router(b.clone()),None).await;
                    tracked(&f); let mut r=approve(&f);
                    assert_eq!(retire(&f,&r).await.0,StatusCode::FORBIDDEN,"ungated is not authorization to retire");
                    auth(&mut f);
                    assert_eq!(call(&f,"POST","/deployments/obsolete/retirement",serde_json::to_value(&r).unwrap(),false).await.0,StatusCode::UNAUTHORIZED);
                    r.expected_spec_sha256="0".repeat(64);
                    assert_eq!(retire(&f,&r).await.0,StatusCode::CONFLICT);
                    assert!(!f.registry.retirement_frozen("obsolete"));
                    r=approve(&f);
                    let d=f.registry.get("obsolete").unwrap();
                    d.mutate_state(|s|if legacy {s.allocation_history_complete=false;} else {
                        s.create_attempts.push(CreateAttempt {name:"unknown-create".into(),sandbox_id:None,..Default::default()});
                    });
                    let (status,result)=retire(&f,&r).await;
                    assert_eq!(status,StatusCode::ACCEPTED);
                    assert!(result["unresolved"].as_str().unwrap().contains(if legacy {"legacy"} else {"ambiguous"}));
                    assert_eq!(b.reads.load(Ordering::SeqCst),0);
                    assert_eq!(b.posts.load(Ordering::SeqCst),0);
                    let mut restarted=fixture_with_backend(true,backend_router(b.clone()),Some(f.root.clone())).await;
                    auth(&mut restarted);
                    assert_eq!(retire(&restarted,&r).await.1,result);
                }
            }

            #[tokio::test]
            async fn successful_legacy_create_is_not_an_exactly_once_allocation_receipt() {
                let b=Arc::new(Backend::default());
                let extra=backend_router(b.clone()).route("/sandbox-deploy",post(||async {
                    (StatusCode::ACCEPTED,Json(json!({"id":"sb-12345678","status":"provisioning"})))
                }));
                let mut f=fixture_with_backend(true,extra,None).await;auth(&mut f);
                let mut spec=empty().spec.clone();spec.scaling.min_replicas=1;
                let d=f.registry.upsert(spec);
                f.state.autoscaler.reconcile().await;
                assert_eq!(d.pending().len(),1,"exercise successful SDK create through the real controller");
                assert_eq!(d.state().create_attempts[0].sandbox_id.as_deref(),Some("sb-12345678"));
                assert!(!d.state().allocation_history_complete,"queue redelivery could still create another sandbox");
                let r=approve(&f);
                let (status,result)=retire(&f,&r).await;
                assert_eq!(status,StatusCode::ACCEPTED);
                assert!(result["unresolved"].as_str().unwrap().contains("even after successful create"));
                assert_eq!(b.posts.load(Ordering::SeqCst),0,"do not fabricate inventory closure before backend fencing");
                let mut restarted=fixture_with_backend(true,backend_router(b.clone()),Some(f.root.clone())).await;
                auth(&mut restarted);
                assert_eq!(retire(&restarted,&r).await.1,result);
            }

            #[tokio::test]
            async fn in_flight_create_finishes_before_inventory_freeze_and_unknown_outcome_stays_blocked() {
                let entered=Arc::new(tokio::sync::Notify::new());
                let release=Arc::new(tokio::sync::Semaphore::new(0));
                let count=Arc::new(AtomicUsize::new(0));
                let (e,s,c)=(entered.clone(),release.clone(),count.clone());
                let extra=Router::new().route("/sandbox-deploy",post(move || {
                    let (e,s,c)=(e.clone(),s.clone(),c.clone()); async move {
                        c.fetch_add(1,Ordering::SeqCst);e.notify_one();
                        let _permit=s.acquire().await.unwrap();
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }));
                let mut f=fixture_with_backend(true,extra,None).await;auth(&mut f);
                let mut spec=empty().spec.clone();spec.scaling.min_replicas=1;
                let d=f.registry.upsert(spec);
                // Known retained source plus one replacement currently allocating.
                d.mutate_state(|s|s.create_attempts.push(CreateAttempt {name:"earlier".into(),sandbox_id:Some(target().backend_sandbox_id),..Default::default()}));
                let r=approve(&f);
                let scaler=f.state.autoscaler.clone();
                let tick=tokio::spawn(async move {scaler.reconcile().await;});
                tokio::time::timeout(Duration::from_secs(3),entered.notified()).await.unwrap();
                let future=retire(&f,&r);tokio::pin!(future);
                assert!(tokio::time::timeout(Duration::from_millis(30),&mut future).await.is_err());
                assert!(!f.registry.retirement_frozen("obsolete"),"wait for the admitted allocation before snapshot");
                release.add_permits(1);tick.await.unwrap();
                let (status,result)=tokio::time::timeout(Duration::from_secs(3),&mut future).await.unwrap();
                assert_eq!(status,StatusCode::ACCEPTED,"{result}");
                assert!(result["unresolved"].as_str().unwrap().contains("ambiguous"));
                f.state.autoscaler.reconcile().await;
                assert_eq!(count.load(Ordering::SeqCst),1,"ambiguous create must not be repeated");
                let mut restarted=fixture_with_backend(true,Router::new(),Some(f.root.clone())).await;auth(&mut restarted);
                assert_eq!(retire(&restarted,&r).await.1,result);
                restarted.state.autoscaler.reconcile().await;
                assert_eq!(restarted.mutations.load(Ordering::SeqCst),0);
            }
        }

        fn persisted(root: &FsPath) -> bool { root.join("obsolete.json").exists() }

        async fn send(f: &Fixture, method: &str, uri: &str, body: &str) -> (StatusCode, (), serde_json::Value) {
            let mut app = router(f.state.clone());
            std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
            let request = Request::builder().method(method).uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())).unwrap();
            let response = app.call(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, (), serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
        }

        /// Fleet mode with the store out of reach: reads are served from the
        /// snapshot, fleet mutations are refused before any handler runs, and
        /// host-local operations carry on.
        #[tokio::test(flavor = "multi_thread")]
        async fn in_fleet_mode_mutations_wait_for_the_fleet_store() {
            let mut f = fixture(true).await;
            let pg = crate::fleet_pg::PgStore::open_in(
                "postgres://u:p@127.0.0.1:9/x?connect_timeout=1",
                "host-a",
                std::time::Duration::from_secs(1),
                "fleet",
            )
            .unwrap();
            f.state.fleet_store = Some(crate::fleet_sync::Fleet::new(pg, f.root.join("meta.json"), vec![0; 32]));

            let (status, _, v) = send(&f, "POST", "/namespaces", r#"{"name":"team-new"}"#).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
            assert!(v["error"].as_str().unwrap().contains("fleet store unavailable"));
            assert!(!f.state.namespaces.contains("team-new"), "the handler never ran");
            let (status, _, _) = send(&f, "GET", "/namespaces", "").await;
            assert_eq!(status, StatusCode::OK);
            let (status, _, v) = send(&f, "GET", "/whoami", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(v["fleet_store"]["available"], false, "{v}");
        }

        /// `?stats=true` adds each namespace's pool summary for the dashboard's
        /// directory; without it the response is unchanged.
        #[tokio::test(flavor = "multi_thread")]
        async fn namespace_stats_are_opt_in_and_summed_per_namespace() {
            let f = fixture(true).await;
            for (id, ns) in [("a1", "team-a"), ("a2", "team-a"), ("b1", "team-b")] {
                let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
                    "id": id, "namespace": ns,
                    "routes": [{"host": format!("{id}.example")}],
                    "upstreams": ["127.0.0.1:1"],
                })).unwrap();
                f.registry.upsert(spec);
            }
            let (status, _, plain) = send(&f, "GET", "/namespaces", "").await;
            assert_eq!(status, StatusCode::OK);
            assert!(plain.as_array().unwrap().iter().all(|n| n.get("stats").is_none()), "{plain}");

            let (status, _, v) = send(&f, "GET", "/namespaces?stats=true", "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            let entry = |ns: &str| v.as_array().unwrap().iter().find(|n| n["namespace"] == ns).cloned().unwrap();
            let a = entry("team-a");
            assert_eq!(a["deployments"], 2);
            let health: u64 = a["stats"]["health"].as_object().unwrap().values().map(|n| n.as_u64().unwrap()).sum();
            assert_eq!(health, 2, "every deployment lands in exactly one state: {a}");
            assert_eq!(entry("team-b")["deployments"], 1);

            // The dashboard opened on one namespace reads that namespace's
            // totals; an id-prefix search still leaves them alone.
            let (_, _, m) = send(&f, "GET", "/metrics?namespace=team-a", "").await;
            assert_eq!(m["fleet"]["deployments"], 2, "{}", m["fleet"]);
            assert_eq!(m["tracked_deployments"], 2);
            let (_, _, all) = send(&f, "GET", "/metrics", "").await;
            let (_, _, m) = send(&f, "GET", "/metrics?prefix=a", "").await;
            assert_eq!(m["fleet"], all["fleet"]);
            assert!(all["fleet"]["deployments"].as_u64().unwrap() >= 3);
        }

        /// The owner survives a re-declare, is listed, and changes only
        /// through its own route.
        #[tokio::test(flavor = "multi_thread")]
        async fn a_namespace_owner_is_set_only_through_its_route() {
            let f = fixture(true).await;
            let (status, _, v) = send(&f, "PUT", "/namespaces/team-o/owner", r#"{"owner_account":"acc-1"}"#).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["owner_account"], "acc-1");

            // Editing the description keeps the owner, whatever the body says.
            let (status, _, v) = send(&f, "POST", "/namespaces",
                r#"{"name":"team-o","description":"renamed","owner_account":"acc-2"}"#).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["owner_account"], "acc-1");
            assert_eq!(v["description"], "renamed");

            let (_, _, list) = send(&f, "GET", "/namespaces", "").await;
            let entry = list.as_array().unwrap().iter().find(|n| n["namespace"] == "team-o").unwrap();
            assert_eq!(entry["owner_account"], "acc-1");

            let (status, _, _) = send(&f, "PUT", "/namespaces/team-o/owner", r#"{"owner_account":"not an id"}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _, v) = send(&f, "PUT", "/namespaces/team-o/owner", r#"{"owner_account":null}"#).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert!(v.get("owner_account").is_none(), "{v}");
            let (status, _, _) = send(&f, "PUT", "/namespaces/default/owner", r#"{"owner_account":"acc-1"}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "default is everyone's");
        }

        #[test]
        fn serving_state_matches_the_fleet_rollup_rule() {
            assert_eq!(serving_state("site", 0, 0, 0, 0), "healthy");
            assert_eq!(serving_state("vm", 0, 0, 0, 0), "idle");
            assert_eq!(serving_state("vm", 0, 0, 1, 0), "starting");
            assert_eq!(serving_state("vm", 2, 0, 0, 2), "healthy");
            assert_eq!(serving_state("vm", 2, 1, 0, 2), "degraded");
            assert_eq!(serving_state("vm", 0, 0, 1, 2), "starting");
            assert_eq!(serving_state("vm", 1, 1, 0, 2), "draining");
            assert_eq!(serving_state("vm", 0, 0, 0, 2), "down");
        }

        /// A deployment is registered on the host that runs it. Until hosts
        /// forward to each other, one placed elsewhere is refused here, and so
        /// is reusing the id of another host's deployment.
        #[tokio::test(flavor = "multi_thread")]
        async fn a_deployment_placed_on_another_host_is_registered_there() {
            let mut f = fixture(true).await;
            let fleet_dir = f.root.join("fleet");
            let fleet: Arc<dyn crate::fleet_store::Collection> = Arc::new(crate::fleet_store::FileCollection::new(
                &fleet_dir,
                ".json",
                crate::fleet_store::FileOptions::SYNCED,
            ));
            std::fs::create_dir_all(&fleet_dir).unwrap();
            std::fs::write(
                fleet_dir.join("theirs.json"),
                br#"{"spec":{"id":"theirs","routes":[{"host":"t.example"}],"upstreams":["127.0.0.1:1"],"placement":{"mode":"pinned","home":"us5"}}}"#,
            )
            .unwrap();
            let registry = Arc::new(Registry::new(f.root.join("fleet-state.json")).with_fleet(fleet, "us4"));
            registry.load().unwrap();
            f.state.registry = registry;

            let elsewhere = r#"{"id":"new","routes":[{"host":"n.example"}],"upstreams":["127.0.0.1:1"],"placement":{"mode":"pinned","home":"us5"}}"#;
            let (status, _, v) = send(&f, "POST", "/deployments", elsewhere).await;
            assert_eq!(status, StatusCode::CONFLICT, "{v}");
            assert!(v["error"].as_str().unwrap().contains("placed on us5"));

            let same_id = r#"{"id":"theirs","routes":[{"host":"t.example"}],"upstreams":["127.0.0.1:1"]}"#;
            let (status, _, _) = send(&f, "POST", "/deployments", same_id).await;
            assert_eq!(status, StatusCode::CONFLICT);

            let here = r#"{"id":"mine","routes":[{"host":"m.example"}],"upstreams":["127.0.0.1:1"],"placement":{"mode":"pinned","home":"us4"}}"#;
            let (status, _, v) = send(&f, "POST", "/deployments", here).await;
            assert!(status.is_success(), "{status} {v}");
        }

        #[test]
        fn only_fleet_state_mutations_wait_for_the_fleet_store() {
            use axum::http::Method;
            for (method, path) in [
                (Method::POST, "/deployments"),
                (Method::PUT, "/deployments/web"),
                (Method::DELETE, "/namespaces/team"),
                (Method::POST, "/secrets"),
                (Method::POST, "/tokens"),
                (Method::PATCH, "/security/rules/r1"),
                (Method::PUT, "/api/plugins/obs"),
                (Method::POST, "/deployments/files"),
            ] {
                assert!(mutates_fleet_state(&method, path), "{method} {path}");
            }
            for (method, path) in [
                (Method::GET, "/deployments"),
                (Method::POST, "/deployments/web/exec"),
                (Method::POST, "/deployments/web/operations"),
                (Method::DELETE, "/deployments/web/operations/op_1"),
                (Method::PUT, "/deployments/web/files"),
                (Method::POST, "/deployments/web/transfers"),
                (Method::POST, "/deployments/web/transfers/tr_1/apply"),
                (Method::DELETE, "/deployments/web/transfers/tr_1"),
                (Method::PUT, "/transfers/abc"),
                (Method::POST, "/deployments/web/regional-probe"),
                (Method::POST, "/login"),
                (Method::POST, "/disks/sweep"),
                (Method::POST, "/images/sweep"),
                (Method::POST, "/api/plugins/ci/machine/runs"),
                (Method::POST, "/deploymentsx"),
            ] {
                assert!(!mutates_fleet_state(&method, path), "{method} {path}");
            }
        }

        /// Observability is set up with the namespace: declaring one, a first
        /// deployment in one, and switching the plugin on (for every namespace
        /// that already exists) all install it.
        #[tokio::test]
        async fn the_obs_plugin_is_installed_as_namespaces_appear() {
            let obs = Router::new().fallback(|| async { "ok" });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let obs_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, obs).await.unwrap() });
            let f = fixture(true).await;
            let mut existing = (*empty()).spec.clone();
            existing.id = "older".into();
            existing.namespace = "team-old".into();
            f.registry.upsert(existing);
            let installed = |ns: &str| f.state.plugins.is_installed("obs", ns);

            // Switching it on backfills the namespaces that already exist.
            let (status, _, v) = send(&f, "PUT", "/api/plugins/obs",
                &serde_json::json!({"enabled": true, "config": {"url": obs_url}}).to_string()).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert!(installed("team-old") && installed("default"));
            assert_eq!(v["installed_in"], serde_json::json!(["default", "team-old"]));

            // Declaring a namespace installs it.
            let (status, _, _) = send(&f, "POST", "/namespaces", r#"{"name":"team-new"}"#).await;
            assert_eq!(status, StatusCode::CREATED);
            assert!(installed("team-new"));

            // A namespace first seen through a deployment gets it too.
            let mut spec = serde_json::to_value(&(*empty()).spec).unwrap();
            spec["id"] = "first".into();
            spec["namespace"] = "team-cloud".into();
            let (status, _, v) = send(&f, "POST", "/deployments", &spec.to_string()).await;
            assert!(status.is_success(), "{status} {v}");
            assert!(installed("team-cloud"));

            // An uninstall is respected by later deployments.
            let (status, _, _) = send(&f, "DELETE", "/namespaces/team-cloud/plugins/obs", "").await;
            assert_eq!(status, StatusCode::OK);
            spec["id"] = "second".into();
            send(&f, "POST", "/deployments", &spec.to_string()).await;
            assert!(!installed("team-cloud"));
            f.state.plugins.set("obs", false, None).await.unwrap();
        }

        /// The dashboard learns what it may show from the server, not its URL:
        /// a namespace token gets its namespace's view even at plain
        /// /dashboard, and nothing describes the servers underneath it.
        #[tokio::test]
        async fn a_namespace_caller_gets_its_view_and_no_server_details() {
            let f = fixture(true).await;
            let (summary, _) = f.state.tokens.mint(
                crate::tokens::NewToken { tunnel: false,
                    name: "ns".into(),
                    admin: crate::tokens::AdminScope::View,
                    namespace: Some("team-a".into()),
                    deployments: vec![],
                    expires_in_secs: None,
                    fleet: false,
                },
                now_secs(),
            ).unwrap();
            let ns_caller = Caller::Token(f.state.tokens.get(&summary.id).unwrap());
            let body = |r: Response| async {
                String::from_utf8(axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
            };

            let page = body(dashboard(State(f.state.clone()), Query(PageQuery::default()), axum::http::HeaderMap::new(),
                Some(axum::Extension(ns_caller.clone()))).await.into_response()).await;
            assert!(!page.contains("{{MULTI_SERVER}}") && !page.contains("{{CONFINED}}") && !page.contains("{{SCOPE_NAMESPACE}}"));
            assert!(page.contains(r#"const MULTI_SERVER = "false" === "true";"#), "no gateways here");
            assert!(page.contains(r#"const CALLER_CONFINED = "true" === "true";"#));
            assert!(page.contains(r#"NS_RE.test("team-a")"#), "the namespace is stamped for plain /dashboard");
            // The bar is the namespace's, drawn by the server, with no fleet pages in it.
            assert!(page.contains(r#"<span class="topbar-app">Namespace team-a</span>"#), "the namespace bar");
            assert!(page.contains(r#"href="/siem?namespace=team-a""#));
            assert!(!page.contains(r#"href="/storage""#) && !page.contains(r#"href="/releases""#));
            assert!(!page.contains("{{TOPBAR}}"));

            let op = body(dashboard(State(f.state.clone()), Query(PageQuery::default()), axum::http::HeaderMap::new(),
                Some(axum::Extension(Caller::Operator))).await.into_response()).await;
            assert!(op.contains(r#"const CALLER_CONFINED = "false" === "true";"#));
            assert!(op.contains(r#"NS_RE.test("")"#));
            assert!(op.contains(r#"href="/storage""#) && op.contains(r#"href="/releases""#), "the fleet's bar");

            for namespace in ["team-a", "team-b"] {
                let mut spec = (*empty()).spec.clone();
                spec.id = format!("history-{namespace}");
                spec.namespace = namespace.into();
                let d = f.registry.upsert(spec);
                d.set_last_boot_error(1234, format!("{namespace} create failed"));
                d.note_boot_success();
            }
            let metrics = |c: Caller| {
                metrics_snapshot(State(f.state.clone()), Query(MetricsQuery::default()), Some(axum::Extension(c)))
            };
            let ns_view: serde_json::Value = serde_json::from_str(&body(metrics(ns_caller).await.into_response()).await).unwrap();
            assert_eq!(ns_view["host"]["available"], false, "no host usage behind a namespace wall");
            assert_eq!(ns_view["host"]["cpu_count"], 0);
            assert!(ns_view.get("obs").is_none());
            let pools = ns_view["deployments"].as_array().unwrap();
            assert_eq!(pools.len(), 1);
            assert_eq!(pools[0]["pool"]["boot_failure_history"], serde_json::json!([
                {"at": 1234, "error": "team-a create failed"}
            ]));
            assert!(pools[0]["pool"].get("last_boot_error").is_none());
            let op_view: serde_json::Value = serde_json::from_str(&body(metrics(Caller::Operator).await.into_response()).await).unwrap();
            assert!(op_view["host"].is_object());
        }

        /// A namespace token watches the jobs of its own deployments — the pull
        /// it just started — and a job elsewhere answers like one that never
        /// existed.
        #[tokio::test]
        async fn a_namespace_token_reads_its_own_jobs_and_nobody_elses() {
            let f = fixture(true).await;
            let mut mine = (*empty()).spec.clone();
            mine.id = "mine".into();
            mine.namespace = "team-a".into();
            f.registry.upsert(mine);
            let job = |id: &str, deployment: &str| -> crate::jobs::JobRecord {
                serde_json::from_value(serde_json::json!({
                    "id": id, "deployment": deployment, "kind": "artifact-pull",
                    "status": "succeeded", "started_at": 1, "finished_at": 2, "log": []
                }))
                .unwrap()
            };
            f.state.jobs.remember_for_test(job("job-mine", "mine"));
            f.state.jobs.remember_for_test(job("job-theirs", "obsolete"));
            let mut old_owner = job("job-old-owner", "mine");
            old_owner.target_namespace = Some("team-b".into());
            f.state.jobs.remember_for_test(old_owner);

            let (summary, _) = f
                .state
                .tokens
                .mint(
                    crate::tokens::NewToken { tunnel: false,
                        name: "ns".into(),
                        admin: crate::tokens::AdminScope::Admin,
                        namespace: Some("team-a".into()),
                        deployments: vec![],
                        expires_in_secs: None,
                        fleet: false,
                    },
                    now_secs(),
                )
                .unwrap();
            let caller = Caller::Token(f.state.tokens.get(&summary.id).unwrap());
            let get = |id: &str, c: Option<Caller>| {
                get_job(State(f.state.clone()), Path(id.to_string()), c.map(axum::Extension))
            };
            assert_eq!(get("job-mine", Some(caller.clone())).await.into_response().status(), StatusCode::OK);
            assert_eq!(get("job-old-owner", Some(caller.clone())).await.into_response().status(), StatusCode::NOT_FOUND);
            let listed = deployment_jobs(State(f.state.clone()), Path("mine".into()), Some(axum::Extension(caller.clone()))).await.into_response();
            let bytes = axum::body::to_bytes(listed.into_body(), usize::MAX).await.unwrap();
            let listed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(listed.as_array().unwrap().len(), 1);
            assert_eq!(listed[0]["id"], "job-mine");
            let theirs = get("job-theirs", Some(caller.clone())).await.into_response();
            let never = get("job-never", Some(caller)).await.into_response();
            assert_eq!(theirs.status(), StatusCode::NOT_FOUND);
            assert_eq!(never.status(), StatusCode::NOT_FOUND);
            let body = |r: Response| async { axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap() };
            assert_eq!(
                String::from_utf8_lossy(&body(theirs).await).replace("job-theirs", "X"),
                String::from_utf8_lossy(&body(never).await).replace("job-never", "X"),
                "another namespace's job is indistinguishable from none"
            );
            // The operator reads every job.
            assert_eq!(get("job-theirs", Some(Caller::Operator)).await.into_response().status(), StatusCode::OK);
        }

        /// The namespace plugin routes, through the real router: install and
        /// the surface's path rewrite onto app-obs's `/ns/<ns>/…`.
        #[tokio::test]
        async fn a_namespace_installs_obs_and_reads_through_the_router() {
            let obs = Router::new().fallback(|request: Request<Body>| async move {
                Json(serde_json::json!({
                    "method": request.method().as_str(),
                    "path": request.uri().path(),
                    "query": request.uri().query(),
                }))
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let obs_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, obs).await.unwrap() });
            let f = fixture(true).await;

            let (status, _, list) = send(&f, "GET", "/namespaces/team-a/plugins", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(list[0]["id"], "obs");
            assert_eq!(list[0]["installed"], false);
            let (status, _, v) = send(&f, "PUT", "/namespaces/team-a/plugins/obs", "{}").await;
            assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("plugin_disabled")));

            f.state.plugins.set("obs", true, Some(serde_json::json!({"url": obs_url}))).await.unwrap();
            let (status, _, v) = send(&f, "GET", "/namespaces/team-a/plugins/obs/api/fleet", "").await;
            assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("plugin_not_installed")));

            let (status, _, v) = send(&f, "PUT", "/namespaces/team-a/plugins/obs", "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["installed"], true);
            let (status, _, v) = send(&f, "GET", "/namespaces/team-a/plugins/obs", "").await;
            assert_eq!((status, &v["installed"]), (StatusCode::OK, &serde_json::json!(true)));
            let (status, _, v) = send(&f, "GET", "/api/plugins/obs/installs", "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(v["namespaces"], serde_json::json!(["team-a"]));

            let (status, _, v) = send(&f, "GET", "/namespaces/team-a/plugins/obs/api/deployments/web/logs?level=error", "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["path"], "/ns/team-a/api/deployments/web/logs");
            assert_eq!(v["query"], "level=error");
            let (status, _, v) = send(&f, "DELETE", "/namespaces/team-a/plugins/obs/api/alerts/a1", "").await;
            assert_eq!((status, v["method"].as_str()), (StatusCode::OK, Some("DELETE")));
            assert_eq!(v["path"], "/ns/team-a/api/alerts/a1");
            let (status, _, v) = send(&f, "GET", "/namespaces/team-a/plugins/obs/ui", "").await;
            assert_eq!((status, v["path"].as_str()), (StatusCode::OK, Some("/ns/team-a/")));
            let (status, _, _) = send(&f, "GET", "/namespaces/team-a/plugins/obs/api/%2e%2e/%2e%2e/api/fleet", "").await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let (status, _, _) = send(&f, "GET", "/namespaces/a%20b/plugins", "").await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            let (status, _, v) = send(&f, "DELETE", "/namespaces/team-a/plugins/obs", "").await;
            assert_eq!((status, &v["installed"]), (StatusCode::OK, &serde_json::json!(false)));
            f.state.plugins.set("obs", false, None).await.unwrap();
        }

        /// ci through the router: installed by hand, never automatically, and
        /// told who is asking. An ungated caller is the operator, who
        /// administers every namespace.
        #[tokio::test]
        async fn a_namespace_installs_ci_and_reads_through_the_router() {
            let ci = Router::new().fallback(|request: Request<Body>| async move {
                let h = |n: &str| request.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
                Json(serde_json::json!({
                    "path": request.uri().path(),
                    "base": h("x-heyo-base"),
                    "admin": h("x-heyo-actor-admin"),
                }))
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ci_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, ci).await.unwrap() });
            let f = fixture(true).await;
            f.state.secrets.put(crate::secrets::SecretSpec {
                id: "ci".into(),
                namespace: crate::config::DEFAULT_NAMESPACE.into(),
                description: None,
                data: [("plugin_api_token".to_string(), "t".to_string())].into(),
                updated_at: 0,
            });
            let config = serde_json::json!({"url": ci_url, "tenant_network": "tenants",
                "api_token": {"secret": "ci", "key": "plugin_api_token"}});
            f.state.plugins.set("ci", true, Some(config)).await.unwrap();
            let (status, _, v) = send(&f, "GET", "/namespaces/team-a/plugins/ci", "").await;
            assert_eq!((status, &v["installed"]), (StatusCode::OK, &serde_json::json!(false)));
            assert_eq!(v["dashboard"], "ui");

            let (status, _, v) = send(&f, "PUT", "/namespaces/team-a/plugins/ci", "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            let (status, _, v) = send(&f, "GET", "/namespaces/team-a/plugins/ci/ui/repos", "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["path"], "/ns/team-a/repos");
            assert_eq!(v["base"], "/namespaces/team-a/plugins/ci");
            assert_eq!(v["admin"], "true");
            let (status, html) = page(&f, "/namespaces/team-a/plugin-console/ci").await;
            assert_eq!(status, StatusCode::OK);
            assert!(html.contains(r#"<meta name="plugin-id" content="ci">"#));
            f.state.plugins.set("ci", false, None).await.unwrap();
        }

        /// GET `uri` and return the status and the body as text, for a page.
        async fn page(f: &Fixture, uri: &str) -> (StatusCode, String) {
            let mut app = router(f.state.clone());
            std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
            let response = app.call(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        /// The namespace's plugin page and one plugin's framed dashboard are
        /// served for any installable plugin, filled in for the namespace,
        /// and say where the dashboard is; the page itself decides, from the
        /// plugin's JSON, whether there is anything to frame yet.
        #[tokio::test]
        async fn the_plugin_console_frames_a_plugins_dashboard() {
            let f = fixture(true).await;
            let (status, html) = page(&f, "/namespaces/team-a/plugin-console").await;
            assert_eq!(status, StatusCode::OK);
            assert!(html.contains(r#"<meta name="plugin-namespace" content="team-a">"#));
            assert!(!html.contains("{{"), "an unfilled placeholder shipped");

            let (status, html) = page(&f, "/namespaces/team-a/plugin-console/obs").await;
            assert_eq!(status, StatusCode::OK);
            assert!(html.contains(r#"<meta name="plugin-id" content="obs">"#));
            assert!(html.contains("Observability"));
            assert!(html.contains("<iframe") || html.contains("createElement(\"iframe\")"));
            assert!(!html.contains("{{"), "an unfilled placeholder shipped");

            let (status, _) = page(&f, "/namespaces/team-a/plugin-console/nope").await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let (status, _) = page(&f, "/namespaces/a%20b/plugin-console").await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            // The JSON the page reads names the dashboard.
            let (status, _, v) = send(&f, "GET", "/namespaces/team-a/plugins/obs", "").await;
            assert_eq!((status, v["dashboard"].as_str()), (StatusCode::OK, Some("ui")));
        }

        /// The native plugins' dashboards: framed by the console like a
        /// proxied one, and served by app-lb itself for the namespace.
        #[tokio::test]
        async fn the_plugin_console_frames_the_secrets_and_postgres_pages() {
            let f = fixture(true).await;
            for (id, name) in [("secrets", "Secrets"), ("postgres", "Postgres")] {
                let (status, html) = page(&f, &format!("/namespaces/team-a/plugin-console/{id}")).await;
                assert_eq!(status, StatusCode::OK);
                assert!(html.contains(&format!(r#"<meta name="plugin-id" content="{id}">"#)));
                assert!(html.contains(name));
                let (status, _, v) = send(&f, "GET", &format!("/namespaces/team-a/plugins/{id}"), "").await;
                assert_eq!((status, v["dashboard"].as_str()), (StatusCode::OK, Some("ui")));
            }

            f.state.plugins.set("secrets", true, None).await.unwrap();
            assert!(f.state.plugins.auto_install("team-a", None).await.contains(&"secrets"));
            let (status, html) = page(&f, "/namespaces/team-a/plugins/secrets/ui").await;
            assert_eq!(status, StatusCode::OK);
            assert!(html.contains(r#"<meta name="plugin-namespace" content="team-a">"#));
            assert!(!html.contains("{{"), "an unfilled placeholder shipped");
            f.state.plugins.set("secrets", false, None).await.unwrap();
        }

        /// Regression: a namespace token refused a fleet-wide page was told it
        /// was "scoped to specific deployments", which it never was.
        #[tokio::test]
        async fn a_fleet_route_refuses_a_namespace_token_by_its_namespace() {
            use crate::tokens::{AdminScope, NewToken};
            let mut f = fixture(true).await;
            f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
            f.state.gate_admin = true;
            f.state.gate_view = true;
            let token = f.state.tokens.mint(NewToken { tunnel: false,
                fleet: false, name: "ns".into(), admin: AdminScope::Admin,
                namespace: Some("team-a".into()), deployments: vec![], expires_in_secs: None,
            }, now_secs()).unwrap().1;
            for uri in ["/storage", "/plugins"] {
                let req = Request::builder().uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty()).unwrap();
                let mut app = router(f.state.clone());
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                let resp = app.call(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
                let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let body = String::from_utf8_lossy(&body);
                assert!(body.contains(r#"confined to namespace \"team-a\""#), "{uri}: {body}");
                assert!(!body.contains("specific deployments"), "{uri}: {body}");
            }
        }

        /// A machine route is reached with the plugin's own token through a
        /// gated admin API — no app-lb credential needed or accepted — and a
        /// view-tier session cannot create a namespace's database.
        #[tokio::test]
        async fn machine_routes_sit_outside_the_gate_and_the_view_tier_cannot_create() {
            use crate::tokens::{AdminScope, NewToken};
            let mut f = fixture(true).await;
            f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
            f.state.gate_admin = true;
            f.state.gate_view = true;
            let token = |admin: AdminScope| {
                f.state.tokens.mint(NewToken { tunnel: false,
                    fleet: false, name: "plugin test".into(), admin,
                    namespace: Some("team-a".into()), deployments: vec![], expires_in_secs: None,
                }, now_secs()).unwrap().1
            };
            let (viewer, admin) = (token(AdminScope::View), token(AdminScope::Admin));
            let call = |method: &str, uri: &str, bearer: &str, body: &str| {
                let req = Request::builder().method(method).uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string())).unwrap();
                let mut app = router(f.state.clone());
                async move {
                    std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                    let resp = app.call(req).await.unwrap();
                    let status = resp.status();
                    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                    (status, serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default())
                }
            };

            for (ns, id, data) in [
                (crate::config::DEFAULT_NAMESPACE, "ci", ("plugin_api_token", "plugin-token")),
                ("team-a", "ci", ("GREETING", "hello-team-a")),
            ] {
                f.state.secrets.put(crate::secrets::SecretSpec {
                    id: id.into(), namespace: ns.into(), description: None,
                    data: [(data.0.to_string(), data.1.to_string())].into(), updated_at: 0,
                });
            }
            let resolve = r#"{"namespace": "team-a", "workflow": "app", "environment": "default"}"#;
            let path = "/api/plugins/ci/machine/secrets/resolve";
            let (status, _) = call("POST", path, "plugin-token", resolve).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "disabled is absent");

            f.state.plugins.set("ci", true, Some(serde_json::json!({"url": "http://127.0.0.1:9",
                "tenant_network": "tenants", "api_token": {"secret": "ci", "key": "plugin_api_token"}}))).await.unwrap();
            f.state.plugins.install("ci", "team-a", serde_json::json!({}), None).await.unwrap();
            let (status, v) = call("POST", path, "plugin-token", resolve).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["secrets"], serde_json::json!({"GREETING": "hello-team-a"}));
            let (status, _) = call("POST", path, &admin, resolve).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "an app-lb token is not ci's");

            f.state.plugins.set("postgres", true, Some(serde_json::json!({"url": "http://127.0.0.1:9"}))).await.unwrap();
            f.state.plugins.install("postgres", "team-a", serde_json::json!({}), None).await.unwrap();
            let create = "/namespaces/team-a/plugins/postgres/api/databases";
            let (status, v) = call("POST", create, &viewer, r#"{"name": "app"}"#).await;
            assert!(matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED), "{status} {v}");
            // The admin passes the gate and reaches the plugin, which cannot
            // reach this pg-fc.
            let (status, v) = call("POST", create, &admin, r#"{"name": "app"}"#).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{v}");
            // Nested under `/namespaces/:name/plugins/:id`, the delete route
            // still finds its database: an unowned one is a 404, not a failed
            // path extraction.
            let (status, v) = call("DELETE", &format!("{create}/app"), &admin, "").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{v}");

            // The secrets page's listing is view tier and confined to the
            // namespace: names and keys, never a value, never another namespace.
            f.state.plugins.set("secrets", true, Some(serde_json::json!({}))).await.unwrap();
            f.state.plugins.install("secrets", "team-a", serde_json::json!({}), None).await.unwrap();
            let (status, v) = call("GET", "/namespaces/team-a/plugins/secrets/api/secrets", &viewer, "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            let text = v.to_string();
            assert!(text.contains("GREETING") && !text.contains("hello-team-a"), "{text}");
            assert!(!text.contains("plugin_api_token"), "another namespace's secret leaked: {text}");
            let (status, _) = call("GET", "/secrets?namespace=team-a", &viewer, "").await;
            assert!(matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED), "the fleet listing stays CRUD tier");
            f.state.plugins.set("secrets", false, None).await.unwrap();
            f.state.plugins.set("ci", false, None).await.unwrap();
            f.state.plugins.set("postgres", false, None).await.unwrap();

            // The alerting plugin's reads are view tier; acking, silencing and
            // sending a test are CRUD tier, and another namespace's token
            // reaches none of it.
            f.state.plugins.set("alerting", true, Some(serde_json::json!({}))).await.unwrap();
            f.state.plugins.install("alerting", "team-a", serde_json::json!({
                "receivers": [{"id": "ops", "url": "https://hooks.example.com/x"}]
            }), None).await.unwrap();
            let base = "/namespaces/team-a/plugins/alerting/api";
            let (status, v) = call("GET", &format!("{base}/alerts"), &viewer, "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            let silence = format!(r#"{{"matchers": {{"rule": "down"}}, "until": {}}}"#, now_secs() + 3600);
            let silence = silence.as_str();
            for (path, body) in [("silences", silence), ("receivers/ops/test", ""), ("alerts/abc/ack", "")] {
                let (status, v) = call("POST", &format!("{base}/{path}"), &viewer, body).await;
                assert!(matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED), "{path}: {status} {v}");
            }
            let (status, v) = call("POST", &format!("{base}/silences"), &admin, silence).await;
            assert_eq!(status, StatusCode::CREATED, "{v}");
            assert!(v["created_by"].as_str().is_some_and(|s| s.starts_with("token:")), "{v}");
            let (status, v) = call("POST", &format!("{base}/alerts/abc/ack"), &admin, "").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
            let other = f.state.tokens.mint(NewToken { tunnel: false,
                fleet: false, name: "other".into(), admin: AdminScope::Admin,
                namespace: Some("team-b".into()), deployments: vec![], expires_in_secs: None,
            }, now_secs()).unwrap().1;
            let (status, _) = call("GET", &format!("{base}/silences"), &other, "").await;
            assert!(matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED), "{status}");

            // The page's configuration editor: it reads the install and puts it
            // back whole through the namespace plugin record. A namespace
            // admin's save replaces the rules the plugin evaluates; a bad one is
            // refused with the reason and leaves the saved one in place; a view
            // grant and another namespace cannot save at all.
            let install = "/namespaces/team-a/plugins/alerting";
            let edited = r#"{"config": {
                "receivers": [{"id": "ops", "url": "https://hooks.example.com/x"}],
                "rules": [{"id": "down", "deployment": "*", "condition": {"type": "no_healthy_replicas"},
                           "severity": "critical", "receivers": ["ops"]}]
            }}"#;
            let (status, v) = call("PUT", install, &admin, edited).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            let (status, v) = call("GET", install, &admin, "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["config"]["rules"][0]["id"], "down", "{v}");
            let (status, v) = call("GET", &format!("{base}/status"), &admin, "").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["rules"].as_array().map(Vec::len), Some(1), "the saved rule is not evaluated: {v}");
            let unknown_receiver = r#"{"config": {"rules": [{"id": "down", "deployment": "*",
                "condition": {"type": "no_healthy_replicas"}, "receivers": ["nowhere"]}]}}"#;
            let (status, v) = call("PUT", install, &admin, unknown_receiver).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
            assert!(v["error"].as_str().is_some_and(|e| e.contains("nowhere")), "the refusal names the cause: {v}");
            let (_, v) = call("GET", install, &admin, "").await;
            assert_eq!(v["config"]["receivers"][0]["id"], "ops", "a refused save changed the install: {v}");
            for who in [&viewer, &other] {
                let (status, v) = call("PUT", install, who, edited).await;
                assert!(matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED), "{status} {v}");
            }
            f.state.plugins.set("alerting", false, None).await.unwrap();
        }

        async fn remove(f: &Fixture, etag: Option<&str>) -> StatusCode {
            let mut request = Request::builder().method("DELETE").uri("/deployments/obsolete/record");
            if let Some(etag) = etag { request = request.header(header::IF_MATCH, etag); }
            let mut app = router(f.state.clone());
            std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
            app.call(request.body(Body::empty()).unwrap()).await.unwrap().status()
        }

        fn empty() -> Arc<Deployment> {
            Arc::new(Deployment::new(serde_json::from_value(serde_json::json!({
                "id": "obsolete",
                "routes": [],
                "vm": {"driver": "firecracker", "port": 8080},
                "scaling": {"min_replicas": 0, "warm_pool": 0}
            })).unwrap()))
        }

        fn completed_history(d: &Deployment) {
            let op = crate::rollout::Operation {
                operation_id: "finished-1".into(), deployment: d.spec.id.clone(),
                source_revision: "before".into(), target_spec_sha256: crate::rollout::fingerprint(&d.spec),
                status: "succeeded".into(), phase: "complete".into(), readiness_verified: true,
                previous_stopped: true, error: None, preparation_stage: None,
                spec: d.spec.clone(), prepared: None, prefix: "applb-obsolete-r123-".into(),
                allocations: vec![crate::rollout::Allocation { name: "applb-obsolete-r123-0".into(),
                    sandbox_id: Some("sb-retired".into()), attempted: true }],
                previous: vec!["sb-predecessor".into()], stopped: vec!["sb-predecessor".into()],
                deadline: 1, drain_deadline: Some(1), reclaimed_candidate_ids: vec![], failure_settled: false,
                retained_source_ids: vec![],
            };
            d.mutate_state(|s| {s.active_prefix = Some(op.prefix.clone()); s.rollouts = vec![op];});
        }

        #[test]
        fn retired_record_requires_settled_history_without_relaxing_normal_delete() {
            let d = empty();
            completed_history(&d);
            assert!(record_only_refusal(&d, false).is_some());
            assert_eq!(record_removal_refusal(&d, false, true), None);
            for (status, settled, ready, stopped, permitted) in [
                ("failed", false, true, true, false), ("failed", true, false, false, true),
                ("running", true, true, true, false), ("reconciliation_required", true, true, true, false),
                ("unknown", true, true, true, false), ("succeeded", false, false, true, false),
                ("succeeded", false, true, false, false), ("succeeded", false, true, true, true),
            ] {
                d.mutate_state(|s| {let op = &mut s.rollouts[0]; op.status = status.into();
                    op.failure_settled = settled; op.readiness_verified = ready; op.previous_stopped = stopped;});
                assert_eq!(record_removal_refusal(&d, false, true).is_none(), permitted, "{status}/{settled}/{ready}/{stopped}");
            }
        }

        #[tokio::test]
        async fn correlated_delete_archives_only_settled_empty_deployments() {
            let sandbox = "sb-0123456789abcdef0123456789abcdef";
            for case in ["ready", "missing receipt", "wrong receipt", "wrong sandbox", "unobserved",
                "incomplete history", "unknown attempt", "runtime remains", "inventory unavailable", "archive failure"] {
                let mut f = fixture(case != "inventory unavailable").await;
                let d = f.registry.get("obsolete").unwrap();
                d.mutate_state(|s| {
                    s.allocation_history_complete = case != "incomplete history";
                    s.create_attempts.push(crate::retirement::CreateAttempt {
                        name: "applb-obsolete-1".into(), sandbox_id: Some(sandbox.into()),
                        allocation: Some(crate::allocation::Intent { operation_id: "create-1".into(),
                            request_digest: "request".into(), backend_request_digest: "backend".into(),
                            transport: "http://daemon".into() }),
                        receipt: (case != "missing receipt").then(|| crate::allocation::Receipt {
                            operation_id: "create-1".into(), sandbox_id: if case == "wrong sandbox" {"sb-ffffffffffffffffffffffffffffffff"} else {sandbox}.into(),
                            request_digest: if case == "wrong receipt" {"wrong"} else {"request"}.into(),
                            backend_request_digest: "backend".into(),
                        }),
                        runtime_observed: case != "unobserved", ..Default::default()
                    });
                    if case == "unknown attempt" { s.create_attempts.push(Default::default()); }
                });
                if case == "runtime remains" {
                    f.inactive.lock().unwrap().push(serde_json::json!({
                        "id":sandbox, "name":"renamed", "status":"stopped",
                        "image":"artifacts", "uptime_secs":0, "is_deployed":true, "status_changed_at":"", "urls":[]
                    }));
                }
                if case == "archive failure" {
                    std::fs::write(f.registry.state_dir().join("retired"), b"not a directory").unwrap();
                }
                f.state.gate_admin = true;
                let (_, token) = f.state.tokens.mint(crate::tokens::NewToken {
                    tunnel: false, fleet: false, name: "namespace admin".into(),
                    admin: crate::tokens::AdminScope::Admin, namespace: Some(d.spec.namespace.clone()),
                    deployments: vec![], expires_in_secs: None,
                }, now_secs()).unwrap();
                let saved = (*d.state()).clone();
                let mut app = router(f.state.clone());
                let request = Request::builder().method("DELETE").uri("/deployments/obsolete")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty()).unwrap();
                std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
                let response = app.call(request).await.unwrap();
                let expected = match case {
                    "ready" => StatusCode::NO_CONTENT,
                    "inventory unavailable" => StatusCode::SERVICE_UNAVAILABLE,
                    "archive failure" => StatusCode::INTERNAL_SERVER_ERROR,
                    _ => StatusCode::CONFLICT,
                };
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
                assert_eq!(status, expected, "{case}: {}", String::from_utf8_lossy(&body));
                if case == "ready" {
                    assert!(f.registry.get("obsolete").is_none());
                    let files: Vec<_> = std::fs::read_dir(f.registry.state_dir().join("retired")).unwrap().map(Result::unwrap).collect();
                    assert_eq!(files.len(), 1);
                    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(files[0].path()).unwrap()).unwrap();
                    assert_eq!(report["state"], serde_json::to_value(saved).unwrap());
                    let restarted = Registry::new(f.root.join("deployments.json"));
                    restarted.load().unwrap();
                    restarted.require_complete_load().unwrap();
                    assert!(restarted.get("obsolete").is_none());
                } else {
                    assert!(f.registry.get("obsolete").is_some());
                    assert_eq!(*d.state(), saved);
                }
            }
        }

        #[tokio::test]
        async fn retired_record_archives_exact_history_and_does_not_resurrect_on_restart() {
            let f = fixture(true).await;
            let d = f.registry.get("obsolete").unwrap();
            completed_history(&d);
            d.mutate_state(|s| s.create_attempts.push(crate::retirement::CreateAttempt {
                name: "applb-obsolete-legacy".into(), ..Default::default()
            }));
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(header::IF_MATCH, deployment_etag(&d.spec).unwrap().parse().unwrap());
            assert_eq!(remove_deployment_record(f.state.clone(), "obsolete".into(), headers.clone(), true).await.status(), StatusCode::CONFLICT);
            d.mutate_state(|s| s.create_attempts[0].sandbox_id = Some("sb-retired".into()));
            let saved = (*d.state()).clone();
            assert_eq!(remove_deployment_record(f.state.clone(), "obsolete".into(), headers, true).await.status(), StatusCode::NO_CONTENT);
            let files: Vec<_> = std::fs::read_dir(f.registry.state_dir().join("retired")).unwrap().map(Result::unwrap).collect();
            assert_eq!(files.len(), 1);
            let report: serde_json::Value = serde_json::from_slice(&std::fs::read(files[0].path()).unwrap()).unwrap();
            assert_eq!(report["state"], serde_json::to_value(saved).unwrap());
            assert_eq!(report["spec"], serde_json::to_value(&d.spec).unwrap());
            let restarted = Registry::new(f.root.join("deployments.json"));
            restarted.load().unwrap();
            restarted.require_complete_load().unwrap();
            assert!(restarted.get("obsolete").is_none());
            assert_eq!(f.mutations.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn retired_record_archive_failure_keeps_registration_and_history() {
            let f = fixture(true).await;
            let d = f.registry.get("obsolete").unwrap();
            completed_history(&d);
            let saved = (*d.state()).clone();
            std::fs::write(f.registry.state_dir().join("retired"), b"not a directory").unwrap();
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(header::IF_MATCH, deployment_etag(&d.spec).unwrap().parse().unwrap());
            assert_eq!(remove_deployment_record(f.state.clone(), "obsolete".into(), headers, true).await.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert!(f.registry.get("obsolete").is_some());
            assert!(persisted(&f.registry.state_dir()));
            assert_eq!(*d.state(), saved);
            assert_eq!(f.mutations.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn retired_record_refuses_renamed_historical_runtime_and_missing_inventory() {
            for available in [true, false] {
                let f = fixture(available).await;
                let d = f.registry.get("obsolete").unwrap();
                completed_history(&d);
                if available {
                    f.inactive.lock().unwrap().push(serde_json::json!({
                        "id":"sb-retired", "name":"applb-other-000000000001", "status":"stopped",
                        "image":"artifacts", "uptime_secs":0, "is_deployed":true, "status_changed_at":"", "urls":[]
                    }));
                }
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(header::IF_MATCH, deployment_etag(&d.spec).unwrap().parse().unwrap());
                let result = remove_deployment_record(f.state.clone(), "obsolete".into(), headers, true).await;
                assert_eq!(result.status(), if available {StatusCode::CONFLICT} else {StatusCode::SERVICE_UNAVAILABLE});
                assert!(f.registry.get("obsolete").is_some());
                assert!(!f.registry.state_dir().join("retired").exists());
                assert_eq!(f.mutations.load(Ordering::SeqCst), 0);
            }
        }

        #[tokio::test]
        async fn retired_record_requires_authentication_even_on_ungated_crud() {
            let f = fixture(true).await;
            let request = Request::builder().method("DELETE").uri("/deployments/obsolete/retired-record")
                .body(Body::empty()).unwrap();
            let mut app = router(f.state.clone());
            std::future::poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut app, cx)).await.unwrap();
            assert_eq!(app.call(request).await.unwrap().status(), StatusCode::FORBIDDEN);
            assert!(f.registry.get("obsolete").is_some());
        }

        #[test]
        fn empty_route_less_zero_desired_record_is_removable() {
            let d = empty();
            assert_eq!(d.desired_replicas(), 0);
            assert_eq!(record_only_refusal(&d, false), None);
        }

        #[test]
        fn host_job_configuration_is_not_an_empty_record() {
            let mut spec = empty().spec.clone();
            spec.update = Some(serde_json::from_value(serde_json::json!({
                "working_dir": "/protected-service", "commands": ["service-update"]
            })).unwrap());
            let d = Deployment::new(spec);
            assert!(record_only_refusal(&d, false).unwrap().contains("host-update"));
        }

        #[test]
        fn exact_revision_is_required_and_a_stale_revision_fails() {
            let d = empty();
            let current = deployment_etag(&d.spec).unwrap();
            assert!(check_etag_precondition(Some(&current), &d.spec).is_ok());
            assert_eq!(
                check_etag_precondition(
                    Some("\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
                    &d.spec,
                ),
                Err(StatusCode::PRECONDITION_FAILED),
            );
            assert!(if_match(&axum::http::HeaderMap::new()).unwrap().is_none());
        }

        #[test]
        fn invisible_pending_suspended_and_workspace_state_are_not_empty() {
            let pending = empty();
            pending.set_pending(vec![PendingVm::new("sb-booting".into())]);
            assert!(record_only_refusal(&pending, false).unwrap().contains("pending"));

            let suspended = empty();
            suspended.mutate_state(|state| state.suspended.push("sb-stopped".into()));
            assert!(record_only_refusal(&suspended, false).unwrap().contains("suspended"));

            assert!(record_only_refusal(&empty(), true).unwrap().contains("workspace"));
        }

        #[test]
        fn active_routes_and_retained_rollout_generations_are_not_empty() {
            let mut routed_spec = empty().spec.clone();
            routed_spec.routes.push(crate::config::RouteRule {
                host: Some("obsolete.example.com".into()),
                ..Default::default()
            });
            let routed = Deployment::new(routed_spec);
            assert!(record_only_refusal(&routed, false).unwrap().contains("route-less"));

            let rollout = empty();
            rollout.mutate_state(|state| state.active_prefix = Some("candidate-".into()));
            assert!(record_only_refusal(&rollout, false).unwrap().contains("rollout"));
        }

        #[tokio::test]
        async fn handler_fails_closed_and_never_mutates_retained_records_or_resources() {
            let f = fixture(true).await;
            assert_eq!(remove(&f, None).await, StatusCode::PRECONDITION_REQUIRED);
            assert_eq!(remove(&f, Some("\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"")).await, StatusCode::PRECONDITION_FAILED);
            let current = deployment_etag(&f.registry.get("obsolete").unwrap().spec).unwrap();
            f.registry.get("obsolete").unwrap().set_pending(vec![PendingVm::new("sb-live".into())]);
            assert_eq!(remove(&f, Some(&current)).await, StatusCode::CONFLICT);
            assert!(f.registry.get("obsolete").is_some());
            assert!(persisted(&f.registry.state_dir()));
            assert_eq!(f.mutations.load(Ordering::SeqCst), 0, "no stop, destroy or disk cleanup request");
        }

        #[tokio::test]
        async fn handler_unlinks_only_an_empty_record_without_runtime_cleanup() {
            let f = fixture(true).await;
            let current = deployment_etag(&f.registry.get("obsolete").unwrap().spec).unwrap();
            assert_eq!(remove(&f, Some(&current)).await, StatusCode::NO_CONTENT);
            assert!(f.registry.get("obsolete").is_none());
            assert!(!persisted(&f.registry.state_dir()));
            assert_eq!(f.mutations.load(Ordering::SeqCst), 0, "record cleanup must not call teardown or disk purge");
        }

        #[tokio::test]
        async fn handler_keeps_live_and_persisted_record_when_inventory_is_unavailable() {
            let f = fixture(false).await;
            let current = deployment_etag(&f.registry.get("obsolete").unwrap().spec).unwrap();
            assert_eq!(remove(&f, Some(&current)).await, StatusCode::SERVICE_UNAVAILABLE);
            assert!(f.registry.get("obsolete").is_some());
            assert!(persisted(&f.registry.state_dir()));
            assert_eq!(f.mutations.load(Ordering::SeqCst), 0);
        }

        /// One admin API across the fleet: two admin listeners on loopback,
        /// each knowing the other as a fleet member, with the hop going
        /// straight to the peer's admin listener (what its ingress does once
        /// it has admitted the hop; see `request_control`).
        mod fleet_forwarding {
            use super::*;
            use crate::fleet_admin::{FleetAdmin, PARTIAL, SERVED_BY, UNREACHABLE};
            use crate::fleet_hop::{FleetHop, HOP, TOKEN};
            use crate::fleet_pg::{HostFacts, HostRow};
            use serde_json::{Value, json};
            use std::collections::HashMap;

            const PEER_TOKEN: &str = "0123456789abcdef0123456789abcdef";

            fn row(host: &str, age: f64, report: Option<(HostFacts, crate::fleet_pg::Capacity)>) -> HostRow {
                HostRow { host: host.into(), address: Some(format!("{host}.example")), state: "active".into(),
                    boot_id: "b".into(), age_secs: age, capacity: report.as_ref().map(|r| r.1), facts: report.map(|r| r.0) }
            }

            fn facts(drivers: &[&str], free: u64) -> Option<(HostFacts, crate::fleet_pg::Capacity)> {
                Some((HostFacts { drivers: Some(drivers.iter().map(|d| d.to_string()).collect()), ..Default::default() },
                    crate::fleet_pg::Capacity { cpus: 8, mem_total_mb: 1_000, mem_free_mb: free, full: false }))
            }

            fn spec(id: &str, home: &str) -> DeploymentSpec {
                serde_json::from_value(json!({
                    "id": id, "routes": [],
                    "vm": {"driver": "firecracker", "port": 8080},
                    "scaling": {"min_replicas": 0, "warm_pool": 0},
                    "placement": {"mode": "pinned", "home": home}
                })).unwrap()
            }

            struct Pair { a: Fixture, b: Fixture, a_url: String, b_url: String }

            /// us4 (`a`) and us5 (`b`); us6 is a live member nobody can reach.
            async fn pair(us5_live: bool, configure_b: impl FnOnce(&mut Fixture)) -> Pair {
                pair_with(us5_live, |_| {}, configure_b).await
            }

            async fn pair_with(us5_live: bool, configure_a: impl FnOnce(&mut Fixture), configure_b: impl FnOnce(&mut Fixture)) -> Pair {
                let mut a = fixture(true).await;
                let mut b = fixture(true).await;
                configure_a(&mut a);
                configure_b(&mut b);
                let (la, lb) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
                let a_url = format!("http://{}", la.local_addr().unwrap());
                let b_url = format!("http://{}", lb.local_addr().unwrap());
                let members = vec![
                    row("us4", 0.0, facts(&["firecracker"], 0)),
                    row("us5", if us5_live { 0.0 } else { 100.0 }, facts(&["firecracker", "kvm"], 50).map(|mut f| {
                        f.0.vms.insert("sb-b".into(), "s".into());
                        f
                    })),
                    row("us6", 0.0, None),
                ];
                let peers: HashMap<String, String> = [("us4".to_string(), a_url.clone()), ("us5".to_string(), b_url.clone())].into();
                // `web` runs on us5; us4 keeps it as foreign.
                b.registry.upsert(spec("web", "us5"));
                a.registry.set_foreign_for_test(vec![spec("web", "us5")]);
                // `s` is spread: both run it, each with its own VMs.
                for f in [&a, &b] {
                    let mut s = serde_json::to_value(spec("s", "x")).unwrap();
                    s["placement"] = json!({"mode": "spread"});
                    f.registry.upsert(serde_json::from_value(s).unwrap());
                }
                for (f, me) in [(&mut a, "us4"), (&mut b, "us5")] {
                    f.state.plugins = Arc::new(crate::plugins::PluginHost::new(
                        vec![
                            crate::plugins::obs::ObsPlugin::new(f.state.secrets.clone()),
                            crate::plugins::alerting::AlertingPlugin::new(
                                f.registry.clone(), f.state.secrets.clone(), f.root.join("alerting-state"),
                            ),
                        ],
                        crate::plugins::PluginStore::new(f.root.join("fleet-plugins")),
                    ).with_host(Some(me.into())));
                    let pg = crate::fleet_pg::PgStore::open_in("postgres://u@127.0.0.1:9/x", me, std::time::Duration::from_secs(1), "fleet").unwrap();
                    let fleet = crate::fleet_sync::Fleet::new(pg, "/nonexistent/m.json", vec![0; 32]);
                    fleet.set_members(members.clone());
                    let hop = Arc::new(FleetHop::new(me, fleet.clone(), true));
                    hop.set_token(Some(PEER_TOKEN.into()));
                    f.state.fleet_admin = Some(Arc::new(FleetAdmin::new(me, hop, fleet, f.registry.clone(),
                        f.state.plugins.clone(), "127.0.0.1:9090").direct(peers.clone())));
                }
                for (l, state) in [(la, a.state.clone()), (lb, b.state.clone())] {
                    tokio::spawn(async move {
                        axum::serve(l, router(state).into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap()
                    });
                }
                Pair { a, b, a_url, b_url }
            }

            async fn send(url: &str, method: &str, path: &str, headers: &[(&str, &str)], body: Option<Value>) -> (StatusCode, reqwest::header::HeaderMap, Value) {
                let client = reqwest::Client::new();
                let mut rb = client.request(method.parse().unwrap(), format!("{url}{path}"));
                for (k, v) in headers { rb = rb.header(*k, *v); }
                if let Some(b) = body { rb = rb.json(&b); }
                let r = rb.send().await.unwrap();
                let status = StatusCode::from_u16(r.status().as_u16()).unwrap();
                let headers = r.headers().clone();
                let body = r.bytes().await.unwrap();
                (status, headers, serde_json::from_slice(&body).unwrap_or(Value::Null))
            }

            fn served_by(h: &reqwest::header::HeaderMap) -> Option<&str> {
                h.get(SERVED_BY).and_then(|v| v.to_str().ok())
            }

            /// One member's own app-obs: answers every allowlisted read with
            /// its name, the path and query it was asked, and the credential
            /// it was shown, so a test can see who answered and as whom.
            async fn fake_obs(name: &'static str) -> String {
                let app = axum::Router::new()
                    .route("/healthz", axum::routing::get(move || async move { ([("x-heyo-revision", format!("rev-{name}"))], "ok") }))
                    .fallback(move |req: axum::extract::Request| async move {
                    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).map(str::to_owned);
                    Json(json!({"member": name, "path": req.uri().path(), "query": req.uri().query(), "auth": auth}))
                });
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", l.local_addr().unwrap());
                tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
                url
            }

            /// The obs plugin switched on with `url`, its service token in the
            /// secret store, as every member's copy of the fleet record holds it.
            async fn obs_on(f: &Fixture, url: &str) {
                f.state.secrets.put(crate::secrets::SecretSpec {
                    id: "app-obs".into(), namespace: crate::config::DEFAULT_NAMESPACE.into(), description: None,
                    data: [("api_token".to_string(), "obs-service-token".to_string())].into(), updated_at: 0,
                });
                f.state.plugins.set("obs", true, Some(json!({
                    "url": url, "api_token": {"secret": "app-obs", "key": "api_token"}, "auto_install": false,
                }))).await.unwrap();
            }

            #[tokio::test]
            async fn company_erasure_coordinates_peers_without_crossing_identity_or_hiding_offline_hosts() {
                for live in [true, false] {
                    let gate = |f: &mut Fixture| {
                        f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                        f.state.gate_admin = true;
                        f.state.gate_view = true;
                        *f.purge_result.lock().unwrap() = Some(json!({"removed":["disk"],"failed":[],"bytes":1024}));
                    };
                    let p = pair_with(live, gate, gate).await;
                    let mut anchor = spec("company-web", "us4");
                    anchor.namespace = "team-a".into(); anchor.account_id = Some("account-a".into());
                    anchor.scaling.max_replicas = 0;
                    anchor.vm.as_mut().unwrap().company_policy = Some(crate::config::CompanyPolicy {
                        company:"alpha".into(), role:"web".into(), ingress:vec![],
                    });
                    let mut worker = anchor.clone(); worker.id = "company-worker".into();
                    worker.placement.as_mut().unwrap().home = Some("us5".into());
                    worker.vm.as_mut().unwrap().company_policy.as_mut().unwrap().role = "worker".into();
                    p.a.registry.upsert(anchor.clone()).mutate_state(|s| s.suspended.push("sb-local".into()));
                    p.b.registry.upsert(worker.clone()).mutate_state(|s| s.suspended.extend(["sb-peer".into(),"sb-shared".into()]));
                    p.a.registry.set_foreign_for_test(vec![worker.clone()]);
                    p.b.registry.set_foreign_for_test(vec![anchor.clone()]);
                    let mut other = worker.clone(); other.id = "other-company".into();
                    other.vm.as_mut().unwrap().company_policy.as_mut().unwrap().company = "beta".into();
                    p.b.registry.upsert(other).mutate_state(|s| s.suspended.push("sb-shared".into()));
                    for (f, ids) in [(&p.a, vec!["sb-local"]), (&p.b, vec!["sb-peer","sb-shared"])] {
                        for id in ids {
                            f.storage.lock().unwrap().push(json!({"sandbox_id":id,"parts":[{
                                "kind":"data","path":format!("run/{id}/data.ext4"),"bytes":1024,
                                "apparent_bytes":1024,"modified_at":1}]}));
                        }
                    }
                    let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"));
                    let auth = [("authorization",basic.as_str())];
                    let path = "/deployments/company-web/erasure";
                    let shard = format!("{path}?scope=host");
                    let request = json!({"confirm_company_deletion":"company-web"});
                    assert_eq!(send(&p.a_url,"POST",&shard,&auth,Some(request.clone())).await.0,StatusCode::FORBIDDEN);
                    // Peer authentication alone does not authorize the customer operation.
                    assert_eq!(send(&p.b_url,"POST",&shard,&[(HOP,"us4"),(TOKEN,PEER_TOKEN)],Some(request.clone())).await.0,
                        StatusCode::UNAUTHORIZED);
                    let wrong_identity = json!({"confirm_company_deletion":"company-web",
                        "expected_identity":{"account_id":"account-b","namespace":"team-a","company":"alpha"}});
                    assert_eq!(send(&p.b_url,"POST",&shard,&[(HOP,"us4"),(TOKEN,PEER_TOKEN),("authorization",basic.as_str())],
                        Some(wrong_identity)).await.0,StatusCode::CONFLICT);
                    assert_eq!(p.a.mutations.load(Ordering::SeqCst),0);
                    assert_eq!(p.b.mutations.load(Ordering::SeqCst),0);
                    let (_, raw) = p.a.state.tokens.mint(crate::tokens::NewToken {
                        tunnel:false, fleet:true, name:"company admin".into(),
                        admin:crate::tokens::AdminScope::Admin, namespace:Some("team-a".into()),
                        deployments:vec![], expires_in_secs:None,
                    },now_secs()).unwrap();
                    p.b.state.tokens.replace_mirror("us4",p.a.state.tokens.fleet_export(now_secs())).unwrap();
                    let bearer = format!("Bearer {raw}");
                    let auth = [("authorization",bearer.as_str())];
                    for f in [&p.a, &p.b] {
                        f.registry.company_deletions.begin(crate::company_deletion::Store::identity(&anchor).unwrap(),
                            anchor.id.clone(),0).unwrap();
                    }
                    let (status, _, _) = send(&p.a_url,"POST",path,&auth,Some(request.clone())).await;
                    assert_eq!(status,StatusCode::ACCEPTED);
                    assert_eq!(p.a.storage.lock().unwrap().len(),1,"soft deletion must retain bytes");
                    assert_eq!(p.b.storage.lock().unwrap().len(),2);
                    let auth = [("authorization",basic.as_str())];
                    let path = "/deployments/company-web/erasure?process=true";
                    let (status, _, receipt) = send(&p.a_url,"POST",path,&auth,Some(request.clone())).await;
                    assert_eq!(status,StatusCode::CONFLICT,"{receipt}");
                    assert_eq!(receipt["company_erasure_complete"],false);
                    assert!(p.a.storage.lock().unwrap().is_empty());
                    let hosts = receipt["hosts"].as_array().unwrap();
                    assert_eq!(hosts.iter().find(|r| r["host"]=="us6").unwrap()["status"],"unconfirmed");
                    assert_eq!(hosts.iter().find(|r| r["host"]=="us5").unwrap()["status"],if live { "reported" } else { "unconfirmed" });
                    if live {
                        let rows = receipt["resources"].as_array().unwrap();
                        let erased = rows.iter().find(|r| r["sandbox_id"]=="sb-peer").unwrap();
                        assert_eq!(erased["status"],"erased"); assert_eq!(erased["host"],"us5");
                        assert_eq!(rows.iter().find(|r| r["sandbox_id"]=="sb-shared").unwrap()["status"],"blocked");
                        assert_eq!(p.b.storage.lock().unwrap().len(),1);
                    } else {
                        assert_eq!(p.b.storage.lock().unwrap().len(),2);
                        assert_eq!(p.b.mutations.load(Ordering::SeqCst),0);
                    }
                    let before = (p.a.mutations.load(Ordering::SeqCst),p.b.mutations.load(Ordering::SeqCst));
                    let (_,_,retried) = send(&p.a_url,"POST",path,&auth,Some(request)).await;
                    assert_eq!(retried["resources"],receipt["resources"]);
                    assert_eq!((p.a.mutations.load(Ordering::SeqCst),p.b.mutations.load(Ordering::SeqCst)),before);
                    if live {
                        // Both hosts may coordinate the same company at once.
                        // Neither may hold its shard gate while waiting on a peer.
                        let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                            tokio::join!(
                                send(&p.a_url,"POST",path,&auth,Some(json!({"confirm_company_deletion":"company-web"}))),
                                send(&p.b_url,"POST","/deployments/company-worker/erasure?process=true",&auth,
                                    Some(json!({"confirm_company_deletion":"company-worker"})))
                            )
                        }).await.expect("concurrent coordinators must not deadlock");
                        for (status, _, body) in [a, b] {
                            assert_eq!(status,StatusCode::CONFLICT,"{body}");
                            assert!(body["hosts"].as_array().unwrap().iter().any(|h| h["status"]=="reported"),"{body}");
                        }
                        assert_eq!((p.a.mutations.load(Ordering::SeqCst),p.b.mutations.load(Ordering::SeqCst)),before);
                    }
                }
            }

            #[tokio::test]
            async fn a_member_reads_each_members_own_app_obs_through_the_fleet_hop() {
                let gate = |f: &mut Fixture| {
                    f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                    f.state.gate_admin = true;
                    f.state.gate_view = true;
                };
                let p = pair_with(true, gate, gate).await;
                obs_on(&p.a, &fake_obs("us4").await).await;
                obs_on(&p.b, &fake_obs("us5").await).await;
                let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"));
                let auth = [("authorization", basic.as_str())];

                // Another member's share: one hop, answered by its own app-obs.
                let (status, h, body) = send(&p.a_url, "GET", "/fleet/obs/us5/api/deployments/web/logs?window=1h&limit=5", &auth, None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert_eq!(body["member"], "us5");
                assert_eq!(body["path"], "/api/deployments/web/logs");
                assert_eq!(body["query"], "window=1h&limit=5");
                // The service token, never the caller's credential.
                assert_eq!(body["auth"], "Bearer obs-service-token");

                // This member's own, answered here; and the namespaced form.
                let (status, _, body) = send(&p.a_url, "GET", "/fleet/obs/us4/ns/team-a/api/fleet", &auth, None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["member"], "us4");
                assert_eq!(body["path"], "/ns/team-a/api/fleet");

                // A member's collector health, with its revision: what a
                // release checks after replacing that member's collector.
                let (status, h, _) = send(&p.a_url, "GET", "/fleet/obs/us5/healthz", &auth, None).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(served_by(&h), Some("us5"));
                assert_eq!(h.get_all("x-heyo-revision").iter().collect::<Vec<_>>(), ["rev-us5"]);

                // Outside the allowlist, or climbing out of it: refused on the
                // member that would have answered.
                for path in ["/fleet/obs/us5/api/alerts", "/fleet/obs/us5/dashboard", "/fleet/obs/us5/api/deployments/%2e%2e/alerts",
                    "/fleet/obs/us5/ns/team-a/api/platform-status", "/fleet/obs/us4/ns/team-a/healthz"] {
                    let (status, _, body) = send(&p.a_url, "GET", path, &auth, None).await;
                    assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
                }
                // No credential: refused before anything is forwarded.
                let (status, _, _) = send(&p.a_url, "GET", "/fleet/obs/us5/api/fleet", &[], None).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                // Reads only.
                let (status, _, _) = send(&p.a_url, "POST", "/fleet/obs/us5/api/fleet", &auth, Some(json!({}))).await;
                assert!(status.is_client_error() && status != StatusCode::OK, "{status}");
            }

            #[tokio::test]
            async fn a_namespace_token_cannot_read_a_members_unnarrowed_app_obs() {
                let gate = |f: &mut Fixture| {
                    f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                    f.state.gate_admin = true;
                    f.state.gate_view = true;
                };
                let p = pair_with(true, gate, gate).await;
                obs_on(&p.a, &fake_obs("us4").await).await;
                let (_, raw) = p.a.state.tokens.mint(crate::tokens::NewToken {
                    tunnel: false, fleet: true, name: "team-a reader".into(),
                    admin: crate::tokens::AdminScope::Admin, namespace: Some("team-a".into()),
                    deployments: vec![], expires_in_secs: None,
                }, now_secs()).unwrap();
                let bearer = format!("Bearer {raw}");
                let (status, _, body) = send(&p.a_url, "GET", "/fleet/obs/us4/ns/team-a/api/fleet", &[("authorization", &bearer)], None).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            }

            #[tokio::test]
            async fn an_ungated_member_does_not_relay_app_obs() {
                let p = pair(true, |_| {}).await;
                obs_on(&p.a, &fake_obs("us4").await).await;
                let (status, _, body) = send(&p.a_url, "GET", "/fleet/obs/us4/api/fleet", &[], None).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            }

            #[tokio::test]
            async fn namespace_logs_follow_the_deployment_and_keep_the_namespace_gate() {
                let gate = |f: &mut Fixture| {
                    f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                    f.state.gate_admin = true;
                    f.state.gate_view = true;
                };
                let p = pair_with(true, gate, gate).await;
                let mut web = spec("web", "us5");
                web.namespace = "team-a".into();
                p.b.registry.upsert(web.clone());
                p.a.registry.set_foreign_for_test(vec![web]);
                for (f, name) in [(&p.a, "us4"), (&p.b, "us5")] {
                    obs_on(f, &fake_obs(name).await).await;
                    let mut record = f.state.plugins.store().get("obs").unwrap();
                    record.config["every_host"] = json!(true);
                    f.state.plugins.store().put("obs", record).unwrap();
                    f.state.plugins.install("obs", "team-a", json!({}), None).await.unwrap();
                    f.state.plugins.install("obs", "team-b", json!({}), None).await.unwrap();
                }
                let (_, raw) = p.a.state.tokens.mint(crate::tokens::NewToken {
                    tunnel: false, fleet: true, name: "logs reader".into(),
                    admin: crate::tokens::AdminScope::View, namespace: Some("team-a".into()),
                    deployments: vec![], expires_in_secs: None,
                }, now_secs()).unwrap();
                p.b.state.tokens.replace_mirror("us4", p.a.state.tokens.fleet_export(now_secs())).unwrap();
                let bearer = format!("Bearer {raw}");
                let auth = [("authorization", bearer.as_str())];
                let path = "/namespaces/team-a/plugins/obs/api/deployments/web/logs?window=1h&limit=5";
                let (status, headers, body) = send(&p.a_url, "GET", path, &auth, None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&headers), Some("us5"));
                assert_eq!(body["member"], "us5");
                assert_eq!(body["path"], "/ns/team-a/api/deployments/web/logs");
                assert_eq!(body["query"], "window=1h&limit=5");
                assert_eq!(body["auth"], "Bearer obs-service-token");
                let (status, _, _) = send(&p.a_url, "GET", &path.replace("team-a", "team-b"), &auth, None).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                let (status, _, _) = send(&p.a_url, "GET", path, &[], None).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                // The ingress accepting a token is insufficient: its owner
                // must accept it too. Never substitute the peer credential.
                p.b.state.tokens.replace_mirror("us4", crate::tokens::FleetExport { tokens: vec![] }).unwrap();
                let (status, _, _) = send(&p.a_url, "GET", path, &auth, None).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
            }

            #[tokio::test]
            async fn namespace_logs_use_the_central_collector_even_when_the_guest_runs_elsewhere() {
                let gate = |f: &mut Fixture| {
                    f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                    f.state.gate_admin = true;
                    f.state.gate_view = true;
                };
                let p = pair_with(true, gate, gate).await;
                let mut local = spec("local-web", "us4");
                local.namespace = "team-a".into();
                p.a.registry.upsert(local.clone());
                p.b.registry.set_foreign_for_test(vec![local]);
                obs_on(&p.b, &fake_obs("us5").await).await;
                p.b.state.plugins.install("obs", "team-a", json!({}), None).await.unwrap();
                p.a.state.plugins.store().put("obs", p.b.state.plugins.store().get("obs").unwrap()).unwrap();
                let (_, raw) = p.a.state.tokens.mint(crate::tokens::NewToken {
                    tunnel: false, fleet: true, name: "central logs reader".into(),
                    admin: crate::tokens::AdminScope::View, namespace: Some("team-a".into()),
                    deployments: vec![], expires_in_secs: None,
                }, now_secs()).unwrap();
                p.b.state.tokens.replace_mirror("us4", p.a.state.tokens.fleet_export(now_secs())).unwrap();
                let bearer = format!("Bearer {raw}");
                let auth = [("authorization", bearer.as_str())];
                let path = "/namespaces/team-a/plugins/obs/api/deployments/local-web/logs?window=7d&limit=5";
                for base in [&p.a_url, &p.b_url] {
                    let (status, _, body) = send(base, "GET", path, &auth, None).await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                    assert_eq!(body["member"], "us5");
                    assert_eq!(body["path"], "/ns/team-a/api/deployments/local-web/logs");
                    assert_eq!(body["query"], "window=7d&limit=5");
                    assert_eq!(body["auth"], "Bearer obs-service-token");
                    let (status, _, _) = send(base, "GET", &path.replace("team-a", "team-b"), &auth, None).await;
                    assert_eq!(status, StatusCode::FORBIDDEN);
                    let (status, _, _) = send(base, "GET", path, &[], None).await;
                    assert_eq!(status, StatusCode::UNAUTHORIZED);
                }
                p.b.state.tokens.replace_mirror("us4", crate::tokens::FleetExport { tokens: vec![] }).unwrap();
                let (status, _, _) = send(&p.a_url, "GET", path, &auth, None).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
            }

            #[tokio::test]
            async fn forwarded_namespace_token_billing_uses_destination_owner() {
                let gate = |f: &mut Fixture| {
                    f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                    f.state.gate_admin = true;
                    f.state.gate_view = true;
                };
                let p = pair_with(true, gate, gate).await;
                let (_, raw) = p.a.state.tokens.mint(crate::tokens::NewToken {
                    tunnel: false, fleet: true, name: "namespace automation".into(),
                    admin: crate::tokens::AdminScope::Admin, namespace: Some("team-a".into()),
                    deployments: vec![], expires_in_secs: None,
                }, now_secs()).unwrap();
                p.b.state.tokens.replace_mirror("us4", p.a.state.tokens.fleet_export(now_secs())).unwrap();
                let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"));
                let (status, _, body) = send(&p.b_url, "PUT", "/namespaces/team-a/owner",
                    &[("authorization", &basic)], Some(json!({"owner_account": "acc-team-a"}))).await;
                assert_eq!(status, StatusCode::OK, "{body}");

                let auth = format!("Bearer {raw}");
                let mut proposed = serde_json::to_value(spec("billed", "us5")).unwrap();
                proposed.as_object_mut().unwrap().remove("namespace");
                proposed["account_id"] = json!("acc-other");
                proposed["user_id"] = json!("user-other");
                for method in ["POST", "PUT"] {
                    let path = if method == "POST" { "/deployments" } else { "/deployments/billed" };
                    let (status, h, body) = send(&p.a_url, method, path,
                        &[("authorization", &auth)], Some(proposed.clone())).await;
                    assert!(status.is_success(), "{status} {body}");
                    assert_eq!(served_by(&h), Some("us5"));
                    let (status, _, body) = send(&p.b_url, "GET", "/deployments/billed",
                        &[("authorization", &auth)], None).await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                    assert_eq!(body["spec"]["account_id"], "acc-team-a");
                    assert!(body["spec"]["user_id"].is_null());
                    // Model the normal deployment-directory refresh so PUT
                    // takes the existing deployment's forwarding path.
                    p.a.registry.set_foreign_for_test(vec![p.b.registry.get("billed").unwrap().spec.clone()]);
                }
            }

            #[tokio::test]
            async fn a_foreign_deployment_is_read_changed_scaled_and_removed_through_any_host() {
                let p = pair(true, |_| {}).await;
                let (status, h, body) = send(&p.a_url, "GET", "/deployments/web", &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert_eq!(body["spec"]["id"], "web");

                let (status, h, body) = send(&p.a_url, "PATCH", "/deployments/web/scaling", &[], Some(json!({"max_replicas": 7}))).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert_eq!(p.b.registry.get("web").unwrap().spec.scaling.max_replicas, 7, "applied by the home host");

                let mut changed = serde_json::to_value(spec("web", "us5")).unwrap();
                changed["scaling"]["max_replicas"] = json!(3);
                let (status, h, body) = send(&p.a_url, "PUT", "/deployments/web", &[], Some(changed)).await;
                assert!(status.is_success(), "{status} {body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert_eq!(p.b.registry.get("web").unwrap().spec.scaling.max_replicas, 3);

                // A VM-bound call is the home host's to answer, refusal included.
                let (_, h, _) = send(&p.a_url, "POST", "/deployments/web/exec", &[], Some(json!({"command": "true", "wake": false}))).await;
                assert_eq!(served_by(&h), Some("us5"));

                let (status, h, body) = send(&p.a_url, "DELETE", "/deployments/web", &[], None).await;
                assert!(status.is_success(), "{status} {body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert!(p.b.registry.get("web").is_none());

                // A deployment no host has is this host's 404, as ever.
                let (status, h, _) = send(&p.a_url, "GET", "/deployments/nowhere", &[], None).await;
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_eq!(served_by(&h), None);
                drop(p.a);
            }

            #[tokio::test]
            async fn the_home_host_re_authorizes_the_callers_own_credential() {
                let p = pair(true, |b| {
                    b.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                    b.state.gate_admin = true;
                }).await;
                let (_, narrow) = p.b.state.tokens.mint(crate::tokens::NewToken {
                    tunnel: false, fleet: false, name: "narrow".into(), admin: crate::tokens::AdminScope::Admin,
                    namespace: None, deployments: vec!["other".into()], expires_in_secs: None,
                }, now_secs()).unwrap();
                let bearer = format!("Bearer {narrow}");
                let (status, h, _) = send(&p.a_url, "GET", "/deployments/web", &[("authorization", &bearer)], None).await;
                assert_eq!(served_by(&h), Some("us5"));
                assert!(matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED), "{status}: a token without reach stays refused");
                let (status, _, _) = send(&p.a_url, "PATCH", "/deployments/web/scaling", &[("authorization", &bearer)], Some(json!({"max_replicas": 9}))).await;
                assert!(!status.is_success(), "{status}");
                assert_ne!(p.b.registry.get("web").unwrap().spec.scaling.max_replicas, 9);
                let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"));
                let (status, h, body) = send(&p.a_url, "GET", "/deployments/web", &[("authorization", &basic)], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
            }

            #[tokio::test]
            async fn a_forwarded_call_is_never_forwarded_again_and_a_forged_hop_is_refused() {
                let p = pair(true, |_| {}).await;
                let (status, _, body) = send(&p.a_url, "GET", "/deployments/web", &[(HOP, "us5"), (TOKEN, PEER_TOKEN)], None).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
                assert_eq!(body["code"], "fleet_hop_loop");
                let (status, _, _) = send(&p.a_url, "GET", "/deployments/web", &[(HOP, "us5"), (TOKEN, "wrong")], None).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                let (status, _, _) = send(&p.a_url, "GET", "/deployments", &[(HOP, "us5")], None).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "a hop header without the token");
                // A hop answers locally only: no fan-out.
                let (status, h, body) = send(&p.b_url, "GET", "/deployments", &[(HOP, "us4"), (TOKEN, PEER_TOKEN)], None).await;
                assert_eq!(status, StatusCode::OK);
                assert!(h.get(PARTIAL).is_none());
                assert!(body.as_array().unwrap().iter().all(|d| d.get("host").is_none()), "{body}");
            }

            #[tokio::test]
            async fn an_unreachable_home_host_is_a_clear_503() {
                let p = pair(false, |_| {}).await;
                let (status, _, body) = send(&p.a_url, "GET", "/deployments/web", &[], None).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(body["code"], "fleet_home_unreachable");
                assert!(body["error"].as_str().unwrap().contains("home host us5 unreachable"), "{body}");
            }

            #[tokio::test]
            async fn listings_merge_every_member_and_name_the_missing_ones() {
                let p = pair(true, |_| {}).await;
                let (status, h, body) = send(&p.a_url, "GET", "/deployments", &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                let list = body.as_array().unwrap();
                let web = list.iter().find(|d| d["spec"]["id"] == "web").expect("us5's deployment listed on us4");
                assert_eq!(web["host"], "us5");
                let obsolete = list.iter().find(|d| d["spec"]["id"] == "obsolete").unwrap();
                assert_eq!(obsolete["host"], "us4");
                assert_eq!(h.get(PARTIAL).unwrap(), "1");
                assert!(h.get(UNREACHABLE).unwrap().to_str().unwrap().contains("us6"));

                let (status, _, body) = send(&p.a_url, "GET", "/metrics?summary=true", &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["partial"], true);
                assert_eq!(body["hosts_unreachable"][0], "us6");
                let hosts: Vec<&str> = body["members"].as_array().unwrap().iter().map(|m| m["host"].as_str().unwrap()).collect();
                assert_eq!(hosts, ["us4", "us5"]);
                let ids: Vec<(&str, &str)> = body["deployments"].as_array().unwrap().iter()
                    .map(|d| (d["id"].as_str().unwrap(), d["host"].as_str().unwrap())).collect();
                assert!(ids.contains(&("web", "us5")), "{ids:?}");
            }

            #[tokio::test]
            async fn a_new_pool_is_placed_on_a_capable_host_with_room_and_an_incapable_home_is_refused() {
                let p = pair(true, |_| {}).await;
                let new = json!({"id": "placed", "routes": [], "vm": {"driver": "firecracker", "port": 8080},
                    "scaling": {"min_replicas": 0, "warm_pool": 0}});
                let (status, h, body) = send(&p.a_url, "POST", "/deployments", &[], Some(new)).await;
                assert!(status.is_success(), "{status} {body}");
                assert_eq!(served_by(&h), Some("us5"), "us5 is the only capable host with free memory");
                let placed = p.b.registry.get("placed").expect("registered on us5");
                assert_eq!(placed.spec.placement.as_ref().and_then(|p| p.home.as_deref()), Some("us5"));
                assert!(p.a.registry.get("placed").is_none());
                // The client's next call (its build, say) reaches the new home
                // at once, without waiting for us4's fleet feed to hear of it.
                let (status, h, body) =
                    send(&p.a_url, "GET", "/deployments/placed", &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(
                    served_by(&h),
                    Some("us5"),
                    "us4 answered for a deployment it just placed on us5"
                );

                let pinned = json!({"id": "pinned", "routes": [], "vm": {"driver": "kvm", "port": 8080},
                    "placement": {"mode": "pinned", "home": "us4"}});
                let (status, _, body) = send(&p.a_url, "POST", "/deployments", &[], Some(pinned)).await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert_eq!(body["code"], "driver_unsupported");

                let spread = json!({"id": "everywhere", "routes": [], "vm": {"driver": "kvm", "port": 8080},
                    "placement": {"mode": "spread"}});
                let (status, _, body) = send(&p.a_url, "POST", "/deployments", &[], Some(spread)).await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert!(body["error"].as_str().unwrap().contains("us4"), "{body}");

                // An explicit capable home elsewhere is registered there.
                let there = json!({"id": "there", "routes": [], "vm": {"driver": "kvm", "port": 8080},
                    "scaling": {"min_replicas": 0, "warm_pool": 0},
                    "placement": {"mode": "pinned", "home": "us5"}});
                let (status, h, body) = send(&p.a_url, "POST", "/deployments", &[], Some(there)).await;
                assert!(status.is_success(), "{status} {body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert!(p.b.registry.get("there").is_some());
            }

            #[tokio::test]
            async fn plugin_surfaces_minted_ids_and_named_vms_go_to_their_host() {
                let p = pair(true, |_| {}).await;
                let record = crate::plugins::PluginRecord { enabled: true, home: Some("us5".into()), ..Default::default() };
                for f in [&p.a, &p.b] {
                    f.state.plugins.store().put("obs", record.clone()).unwrap();
                }
                let (status, h, body) = send(&p.a_url, "GET", "/api/plugins/obs", &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
                // Not forwarded: us5's own copy answers plainly.
                let (_, h, _) = send(&p.b_url, "GET", "/api/plugins/obs", &[], None).await;
                assert_eq!(served_by(&h), None);

                for path in ["/jobs/us5~job-0001", "/transfers/us5~token", "/deployments/obsolete/operations/us5~op_1"] {
                    let (_, h, _) = send(&p.a_url, "GET", path, &[], None).await;
                    assert_eq!(served_by(&h), Some("us5"), "{path}");
                }
                // Old, unscoped ids are this host's.
                let (_, h, _) = send(&p.a_url, "GET", "/jobs/job-0001", &[], None).await;
                assert_eq!(served_by(&h), None);
            }

            /// A namespace's alerting configuration is saved from whichever
            /// fleet host the console or a client reached: the install, its
            /// refusal and the page's reads all go to the plugin's home, which
            /// is the only host that validates, records and evaluates it.
            #[tokio::test]
            async fn a_namespace_plugin_install_saved_on_any_host_lands_on_its_home() {
                let p = pair(true, |_| {}).await;
                let record = crate::plugins::PluginRecord {
                    enabled: true, config: json!({}), home: Some("us5".into()), ..Default::default()
                };
                for f in [&p.a, &p.b] {
                    f.state.plugins.store().put("alerting", record.clone()).unwrap();
                }
                let install = "/namespaces/team-a/plugins/alerting";
                let config = json!({"config": {"rules": [
                    {"id": "down", "deployment": "*", "condition": {"type": "no_healthy_replicas"}}
                ]}});
                let (status, h, body) = send(&p.a_url, "PUT", install, &[], Some(config)).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"), "a save on us4 must reach the plugin's home");
                let saved = p.b.state.plugins.store().get("alerting").unwrap();
                assert_eq!(saved.installs["team-a"].config["rules"][0]["id"], "down", "us5 did not record it");

                let (status, h, body) = send(&p.a_url, "GET", &format!("{install}/api/status"), &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert_eq!(body["rules"].as_array().map(Vec::len), Some(1), "us5 is not evaluating the saved rule: {body}");

                let bad = json!({"config": {"rules": [{"id": "down", "deployment": "*",
                    "condition": {"type": "no_healthy_replicas"}, "receivers": ["nowhere"]}]}});
                let (status, h, body) = send(&p.a_url, "PUT", install, &[], Some(bad)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert!(body["error"].as_str().is_some_and(|e| e.contains("nowhere")), "the reason is lost over the hop: {body}");

                let (status, h, body) = send(&p.a_url, "DELETE", install, &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));
                assert!(!p.b.state.plugins.store().get("alerting").unwrap().installs.contains_key("team-a"));
            }

            #[tokio::test]
            async fn a_spread_deployments_vm_is_acted_on_where_it_runs_and_its_status_merges() {
                let p = pair(true, |_| {}).await;
                // us5 published sb-b among its VMs: the call goes there.
                let (_, h, _) = send(&p.a_url, "DELETE", "/deployments/s/vms/sb-b", &[], None).await;
                assert_eq!(served_by(&h), Some("us5"));
                let (_, h, _) = send(&p.a_url, "POST", "/deployments/s/exec", &[], Some(json!({"command": "true", "sandbox_id": "sb-b", "wake": false}))).await;
                assert_eq!(served_by(&h), Some("us5"), "a VM named in the body");
                let (_, h, _) = send(&p.a_url, "GET", "/deployments/s/files?path=/x&sandbox_id=sb-b", &[], None).await;
                assert_eq!(served_by(&h), Some("us5"), "a VM named in the query");
                // Without a named VM it is this host's own pool.
                let (_, h, _) = send(&p.a_url, "POST", "/deployments/s/exec", &[], Some(json!({"command": "true", "wake": false}))).await;
                assert_eq!(served_by(&h), None);
                let (status, h, body) = send(&p.a_url, "GET", "/deployments/s", &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["hosts"], json!(["us4", "us5"]));
                let etag = h.get(header::ETAG.as_str()).and_then(|v| v.to_str().ok()).unwrap_or_default();
                assert!(etag.starts_with("\"fleet-"), "the merged body's own validator, not this host's: {etag}");
            }

            /// With a gate on, nothing leaves a host for a caller with no
            /// credential: no fan-out, no forward, no body sent on. A caller
            /// with one is forwarded as before, and a transfer URL — whose path
            /// is its credential — still goes to the host that minted it.
            #[tokio::test]
            async fn an_anonymous_call_never_leaves_a_gated_host() {
                let gate = |f: &mut Fixture| {
                    f.state.auth = Some(Arc::new(DashboardAuth::new("operator", "password")));
                    f.state.gate_admin = true;
                    f.state.gate_view = true;
                };
                let p = pair_with(true, gate, gate).await;
                for (method, path) in [("GET", "/deployments"), ("GET", "/metrics"), ("GET", "/deployments/web"), ("DELETE", "/deployments/web")] {
                    let (status, h, _) = send(&p.a_url, method, path, &[], None).await;
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
                    assert_eq!(served_by(&h), None, "{method} {path} reached a peer");
                    assert!(h.get(PARTIAL).is_none(), "{method} {path} fanned out");
                }
                let new = json!({"id": "sneaky", "routes": [], "vm": {"driver": "firecracker", "port": 8080}});
                let (status, _, _) = send(&p.a_url, "POST", "/deployments", &[], Some(new)).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert!(p.b.registry.get("sneaky").is_none() && p.a.registry.get("sneaky").is_none());
                assert!(p.b.registry.get("web").is_some(), "the anonymous DELETE never arrived");

                let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("operator:password"));
                let (status, h, body) = send(&p.a_url, "GET", "/deployments/web", &[("authorization", &basic)], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(served_by(&h), Some("us5"));

                let (_, h, _) = send(&p.a_url, "GET", "/transfers/us5~token", &[], None).await;
                assert_eq!(served_by(&h), Some("us5"), "a transfer URL carries its own credential");
            }

            /// A spread deployment on named hosts is asked of those hosts only
            /// (us6 holds it as foreign and is never asked), so a complete
            /// answer is not marked partial — and only a complete answer can be
            /// "not modified", by its own merged ETag.
            #[tokio::test]
            async fn a_spread_on_named_hosts_merges_completely_and_answers_not_modified() {
                let p = pair(true, |_| {}).await;
                for f in [&p.a, &p.b] {
                    let mut t = serde_json::to_value(spec("t", "x")).unwrap();
                    t["placement"] = json!({"mode": "spread", "hosts": ["us4", "us5"]});
                    f.registry.upsert(serde_json::from_value(t).unwrap());
                }
                let (status, h, body) = send(&p.a_url, "GET", "/deployments/t", &[], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert!(h.get(PARTIAL).is_none(), "{:?}", h.get(UNREACHABLE));
                assert_eq!(body["hosts"], json!(["us4", "us5"]));
                let etag = h.get(header::ETAG.as_str()).unwrap().to_str().unwrap().to_string();

                let (status, _, _) = send(&p.a_url, "GET", "/deployments/t", &[("if-none-match", &etag)], None).await;
                assert_eq!(status, StatusCode::NOT_MODIFIED);
                let (status, _, body) = send(&p.a_url, "GET", "/deployments/t", &[("if-none-match", "\"stale\"")], None).await;
                assert_eq!(status, StatusCode::OK, "{body}");

                // With us6 in the spread and unreachable, never "not modified".
                let (_, h, _) = send(&p.a_url, "GET", "/deployments/s", &[], None).await;
                let partial_etag = h.get(header::ETAG.as_str()).unwrap().to_str().unwrap().to_string();
                assert_eq!(h.get(PARTIAL).unwrap(), "1");
                let (status, _, _) = send(&p.a_url, "GET", "/deployments/s", &[("if-none-match", &partial_etag)], None).await;
                assert_eq!(status, StatusCode::OK);
            }

            /// A WebSocket (the shell) is forwarded as an upgrade, byte for byte.
            #[tokio::test]
            async fn a_websocket_is_forwarded_to_the_home_host() {
                use axum::extract::ws::{Message, WebSocketUpgrade};
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let peer = Router::new().route("/deployments/web/shell", get(|headers: axum::http::HeaderMap, ws: WebSocketUpgrade| async move {
                    assert_eq!(headers.get(HOP).unwrap(), "us4");
                    assert_eq!(headers.get(TOKEN).unwrap(), PEER_TOKEN);
                    ws.on_upgrade(|mut socket| async move {
                        while let Some(Ok(Message::Text(t))) = socket.recv().await {
                            let _ = socket.send(Message::Text(format!("echo:{t}"))).await;
                        }
                    })
                }));
                let lp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let peer_url = format!("http://{}", lp.local_addr().unwrap());
                tokio::spawn(async move { axum::serve(lp, peer).await.unwrap() });

                let mut a = fixture(true).await;
                a.registry.set_foreign_for_test(vec![spec("web", "us5")]);
                let pg = crate::fleet_pg::PgStore::open_in("postgres://u@127.0.0.1:9/x", "us4", std::time::Duration::from_secs(1), "fleet").unwrap();
                let fleet = crate::fleet_sync::Fleet::new(pg, "/nonexistent/m.json", vec![0; 32]);
                fleet.set_members(vec![row("us4", 0.0, None), row("us5", 0.0, None)]);
                let hop = Arc::new(FleetHop::new("us4", fleet.clone(), true));
                hop.set_token(Some(PEER_TOKEN.into()));
                a.state.fleet_admin = Some(Arc::new(FleetAdmin::new("us4", hop, fleet, a.registry.clone(), a.state.plugins.clone(), "127.0.0.1:9090")
                    .direct([("us5".to_string(), peer_url)].into())));
                let la = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let a_addr = la.local_addr().unwrap();
                let state = a.state.clone();
                tokio::spawn(async move { axum::serve(la, router(state).into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap() });

                let mut s = tokio::net::TcpStream::connect(a_addr).await.unwrap();
                s.write_all(b"GET /deployments/web/shell HTTP/1.1\r\nHost: us.heyo.work\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1];
                    s.read_exact(&mut b).await.unwrap();
                    head.push(b[0]);
                }
                let head = String::from_utf8(head).unwrap();
                assert!(head.starts_with("HTTP/1.1 101"), "{head}");
                assert!(head.to_ascii_lowercase().contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="), "{head}");
                // A masked text frame, as a client sends.
                let mask = [1u8, 2, 3, 4];
                let payload: Vec<u8> = b"hi".iter().enumerate().map(|(i, b)| b ^ mask[i % 4]).collect();
                let mut frame = vec![0x81, 0x80 | payload.len() as u8];
                frame.extend_from_slice(&mask);
                frame.extend_from_slice(&payload);
                s.write_all(&frame).await.unwrap();
                let mut hdr = [0u8; 2];
                s.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], 0x81);
                let mut text = vec![0u8; (hdr[1] & 0x7f) as usize];
                s.read_exact(&mut text).await.unwrap();
                assert_eq!(text, b"echo:hi");
            }
        }
    }

    mod upstream_drains {
        use super::*;

        fn deployment() -> Arc<crate::deployment::Deployment> {
            let spec = serde_json::from_str(
                r#"{
                    "id": "stage",
                    "routes": [{"host": "stage.example.com"}],
                    "upstreams": ["eu1.example:443", "us1.example:443"]
                }"#,
            )
            .expect("the static deployment fixture parses");
            Arc::new(crate::deployment::Deployment::new(spec))
        }

        #[test]
        fn draining_requires_another_healthy_accepting_upstream() {
            let deployment = deployment();
            let us1 = deployment.backends()[1].clone();
            assert!(has_healthy_alternative(&deployment, "eu1.example:443"));

            us1.set_healthy(false);
            assert!(
                !has_healthy_alternative(&deployment, "eu1.example:443"),
                "an unhealthy destination is not a safe alternative",
            );

            us1.set_healthy(true);
            us1.set_draining(true);
            assert!(
                !has_healthy_alternative(&deployment, "eu1.example:443"),
                "a destination already under operator drain is not an alternative",
            );
        }

        #[test]
        fn drain_reasons_are_trimmed_and_bounded() {
            assert_eq!(
                normalized_drain_reason(Some("  maintenance  ".into())).unwrap(),
                Some("maintenance".into()),
            );
            assert_eq!(normalized_drain_reason(Some("  ".into())).unwrap(), None);
            assert!(
                normalized_drain_reason(Some("x".repeat(MAX_DRAIN_REASON_LEN + 1))).is_err()
            );
        }

        #[test]
        fn a_persistence_failure_leaves_the_upstream_cordoned() {
            let blocked_parent = std::env::temp_dir().join(format!(
                "app-lb-drain-failure-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            ));
            std::fs::write(&blocked_parent, b"not a directory").unwrap();
            let registry = Registry::new(blocked_parent.join("drain-state.json"));
            let deployment = registry.upsert((*deployment()).spec.clone());

            let result = apply_upstream_drain(
                &registry,
                &deployment,
                "stage",
                "eu1.example:443",
                true,
                Some("maintenance".into()),
            );

            assert!(result.is_err(), "the fixture must fail before durability is confirmed");
            assert!(
                deployment.backends()[0].is_draining(),
                "a storage error must fail closed rather than reopen traffic",
            );
            assert_eq!(
                deployment
                    .upstream_drain("eu1.example:443")
                    .and_then(|drain| drain.reason),
                Some("maintenance".into()),
            );
            std::fs::remove_file(blocked_parent).unwrap();
        }
    }

    /// Both auth schemes must survive into the response as *separate*
    /// `WWW-Authenticate` lines. This has now broken twice, silently, in
    /// opposite directions: comma-joining them suppressed Chrome's Basic
    /// prompt, and the fix's plain tuple-array *inserted* the second line over
    /// the first, so the response advertised only `Bearer` — no Basic
    /// challenge, no prompt in any browser without cached credentials.
    #[test]
    fn a_401_advertises_basic_and_bearer_on_separate_lines() {
        let response = unauthorized();
        let challenges: Vec<&str> = response
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .map(|v| v.to_str().expect("ascii header"))
            .collect();
        assert_eq!(challenges.len(), 2, "both schemes must be present: {challenges:?}");
        assert!(
            challenges[0].starts_with("Basic "),
            "Basic first, so a browser tries it before the Bearer it cannot do: {challenges:?}",
        );
        assert!(
            !challenges[0].contains("Bearer"),
            "one scheme per line — no comma-joined challenge: {challenges:?}",
        );
        assert_eq!(challenges[1], "Bearer");
    }

    /// The two routing decisions behind the security console, both of which are
    /// silent when wrong: one produces a 403 for a caller who should see the
    /// page, the other hands a scoped token a fleet-wide control.
    #[test]
    fn the_console_narrows_itself_and_the_rule_api_does_not() {
        for view in ["/", "/metrics", "/dashboard", "/security", "/siem", "/ingress", "/network"] {
            assert!(narrows_itself(view), "{view} must narrow for a scoped token");
        }
        // A deployment-scoped token has no business arming a fleet-wide block,
        // so these must fall through to the "does not cover the fleet" refusal.
        for mutating in ["/security/rules", "/security/rules/:id"] {
            assert!(!narrows_itself(mutating), "{mutating} must not narrow");
        }
    }

    /// `exec` and `shell` against a deployment whose VMs boot but never pass
    /// their health check — the case they are needed for, and the one the pool
    /// cannot serve, because such a VM is never promoted out of `pending`.
    mod booting_targets {
        use super::*;
        use crate::deployment::{Deployment, PendingVm};
        use heyo_sdk::SandboxStatus;

        fn deployment() -> std::sync::Arc<Deployment> {
            let spec = serde_json::from_str(
                r#"{"id":"demo","routes":[],"vm":{"driver":"firecracker","port":8080}}"#,
            )
            .expect("the fixture spec parses");
            std::sync::Arc::new(Deployment::new(spec))
        }

        fn pending(id: &str, created_at: u64, status: Option<SandboxStatus>) -> PendingVm {
            PendingVm {
                sandbox_id: id.into(),
                created_at,
                status,
                ..PendingVm::new(id.into())
            }
        }

        #[test]
        fn nothing_pending_offers_nothing() {
            assert_eq!(booting_vm(&deployment()), None);
        }

        /// A VM the daemon has not started has no guest to talk to. Offering it
        /// would trade a fast 503 for a slow one at the daemon.
        #[test]
        fn a_vm_the_daemon_has_not_started_is_not_a_target() {
            let d = deployment();
            d.set_pending(vec![
                pending("sb-1", 100, None),
                pending("sb-2", 200, Some(SandboxStatus::Provisioning)),
            ]);
            assert_eq!(booting_vm(&d), None);
        }

        #[test]
        fn a_running_vm_that_never_passed_its_health_check_is() {
            let d = deployment();
            d.set_pending(vec![
                pending("sb-1", 100, Some(SandboxStatus::Provisioning)),
                pending("sb-2", 200, Some(SandboxStatus::Running)),
            ]);
            assert_eq!(booting_vm(&d).as_deref(), Some("sb-2"));
        }

        /// Oldest first, so a pool of stalled boots sends every `exec` to the
        /// same guest — the one whose logs cover the most — instead of
        /// scattering them across VMs that are each about to be killed.
        #[test]
        fn the_oldest_running_one_wins() {
            let d = deployment();
            d.set_pending(vec![
                pending("sb-new", 300, Some(SandboxStatus::Running)),
                pending("sb-old", 100, Some(SandboxStatus::Running)),
                pending("sb-mid", 200, Some(SandboxStatus::Running)),
            ]);
            assert_eq!(booting_vm(&d).as_deref(), Some("sb-old"));
        }

        fn status_of(r: Result<VmTarget, Response>) -> Result<String, StatusCode> {
            match r {
                Ok(t) => Ok(t.sandbox_id().to_string()),
                Err(resp) => Err(resp.status()),
            }
        }

        /// A named VM is that VM or an error — never a sibling, never a wake.
        /// The one thing a caller naming a sandbox does not want is to end up
        /// somewhere else without being told.
        #[test]
        fn a_named_vm_is_that_vm_or_nothing() {
            let d = deployment();
            d.set_pending(vec![
                pending("sb-boot", 100, Some(SandboxStatus::Running)),
                pending("sb-cold", 200, Some(SandboxStatus::Provisioning)),
                pending("sb-unknown", 300, None),
            ]);
            assert_eq!(status_of(hold_this_vm(&d, "demo", "sb-boot")), Ok("sb-boot".into()));
            assert_eq!(status_of(hold_this_vm(&d, "demo", "sb-cold")), Err(StatusCode::CONFLICT));
            assert_eq!(status_of(hold_this_vm(&d, "demo", "sb-unknown")), Err(StatusCode::CONFLICT));
            assert_eq!(status_of(hold_this_vm(&d, "demo", "sb-nope")), Err(StatusCode::NOT_FOUND));
        }

        /// Regression: a command in a booting VM held nothing, so it was no
        /// demand, and a scale-to-zero pool could drain the VM under it once
        /// it was promoted.
        #[test]
        fn a_command_in_a_booting_vm_is_demand_until_it_ends() {
            let d = deployment();
            d.set_pending(vec![pending("sb-boot", 100, Some(SandboxStatus::Running))]);
            let Ok(held) = hold_this_vm(&d, "demo", "sb-boot") else {
                panic!("a booting VM is a target");
            };
            assert_eq!(d.demand(), 1);

            // Promoted while the command runs: ending the command releases the
            // demand and leaves the promoted VM freshly active.
            let b = std::sync::Arc::new(crate::deployment::VmBackend::new(
                "sb-boot".into(),
                "127.0.0.1:1".parse().unwrap(),
            ));
            d.set_pending(vec![]);
            d.set_backends(vec![b.clone()]);
            drop(held);
            assert_eq!(d.demand(), 0);
            assert!(crate::deployment::now_secs() - b.last_active() <= 1);
        }
    }

    #[test]
    fn a_guard_rejection_maps_onto_a_status_a_client_can_act_on() {
        use crate::guard::GuardError as E;
        let status = |e: E| guard_error(e).status();
        assert_eq!(status(E::EmptyMatch), StatusCode::BAD_REQUEST);
        assert_eq!(status(E::BadClient("x".into())), StatusCode::BAD_REQUEST);
        assert_eq!(status(E::TooLong("match.host")), StatusCode::BAD_REQUEST);
        // The cap is about the server's state, not the request: deleting a rule
        // and retrying the identical body is the correct next move.
        assert_eq!(status(E::Full), StatusCode::CONFLICT);
        assert_eq!(status(E::NoRule("x".into())), StatusCode::NOT_FOUND);
    }

    /// The landing page at `/`. Rendering is a pure function of the collected
    /// entries, so all of this runs without a listener or a registry.
    mod directory {
        use super::*;

        fn entry(id: &str, url: &str, state: EntryState) -> DirectoryEntry {
            DirectoryEntry {
                url: url.into(),
                deployment: id.into(),
                kind: "vm",
                state,
                detail: "2 VMs ready".into(),
                gated: false,
            }
        }

        /// Following a gated card can bounce through Google, so the card says so
        /// first. With `auth.cookie_domain` set across the fleet that bounce
        /// happens once rather than once per card — see `AuthGate::cookie_domain`.
        #[test]
        fn a_gated_destination_is_labelled_before_it_is_clicked() {
            let open = entry("api", "https://api.example.com", EntryState::Ready);
            let gated = DirectoryEntry {
                gated: true,
                ..entry("private", "https://private.example.com", EntryState::Ready)
            };
            let html = render_directory_cards(&[open, gated], &[]);
            assert_eq!(html.matches("tag gated").count(), 1, "{html}");
            assert!(html.contains(">sign-in<"), "{html}");
        }

        #[test]
        fn a_card_links_to_the_data_plane_url() {
            let html = render_directory_cards(
                &[entry("demo", "https://demo.example.com", EntryState::Ready)],
                &[],
            );
            assert!(html.contains(r#"href="https://demo.example.com""#));
            assert!(html.contains(">demo<"));
            assert!(html.contains("dot ready"));
        }

        /// A deployment with several hostnames offers several destinations, and
        /// this page exists to be clicked — so each gets its own card.
        #[test]
        fn every_url_gets_its_own_card() {
            let html = render_directory_cards(
                &[
                    entry("demo", "https://a.example.com", EntryState::Ready),
                    entry("demo", "https://b.example.com", EntryState::Ready),
                ],
                &[],
            );
            assert_eq!(html.matches("class=\"card\"").count(), 2);
        }

        /// Silently omitting them would make "why isn't my deployment listed?"
        /// unanswerable from the page.
        #[test]
        fn a_deployment_with_no_linkable_host_is_explained_not_dropped() {
            let html = render_directory_cards(
                &[entry("demo", "https://demo.example.com", EntryState::Ready)],
                &["internal-only".into()],
            );
            assert!(html.contains("internal-only"));
            assert!(html.contains("host_suffix"));
        }

        #[test]
        fn an_empty_fleet_says_how_to_fill_it() {
            let html = render_directory_cards(&[], &[]);
            assert!(html.contains("Nothing is registered yet"));
            assert!(html.contains("POST /deployments"));
        }

        /// Everything on this page arrives through the admin API's JSON, which
        /// is close enough to untrusted that escaping is not optional.
        #[test]
        fn operator_supplied_text_is_escaped() {
            let html = render_directory_cards(
                &[entry(
                    "<script>alert(1)</script>",
                    "https://x/\"><img src=x onerror=alert(1)>",
                    EntryState::Ready,
                )],
                &["<b>bad</b>".into()],
            );
            assert!(!html.contains("<script>alert"), "id must be escaped");
            assert!(!html.contains("<img src=x"), "url must be escaped");
            assert!(!html.contains("<b>bad"), "the note must be escaped too");
            assert!(html.contains("&lt;script&gt;"));
        }

        #[test]
        fn the_lede_counts_urls_deployments_and_outages() {
            let entries = vec![
                entry("a", "https://a1", EntryState::Ready),
                entry("a", "https://a2", EntryState::Ready),
                entry("b", "https://b1", EntryState::Down),
            ];
            let lede = directory_lede(&entries);
            assert!(lede.contains("3 URLs"), "{lede}");
            assert!(lede.contains("2 deployments"), "{lede}");
            assert!(lede.contains("1 with nothing healthy behind it"), "{lede}");
        }

        /// A deployment that contributes no URL must not be counted in "across
        /// N deployments" — it has its own line under the cards.
        #[test]
        fn the_lede_counts_only_deployments_that_contributed_a_url() {
            // The unlinkable one is reported under the cards, not counted here.
            let lede = directory_lede(&[entry("a", "https://a1", EntryState::Ready)]);
            assert!(lede.contains("1 URL across 1 deployment."), "{lede}");
        }

        #[test]
        fn the_lede_stays_grammatical_in_the_singular() {
            let lede = directory_lede(&[entry("a", "https://a1", EntryState::Ready)]);
            assert!(lede.contains("1 URL across 1 deployment."), "{lede}");
        }

        /// Scale-to-zero is the configured state, not a fault. Calling it "down"
        /// would send somebody debugging a system that is working as asked.
        #[test]
        fn an_idle_scale_to_zero_deployment_is_not_reported_as_down() {
            let html = render_directory_cards(
                &[DirectoryEntry {
                    detail: "idle — starts on first request".into(),
                    ..entry("demo", "https://demo", EntryState::Starting)
                }],
                &[],
            );
            assert!(html.contains("dot starting"));
            assert!(!html.contains("dot down"));
        }

        /// The shell must have no placeholder left in it after rendering, or the
        /// page ships literal `{{CARDS}}` to a browser.
        #[test]
        fn the_template_has_exactly_the_placeholders_the_handler_fills() {
            assert!(DIRECTORY_HTML.contains("{{APP_NAME}}"));
            assert!(DIRECTORY_HTML.contains("{{LEDE}}"));
            assert!(DIRECTORY_HTML.contains("{{CARDS}}"));
            let rendered = DIRECTORY_HTML
                .replace("{{APP_NAME}}", "app-lb")
                .replace("{{HTML_ATTRS}}", r#"data-theme="dark""#)
                .replace("{{WHO}}", "")
                .replace("{{LEDE}}", &directory_lede(&[]))
                .replace("{{CARDS}}", &render_directory_cards(&[], &[]));
            assert!(!rendered.contains("{{"), "an unfilled placeholder would ship to a browser");
        }

        /// Every page carries the two the shell fills per request, and nothing
        /// survives rendering.
        ///
        /// `{{HTML_ATTRS}}` is the load-bearing one: it is how the theme reaches
        /// the `<html>` tag in the first byte. A page that lost it would render
        /// dark for somebody who chose light and only correct itself when the
        /// script ran — the flash this design exists to avoid.
        fn test_topbar() -> String {
            crate::topbar::render(&crate::topbar::Bar {
                app_name: "app-lb",
                page: crate::topbar::Page::Dashboard,
                namespace: None,
                fleet: true,
                namespace_plugins: false,
                who: "ops@example.com",
                status_html: "",
                tray_html: "",
                session_html: "",
            })
        }

        #[test]
        fn every_page_carries_the_per_request_placeholders() {
            for (name, page) in [
                ("dashboard", DASHBOARD_HTML),
                ("directory", DIRECTORY_HTML),
                ("siem", SIEM_HTML),
                ("disks", DISKS_HTML),
                ("network", NETWORK_HTML),
                ("namespace plugins", NAMESPACE_PLUGINS_HTML),
                ("plugin frame", PLUGIN_FRAME_HTML),
            ] {
                assert!(page.contains("{{HTML_ATTRS}}"), "{name} lost the theme attributes");
                // The identity is in the shared bar where a page has one.
                assert!(page.contains("{{WHO}}") || page.contains("{{TOPBAR}}"), "{name} lost the identity slot");
                let rendered = page
                    .replace("{{TOPBAR}}", &test_topbar())
                    .replace("{{APP_NAME}}", "app-lb")
                    .replace("{{HTML_ATTRS}}", r#"data-theme="light""#)
                    .replace("{{WHO}}", "ops@example.com")
                    .replace("{{SESSION_ACTION}}", "")
                    .replace("{{HOME_URL}}", "")
                    .replace("{{LEDE}}", "")
                    .replace("{{CARDS}}", "")
                    // The dashboard's view facts, filled by its own handler.
                    .replace("{{MULTI_SERVER}}", "false")
                    .replace("{{CONFINED}}", "false")
                    .replace("{{SCOPE_NAMESPACE}}", "")
                    // The plugin console's, filled by its handlers.
                    .replace("{{NAMESPACE}}", "team-a")
                    .replace("{{PLUGIN_ID}}", "obs")
                    .replace("{{PLUGIN_NAME}}", "Observability");
                assert!(!rendered.contains("{{"), "{name} left a placeholder unfilled");
            }
        }

        /// The five pages share one stylesheet, one script and one toggle, all
        /// served by this binary. A page that grew its own palette would drift
        /// from the other four apps the moment either changed.
        #[test]
        fn every_page_uses_the_shared_ui_and_declares_no_palette_of_its_own() {
            for (name, page) in [
                ("dashboard", DASHBOARD_HTML),
                ("directory", DIRECTORY_HTML),
                ("siem", SIEM_HTML),
                ("disks", DISKS_HTML),
                ("network", NETWORK_HTML),
                ("namespace plugins", NAMESPACE_PLUGINS_HTML),
                ("plugin frame", PLUGIN_FRAME_HTML),
            ] {
                let page = &page.replace("{{TOPBAR}}", &test_topbar());
                assert!(page.contains(r#"href="/__ui/heyo.css""#), "{name} does not load the shared sheet");
                assert!(page.contains(r#"src="/__ui/theme.js""#), "{name} does not load the shared toggle");
                assert!(page.contains("data-theme-toggle"), "{name} has no theme control");
                // The theme is a cookie now: localStorage is per-origin, so a
                // choice made here would not survive a hop to ci or app-obs.
                assert!(!page.contains("localStorage.setItem"), "{name} still persists a theme locally");
                assert!(!page.contains("prefers-color-scheme"), "{name} redeclares a palette");
                assert!(!page.contains("src=\"http"), "{name} loads an external asset");
            }
        }
    }

    /// The disk console. Unlike the directory it is client-rendered, so the
    /// only server-side contract is the display name and the route it polls.
    mod disk_console {
        use super::*;

        #[test]
        fn the_page_has_only_the_placeholders_the_handler_fills() {
            assert!(DISKS_HTML.contains("{{APP_NAME}}"));
            // `{{APP_NAME}}` is filled once at startup; the other two are filled
            // per request, because the theme and the signed-in name belong to
            // the caller rather than to the process.
            let rendered = DISKS_HTML
                .replace("{{APP_NAME}}", "app-lb")
                .replace("{{HTML_ATTRS}}", r#"data-theme="dark""#)
                .replace("{{WHO}}", "");
            assert!(
                !rendered.contains("{{"),
                "an unfilled placeholder would ship to a browser",
            );
        }

        /// The page hard-codes the routes it calls, so a rename here has to
        /// break a test rather than a browser.
        #[test]
        fn the_page_calls_the_routes_the_router_registers() {
            for route in [
                "\"GET\", \"/disks\"",
                "\"PATCH\", \"/disks/\"",
                "/archive`",
                "\"POST\", \"/disks/sweep\"",
                "\"POST\", \"/disks/purge-orphans\"",
                "\"DELETE\", \"/disks/\"",
            ] {
                assert!(DISKS_HTML.contains(route), "page never calls {route}");
            }
        }

        /// Sandbox ids, paths and daemon error strings all reach this markup.
        #[test]
        fn the_page_escapes_what_it_interpolates() {
            assert!(DISKS_HTML.contains("function esc(v)"));
            assert!(DISKS_HTML.contains("encodeURIComponent(id)"));
        }

        /// The status code is the whole contract with the page: it offers the
        /// force override on a 409 and nothing else, so a guard that answered
        /// 403 would be unoverridable and one that answered 500 would look like
        /// a bug.
        #[test]
        fn each_refusal_maps_to_the_code_the_page_acts_on() {
            use crate::disks::DiskError as E;
            let code = |e: E| disk_error(e).status();

            assert_eq!(
                code(E::Held {
                    sandbox_id: "sb-1".into(),
                    reason: "the sandbox is running",
                    forceable: false,
                }),
                StatusCode::CONFLICT,
                "the page offers ?force=1 on a 409 and only on a 409",
            );
            assert_eq!(
                code(E::AlreadyArchiving("sb-1".into())),
                StatusCode::CONFLICT
            );
            assert_eq!(
                code(E::NothingToArchive("sb-1".into())),
                StatusCode::CONFLICT
            );
            assert_eq!(code(E::BadId("../etc".into())), StatusCode::BAD_REQUEST);
            assert_eq!(code(E::NotFound("sb-1".into())), StatusCode::NOT_FOUND);
            // Not 500: nothing is broken, the feature is simply unconfigured.
            assert_eq!(code(E::NoArchiveTarget), StatusCode::NOT_IMPLEMENTED);
            assert_eq!(
                code(E::Io("disk full".into())),
                StatusCode::INTERNAL_SERVER_ERROR
            );
        }

        /// Every refusal has to say what to do next — these messages are shown
        /// verbatim in a `confirm()` dialog, and the page decides whether to
        /// offer the force retry by looking for `force=1` in this very string.
        /// A message that promises an override the server would refuse produces
        /// a dialog whose "yes" fails a second time.
        #[test]
        fn only_a_forceable_refusal_advertises_the_override() {
            use crate::disks::DiskError as E;

            let forceable = E::Held {
                sandbox_id: "sb-1".into(),
                reason: "a deployment expects to resume it",
                forceable: true,
            }
            .to_string();
            assert!(forceable.contains("force=1"), "{forceable}");
            assert!(forceable.contains("sb-1"), "{forceable}");

            let never = E::Held {
                sandbox_id: "sb-1".into(),
                reason: "the sandbox is running; evict or stop it first",
                forceable: false,
            }
            .to_string();
            assert!(!never.contains("force"), "{never}");
            // It still has to say what *would* work.
            assert!(never.contains("stop it first"), "{never}");

            let no_target = E::NoArchiveTarget.to_string();
            assert!(no_target.contains("APP_LB_DISK_ARCHIVE_BUCKET"), "{no_target}");
        }

        /// The page's force-retry condition, pinned against the message it
        /// reads. These two live in different languages and cannot share a
        /// constant, so the coupling is asserted instead.
        #[test]
        fn the_page_gates_its_force_retry_on_that_same_string() {
            assert!(
                DISKS_HTML.contains(r#"reason(r).includes("force=1")"#),
                "the page must not offer force for a refusal that forbids it",
            );
        }
    }

    mod security_console {
        use super::*;

        #[test]
        fn the_page_calls_the_rule_routes_the_router_registers() {
            for route in [
                r#""POST", "/security/rules""#,
                r#""PATCH", "/security/rules/""#,
                r#""DELETE", "/security/rules/""#,
            ] {
                assert!(SIEM_HTML.contains(route), "page never calls {route}");
            }
        }

        /// An all-zero series means "this rule refused nothing", which is the
        /// finding — not "no data". A page that rendered the two the same way
        /// would hide exactly the rule worth removing.
        #[test]
        fn a_rule_that_never_fires_is_called_out_rather_than_drawn_flat() {
            assert!(SIEM_HTML.contains(r#">no hits<"#));
            assert!(SIEM_HTML.contains(r#">no data yet<"#));
        }

        /// Making a block permanent is the one action here with no natural end,
        /// so it must not be reachable without saying so.
        #[test]
        fn keeping_a_rule_forever_is_confirmed() {
            assert!(SIEM_HTML.contains("Keep rule"));
            assert!(
                SIEM_HTML.contains("secs === null && !confirm("),
                "a forever rule must be confirmed and a timed one must not be",
            );
        }

        /// `expires_in_secs` is required on the PATCH: absent must not be read
        /// as "forever", or a client that forgets the field silently makes a
        /// block permanent.
        #[test]
        fn an_absent_expiry_is_refused_rather_than_read_as_forever() {
            let absent: RuleExpiryBody = serde_json::from_str("{}").unwrap();
            assert!(absent.expires_in_secs.is_none(), "absent");

            let forever: RuleExpiryBody =
                serde_json::from_str(r#"{"expires_in_secs":null}"#).unwrap();
            assert_eq!(forever.expires_in_secs, Some(None), "explicitly forever");

            let timed: RuleExpiryBody =
                serde_json::from_str(r#"{"expires_in_secs":3600}"#).unwrap();
            assert_eq!(timed.expires_in_secs, Some(Some(3600)));
        }
    }

    /// The network topology console. Client-rendered against `/metrics` and
    /// `/ingress`, like the dashboard is against `/metrics`, so the contract
    /// worth pinning is the routes the page fetches and the states it draws.
    mod network_console {
        use super::*;

        /// The page hard-codes the endpoints it polls, so a rename here has to
        /// break a test rather than a browser.
        #[test]
        fn the_page_calls_the_routes_the_router_registers() {
            // `summary=false` is what carries the per-VM rows the leaf column
            // draws; a bare `metrics` would return an empty VM list.
            assert!(NETWORK_HTML.contains("metrics?summary=false"), "page never polls /metrics");
            assert!(NETWORK_HTML.contains("ingress"), "page never polls /ingress");
            // Global scope first, local on `?view=local` or when refused.
            assert!(NETWORK_HTML.contains("fetch(\"fleet/network\""), "page never polls /fleet/network");
            assert!(NETWORK_HTML.contains("/network?view=local"), "no way back to the local view");
        }

        /// The dashboard's workload rollup and server drill-down fetch the
        /// fleet routes the router registers, relative to `/dashboard`.
        #[test]
        fn the_dashboard_calls_the_fleet_rollup_routes() {
            assert!(DASHBOARD_HTML.contains("\"fleet/deployments\""));
            assert!(DASHBOARD_HTML.contains("\"fleet/gateways/\" + encodeURIComponent("));
            assert!(DASHBOARD_HTML.contains("\"/metrics?\""));
        }

        /// All five legend states must appear in the page, because the canvas
        /// distinguishes them by colour and a missing label would mean a state
        /// that can happen but is not drawn.
        #[test]
        fn every_vm_state_is_labelled_in_the_legend() {
            for label in ["serving", "cold-booting", "draining", "down", "cold-idle"] {
                assert!(NETWORK_HTML.contains(label), "legend never describes {label}");
            }
        }
    }

    /// The five pages are separate `include_str!`d files with no build step to
    /// share anything through, so what makes them one product is only ever
    /// convention. These pin the parts of that convention a user would notice.
    mod page_consistency {
        use super::*;

        /// Each page as an operator sees it: the pages that take the shared
        /// bar (`topbar.rs`) get the fleet's.
        fn pages() -> Vec<(&'static str, String)> {
            let bar = crate::topbar::render(&crate::topbar::Bar {
                app_name: "app-lb",
                page: crate::topbar::Page::Dashboard,
                namespace: None,
                fleet: true,
                namespace_plugins: false,
                who: "",
                status_html: "",
                tray_html: "",
                session_html: "",
            });
            [
                ("dashboard", DASHBOARD_HTML),
                ("directory", DIRECTORY_HTML),
                ("siem", SIEM_HTML),
                ("disks", DISKS_HTML),
                ("plugins", PLUGINS_HTML),
                ("network", NETWORK_HTML),
                ("namespace plugins", NAMESPACE_PLUGINS_HTML),
                ("plugin frame", PLUGIN_FRAME_HTML),
            ]
            .into_iter()
            .map(|(name, html)| (name, html.replace("{{TOPBAR}}", &bar)))
            .collect()
        }

        /// The native plugins' pages sit inside the plugin console's frame, so
        /// they carry no bar of their own; everything else about them is the
        /// shared UI, and the plugin's page helper fills every placeholder.
        #[test]
        fn native_plugin_pages_use_the_shared_ui_and_render_completely() {
            for (name, html) in [
                ("secrets plugin", crate::plugins::secrets::PAGE_HTML),
                ("postgres plugin", crate::plugins::postgres::PAGE_HTML),
                ("alerting plugin", crate::plugins::alerting::PAGE_HTML),
            ] {
                assert!(html.contains("{{HTML_ATTRS}}"), "{name} lost the theme attributes");
                assert!(html.contains(r#"href="/__ui/heyo.css""#), "{name} does not load the shared sheet");
                assert!(html.contains(r#"src="/__ui/theme.js""#), "{name} does not load the shared toggle");
                assert!(!html.contains("localStorage"), "{name} keeps state of its own");
                assert!(!html.contains("prefers-color-scheme"), "{name} redeclares a palette");
                assert!(!html.contains("src=\"http"), "{name} loads an external asset");
                let req = axum::http::Request::get("/ui").header(axum::http::header::COOKIE, "heyo_theme=light")
                    .body(axum::body::Body::empty()).unwrap();
                let resp = crate::plugins::page(html, "team-a", &req);
                assert_eq!(resp.headers()["x-frame-options"], "SAMEORIGIN");
                let rendered = html.replace("{{HTML_ATTRS}}", "").replace("{{NAMESPACE}}", "team-a");
                assert!(!rendered.contains("{{"), "{name} has a placeholder the helper does not fill");
            }
        }

        /// Every page links every other: a page missing from one nav bar is
        /// a page nobody finds.
        #[test]
        fn every_page_links_every_page() {
            for (name, html) in pages() {
                for href in ["/", "/dashboard", "/siem", "/storage", "/plugins", "/metrics"] {
                    assert!(
                        html.contains(&format!(r#"<a href="{href}""#)),
                        "{name}'s nav has no link to {href}",
                    );
                }
            }
        }

        /// The theme is a **cookie** now, not this origin's localStorage, and no
        /// page may keep one of its own.
        ///
        /// The property the old localStorage test protected — follow a link
        /// between these five pages and the theme survives — is the weaker half
        /// of what a cookie gives: localStorage is per *origin*, so the choice
        /// stopped at app-lb. It now follows a person to ci, app-obs,
        /// heyosecret and artifacts as well, because all five read the same
        /// cookie. See `ui/README.md`.
        #[test]
        fn no_page_keeps_a_theme_of_its_own() {
            for (name, html) in pages() {
                // The accesses, not the word: the comment left where the old
                // script stood explains why it went away, and says `localStorage`.
                for access in ["localStorage.getItem", "localStorage.setItem"] {
                    assert!(
                        !html.contains(access),
                        "{name} still keeps theme state in this origin's localStorage ({access})",
                    );
                }
                assert!(
                    html.contains("data-theme-toggle"),
                    "{name} has no theme control at all",
                );
                assert!(
                    html.contains(r#"src="/__ui/theme.js""#),
                    "{name} does not load the shared toggle",
                );
            }
        }

        /// The theme has to be on `<html>` in the markup itself — not applied by
        /// a script, however early it runs.
        ///
        /// The old test demanded the restore live in `<head>`, which was the
        /// best a client-side theme could do: one blocking read before the body
        /// exists. A server-rendered attribute is strictly better — the first
        /// byte is already correct, and it is correct with scripting off.
        #[test]
        fn the_theme_is_in_the_markup_not_applied_by_script() {
            for (name, html) in pages() {
                let open_tag = html
                    .split_once('>')
                    .and_then(|(_, rest)| rest.split_once('>'))
                    .map(|(tag, _)| tag.to_string())
                    .unwrap_or_default();
                assert!(
                    open_tag.contains("<html") && open_tag.contains("{{HTML_ATTRS}}"),
                    "{name}: the theme must be stamped on the <html> tag, found {open_tag:?}",
                );
                // And nothing may set it afterwards: a page that also assigned
                // `data-theme` from script would fight the server and flash.
                let body = html.split_once("</head>").map(|(_, b)| b).unwrap_or(&html);
                assert!(
                    !body.contains("setAttribute(\"data-theme\""),
                    "{name} sets the theme from its own script",
                );
            }
        }

        /// One stylesheet for all five, served by this binary.
        ///
        /// Not a CDN: these pages are read over SSH tunnels and from networks
        /// with no route out, where a remote stylesheet leaves an operator
        /// staring at unstyled HTML during an incident.
        #[test]
        fn every_page_loads_the_shared_stylesheet_and_nothing_remote() {
            for (name, html) in pages() {
                assert!(
                    html.contains(r#"href="/__ui/heyo.css""#),
                    "{name} does not load the shared stylesheet",
                );
                for external in ["src=\"http", "href=\"http", "src=\"//", "href=\"//"] {
                    assert!(!html.contains(external), "{name} loads an external asset ({external})");
                }
            }
        }
    }

    /// The link has to reach the *data plane*, which the dashboard cannot infer
    /// from its own location — it is served by the admin listener, on a
    /// different port and (usually) a different scheme.
    mod public_url {
        use super::*;

        fn rule(host: Option<&str>, path: Option<&str>) -> crate::config::RouteRule {
            crate::config::RouteRule {
                host: host.map(str::to_string),
                host_suffix: None,
                path_prefix: path.map(str::to_string),
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            }
        }

        #[test]
        fn plaintext_on_the_default_port_needs_no_port() {
            let u = PublicUrl::from_config(false, "0.0.0.0:80", "0.0.0.0:6189");
            assert_eq!(u.of(&rule(Some("web.example.com"), None)).unwrap(), "http://web.example.com");
        }

        /// The out-of-the-box config. Linking `http://host` here would connect
        /// to nothing, which is worse than not linking at all.
        #[test]
        fn a_non_default_port_is_carried_into_the_link() {
            let u = PublicUrl::from_config(false, "0.0.0.0:6188", "0.0.0.0:6189");
            assert_eq!(
                u.of(&rule(Some("web.example.com"), None)).unwrap(),
                "http://web.example.com:6188",
            );
        }

        /// With TLS on, a browser belongs on the HTTPS listener — not the
        /// plaintext one, which would redirect at best.
        #[test]
        fn tls_links_the_https_listener() {
            let u = PublicUrl::from_config(true, "0.0.0.0:80", "0.0.0.0:443");
            assert_eq!(u.of(&rule(Some("web.example.com"), None)).unwrap(), "https://web.example.com");

            let u = PublicUrl::from_config(true, "0.0.0.0:80", "0.0.0.0:6189");
            assert_eq!(
                u.of(&rule(Some("web.example.com"), None)).unwrap(),
                "https://web.example.com:6189",
            );
        }

        /// A host+path rule only matches under its prefix, so linking the bare
        /// host would 404 against this very deployment.
        #[test]
        fn a_path_prefix_is_part_of_the_link() {
            let u = PublicUrl::from_config(false, "0.0.0.0:80", "0.0.0.0:443");
            assert_eq!(
                u.of(&rule(Some("web.example.com"), Some("/api"))).unwrap(),
                "http://web.example.com/api",
            );
        }

        /// Neither a subtree nor a bare path names a hostname a browser could
        /// be sent to, so neither is linkable.
        #[test]
        fn rules_without_a_host_are_not_linkable() {
            let u = PublicUrl::from_config(false, "0.0.0.0:80", "0.0.0.0:443");
            assert!(u.of(&rule(None, Some("/legacy"))).is_none());
            assert!(u.of(&rule(Some("  "), None)).is_none());

            let suffix = crate::config::RouteRule {
                host: None,
                host_suffix: Some("apps.example.com".into()),
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            };
            assert!(u.of(&suffix).is_none());
        }

        #[test]
        fn ipv6_listen_addresses_parse() {
            assert_eq!(port_of("[::]:6188"), Some(6188));
            assert_eq!(port_of("[::1]:443"), Some(443));
            assert_eq!(port_of("0.0.0.0:6188"), Some(6188));
            assert_eq!(port_of("no-port"), None);
        }
    }

    fn header_for(user: &str, password: &str) -> String {
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        format!("Basic {token}")
    }

    #[test]
    fn accepts_matching_credentials() {
        let auth = DashboardAuth::new("admin", "s3cret");
        assert!(auth.accepts(Some(&header_for("admin", "s3cret"))));
    }

    #[test]
    fn rejects_wrong_or_missing_credentials() {
        let auth = DashboardAuth::new("admin", "s3cret");
        assert!(!auth.accepts(Some(&header_for("admin", "wrong"))));
        assert!(!auth.accepts(Some(&header_for("root", "s3cret"))));
        assert!(!auth.accepts(Some("Bearer s3cret")), "wrong scheme");
        assert!(!auth.accepts(Some("Basic not-base64")));
        assert!(!auth.accepts(None), "no Authorization header");
    }

    #[test]
    fn password_with_colon_round_trips() {
        // `user:pass:word` must authenticate as password `pass:word`, since
        // Basic auth splits only on the first colon.
        let auth = DashboardAuth::new("admin", "pass:word");
        assert!(auth.accepts(Some(&header_for("admin", "pass:word"))));
    }

    // -- the gate ----------------------------------------------------------

    mod gate {
        use super::super::*;
        use super::b64_basic;
        use crate::tokens::{AdminScope, NewToken, TokenStore};

        const NOW: u64 = 1_000;

        fn store() -> TokenStore {
            // Never persisted, so the path is never touched.
            TokenStore::new("/nonexistent/tokens.json")
        }

        fn mint(s: &TokenStore, admin: AdminScope, deployments: &[&str]) -> String {
            s.mint(
                NewToken { tunnel: false,
                    fleet: false,
                    name: "test".into(),
                    admin,
                    namespace: None,
                    deployments: deployments.iter().map(|d| d.to_string()).collect(),
                    expires_in_secs: None,
                },
                NOW,
            )
            .unwrap()
            .1
        }

        fn basic() -> DashboardAuth {
            DashboardAuth::new("admin", "hunter2")
        }

        /// `decide_access` with the common shape: a header, a route, no query.
        fn on(
            auth: Option<&DashboardAuth>,
            tokens: &TokenStore,
            header: Option<&str>,
            matched: &str,
            path: &str,
            want: AdminScope,
        ) -> Verdict {
            decide_access(
                auth,
                tokens,
                &Presented {
                    header,
                    matched: Some(matched),
                    path,
                    query: None,
                    target_namespace: None,
                federated: None,
                },
                want,
                NOW,
            )
        }

        fn allowed(v: Verdict) -> Caller {
            match v {
                Verdict::Allow(c) => c,
                other => panic!("expected Allow, got {other:?}"),
            }
        }

        fn forbidden_because(v: Verdict) -> String {
            match v {
                Verdict::Forbidden(d) => d,
                other => panic!("expected Forbidden, got {other:?}"),
            }
        }

        fn mint_in_namespace(s: &TokenStore, admin: AdminScope, ns: &str) -> String {
            s.mint(
                NewToken { tunnel: false,
                    fleet: false,
                    name: "ns test".into(),
                    admin,
                    namespace: Some(ns.into()),
                    deployments: vec![],
                    expires_in_secs: None,
                },
                NOW,
            )
            .unwrap()
            .1
        }

        /// `decide_access` for a route naming a deployment whose namespace the
        /// registry resolved to `target_ns`.
        fn on_deployment(
            tokens: &TokenStore,
            header: &str,
            target_ns: Option<&str>,
        ) -> Verdict {
            decide_access(
                Some(&basic()),
                tokens,
                &Presented {
                    header: Some(header),
                    matched: Some("/deployments/:id/exec"),
                    path: "/deployments/web/exec",
                    query: None,
                    target_namespace: target_ns,
                federated: None,
                },
                AdminScope::Admin,
                NOW,
            )
        }

        /// The circularity `/whoami` exists to break: the credential that most
        /// needs to know its own scope is the one whose scope is too small to
        /// look it up.
        #[test]
        fn a_token_with_no_admin_scope_can_still_ask_what_it_is() {
            let t = store();
            let hdr = format!("Bearer {}", mint(&t, AdminScope::None, &["marketing"]));

            // The route it needs, at the tier its layer asks for.
            assert!(matches!(
                on(Some(&basic()), &t, Some(&hdr), "/whoami", "/whoami", AdminScope::None),
                Verdict::Allow(_)
            ));

            // And every other way of asking stays shut, which is the whole
            // reason the scope was undiscoverable: listing tokens is `admin`,
            // and the dashboard's data is `view`.
            assert!(matches!(
                on(Some(&basic()), &t, Some(&hdr), "/tokens", "/tokens", AdminScope::Admin),
                Verdict::Forbidden(_)
            ));
            assert!(matches!(
                on(Some(&basic()), &t, Some(&hdr), "/metrics", "/metrics", AdminScope::View),
                Verdict::Forbidden(_)
            ));
        }

        /// A deployment-scoped token is not "fleet-wide" on this route: there is
        /// nothing on it to reach past, because the answer is only ever about
        /// the caller. Without `narrows_itself` the fleet-route rule would
        /// refuse exactly the callers the route is for.
        #[test]
        fn a_scoped_token_is_not_refused_at_whoami_as_a_fleet_route() {
            let t = store();
            let scoped = format!("Bearer {}", mint(&t, AdminScope::Admin, &["marketing"]));
            let confined = format!("Bearer {}", mint_in_namespace(&t, AdminScope::None, "team-a"));

            for hdr in [&scoped, &confined] {
                assert!(
                    matches!(
                        on(Some(&basic()), &t, Some(hdr), "/whoami", "/whoami", AdminScope::None),
                        Verdict::Allow(_)
                    ),
                    "a confined caller must be able to ask about itself",
                );
            }

            // The contrast: a genuinely fleet-wide route still refuses both.
            assert!(matches!(
                on(Some(&basic()), &t, Some(&scoped), "/jobs", "/jobs", AdminScope::Admin),
                Verdict::Forbidden(_)
            ));
        }

        /// No credential is still no credential. `/whoami` lowers the tier, not
        /// the requirement — an anonymous caller has no "self" to report.
        #[test]
        fn whoami_still_needs_a_credential() {
            let t = store();
            assert!(matches!(
                on(Some(&basic()), &t, None, "/whoami", "/whoami", AdminScope::None),
                Verdict::Unauthorized
            ));
            assert!(matches!(
                on(Some(&basic()), &t, Some("Bearer applb_nope_nope"), "/whoami", "/whoami", AdminScope::None),
                Verdict::Unauthorized
            ));
        }

        #[test]
        fn a_namespace_token_reaches_its_namespace_and_nothing_else() {
            let t = store();
            let hdr = format!("Bearer {}", mint_in_namespace(&t, AdminScope::Admin, "team-a"));

            assert!(matches!(on_deployment(&t, &hdr, Some("team-a")), Verdict::Allow(_)));
            assert!(matches!(on_deployment(&t, &hdr, Some("team-b")), Verdict::Forbidden(_)));
            // The deployment does not exist: refused, and indistinguishably
            // from the out-of-namespace case, so probing can't map the fleet.
            assert!(matches!(on_deployment(&t, &hdr, None), Verdict::Forbidden(_)));
        }

        #[test]
        fn a_namespace_token_may_list_and_create_but_not_roam_the_fleet() {
            let t = store();
            let hdr = format!("Bearer {}", mint_in_namespace(&t, AdminScope::Admin, "team-a"));
            let at = |matched: &str, path: &str| {
                decide_access(
                    Some(&basic()),
                    &t,
                    &Presented {
                        header: Some(&hdr),
                        matched: Some(matched),
                        path,
                        query: None,
                        target_namespace: None,
                    federated: None,
                    },
                    AdminScope::Admin,
                    NOW,
                )
            };

            // `/deployments` narrows (list) or is checked in the handler
            // (create), so the gate lets it through.
            assert!(matches!(at("/deployments", "/deployments"), Verdict::Allow(_)));
            // Token routes are walled in the handler: a namespace admin mints
            // only tokens confined to its own namespace (`tenant_tokens`).
            assert!(matches!(at("/tokens", "/tokens"), Verdict::Allow(_)));
            assert!(matches!(at("/tokens/:id", "/tokens/abc"), Verdict::Allow(_)));
            // The routes that see past a namespace stay closed: the job
            // history is fleet state.
            assert!(matches!(at("/jobs", "/jobs"), Verdict::Forbidden(_)));
            assert!(matches!(at("/services", "/services"), Verdict::Forbidden(_)));
            // Operator scheduling receivers and cross-namespace status are fleet-only.
            assert!(matches!(at("/api/plugins", "/api/plugins"), Verdict::Forbidden(_)));
            assert!(matches!(at("/api/plugins/:id", "/api/plugins/scheduling-alerts"), Verdict::Forbidden(_)));
            // Billable usage names every metered account on the host.
            assert!(matches!(at("/usage", "/usage"), Verdict::Forbidden(_)));
            assert!(matches!(at("/fleet", "/fleet"), Verdict::Forbidden(_)));
            assert!(matches!(at("/fleet/network", "/fleet/network"), Verdict::Forbidden(_)));
            // The rollup and drill-down narrow to a namespace in the handler,
            // which also restricts them to caller-auth gateways.
            assert!(matches!(at("/fleet/deployments", "/fleet/deployments"), Verdict::Allow(_)));
            assert!(matches!(at("/fleet/gateways/:id/metrics", "/fleet/gateways/us2/metrics"), Verdict::Allow(_)));
            // Secrets are walled in the handler, per namespace, so the gate
            // lets a confined caller through to be measured there.
            assert!(matches!(at("/secrets", "/secrets"), Verdict::Allow(_)));
            assert!(matches!(at("/secrets/:id", "/secrets/github"), Verdict::Allow(_)));
        }

        #[test]
        fn workspace_recovery_requires_explicit_namespace_admin_even_when_ungated() {
            let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({"id":"svc","namespace":"team-a","routes":[]})).unwrap();
            assert!(!recovery_authorized(&Caller::Ungated, &spec));
            assert!(recovery_authorized(&Caller::Operator, &spec));
            let t = store();
            for (namespace, tier, allowed) in [("team-a", AdminScope::Admin, true), ("team-b", AdminScope::Admin, false), ("team-a", AdminScope::View, false)] {
                let token = mint_in_namespace(&t, tier, namespace);
                let caller = Caller::Token(t.verify(&token, NOW).unwrap());
                assert_eq!(recovery_authorized(&caller, &spec), allowed);
            }
            assert_eq!(deployment_of("/deployments/:id/workspace/recoveries", "/deployments/svc/workspace/recoveries"), Some("svc"));
        }

        /// The handler-side wall: a confined caller reaches its own
        /// namespace's secrets at its own tier, and nothing past it.
        #[test]
        fn secrets_are_walled_by_namespace_in_the_handler() {
            let t = store();
            let raw = mint_in_namespace(&t, AdminScope::Admin, "team-a");
            let token = Caller::Token(t.verify(&raw, NOW).unwrap());
            assert!(may_use_secrets(Some(&token), "team-a", true).is_ok());
            assert!(may_use_secrets(Some(&token), "team-b", false).is_err());
            assert!(may_use_secrets(Some(&token), "default", false).is_err());

            let view = grant(&[("team-a", AdminScope::View), ("team-b", AdminScope::Admin)], false);
            let caller = Caller::Federated(view);
            assert!(may_use_secrets(Some(&caller), "team-a", false).is_ok());
            assert!(may_use_secrets(Some(&caller), "team-a", true).is_err());
            assert!(may_use_secrets(Some(&caller), "team-b", true).is_ok());
            assert!(may_use_secrets(Some(&caller), "team-c", false).is_err());

            let fleet = Caller::Federated(grant(&[], true));
            assert!(may_use_secrets(Some(&fleet), "anything", true).is_ok());
            assert!(may_use_secrets(Some(&Caller::Operator), "anything", true).is_ok());
            assert!(may_use_secrets(None, "anything", true).is_ok());
        }

        /// Namespace narrowing on the fleet rollup: a confined caller must name
        /// a namespace it may view, and is then served caller-auth gateways
        /// only. Fleet callers keep full reach; nobody ungated gets any.
        #[test]
        fn fleet_rollup_reach_is_measured_per_namespace() {
            use crate::fleet::Reach;
            let t = store();
            let raw = mint_in_namespace(&t, AdminScope::View, "team-a");
            let token = Caller::Token(t.verify(&raw, NOW).unwrap());
            assert!(fleet_reach(&token, Some("team-a")).ok() == Some(Reach::CallerOnly));
            assert!(fleet_reach(&token, Some("team-b")).is_err());
            assert!(fleet_reach(&token, None).is_err());
            assert!(fleet_reach(&token, Some("../x")).is_err());

            let federated = Caller::Federated(grant(&[("team-a", AdminScope::View)], false));
            assert!(fleet_reach(&federated, Some("team-a")).ok() == Some(Reach::CallerOnly));
            assert!(fleet_reach(&federated, Some("team-c")).is_err());

            let fleet = Caller::Federated(grant(&[], true));
            assert!(fleet_reach(&fleet, None).ok() == Some(Reach::Fleet));
            assert!(fleet_reach(&fleet, Some("team-c")).ok() == Some(Reach::Fleet));
            assert!(fleet_reach(&Caller::Operator, None).ok() == Some(Reach::Fleet));
            assert!(fleet_reach(&Caller::Ungated, None).is_err());
            // A deployment-scoped token names no namespace wall to narrow to.
            let scoped = Caller::Token(t.verify(&mint(&t, AdminScope::View, &["sb-1"]), NOW).unwrap());
            assert!(fleet_reach(&scoped, Some("default")).is_err());
        }

        fn grant(ns: &[(&str, AdminScope)], fleet: bool) -> Arc<crate::federated::Grant> {
            Arc::new(crate::federated::Grant {
                subject: serde_json::from_value(
                    serde_json::json!({"userId": "u1", "accountId": "acc-own"}),
                )
                .unwrap(),
                namespaces: ns.iter().map(|(n, s)| (n.to_string(), *s)).collect(),
                accounts: ns
                    .iter()
                    .map(|(n, _)| (n.to_string(), format!("acc-{n}")))
                    .collect(),
                fleet,
            })
        }

        /// A name the auth service hands to a second account must not open
        /// what the first left here: the first sign-in records the owner, and
        /// a grant naming another owner loses that namespace.
        #[test]
        fn grants_are_held_to_the_recorded_namespace_owner() {
            let dir = tempfile::tempdir().unwrap();
            let store = crate::namespaces::NamespaceStore::new(dir.path());
            let owner = |ns: &str| store.get(ns).and_then(|s| s.owner_account.clone());

            // First sign-in: `team-a` is claimed for the account auth named.
            let first = grant(&[("team-a", AdminScope::Admin)], false);
            let bound = bind_grant(&store, first.clone());
            assert!(Arc::ptr_eq(&bound, &first), "nothing dropped, the grant is reused");
            assert_eq!(owner("team-a").as_deref(), Some("acc-team-a"));

            // The same owner again: kept.
            assert!(bind_grant(&store, first).namespaces.contains_key("team-a"));

            // The name reissued to another account: refused there, kept elsewhere.
            let other = |named: bool| {
                let both = [("team-a", "acc-b"), ("team-b", "acc-b")];
                Arc::new(crate::federated::Grant {
                    subject: serde_json::from_value(serde_json::json!({"userId": "u2", "accountId": "acc-b"})).unwrap(),
                    namespaces: both.iter().map(|(n, _)| (n.to_string(), AdminScope::Admin)).collect(),
                    accounts: if named { both.iter().map(|(n, a)| (n.to_string(), a.to_string())).collect() } else { Default::default() },
                    fleet: false,
                })
            };
            let bound = bind_grant(&store, other(true));
            assert!(!bound.namespaces.contains_key("team-a"));
            assert!(!bound.accounts.contains_key("team-a"));
            assert!(bound.namespaces.contains_key("team-b"));
            assert_eq!(owner("team-a").as_deref(), Some("acc-team-a"), "a refusal never re-claims");
            assert_eq!(owner("team-b").as_deref(), Some("acc-b"));

            // An auth service that names no owner cannot vouch for a recorded one.
            let bound = bind_grant(&store, other(false));
            assert!(!bound.namespaces.contains_key("team-a"));
            assert!(!bound.namespaces.contains_key("team-b"), "team-b is recorded now too");
            assert!(bind_grant(&store, grant(&[], false)).namespaces.is_empty());
            // Nothing recorded and no owner named: kept, and nothing claimed.
            let unnamed = Arc::new(crate::federated::Grant {
                subject: serde_json::from_value(serde_json::json!({"userId": "u3"})).unwrap(),
                namespaces: [("team-c".to_string(), AdminScope::View)].into(),
                accounts: Default::default(),
                fleet: false,
            });
            assert!(bind_grant(&store, unnamed).namespaces.contains_key("team-c"));
            assert!(store.get("team-c").is_none());

            // `default` is never claimed, and a fleet grant is never narrowed.
            bind_grant(&store, grant(&[("default", AdminScope::Admin)], false));
            assert!(store.get("default").is_none());
            let fleet = grant(&[("team-a", AdminScope::Admin)], true);
            assert!(Arc::ptr_eq(&bind_grant(&store, fleet.clone()), &fleet));
        }

        #[test]
        fn only_authenticated_federated_credentials_can_be_delegated() {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(header::COOKIE, "__Host-heyo-admin=session.token".parse().unwrap());
            let federated = Caller::Federated(grant(&[], true));
            assert_eq!(fleet_credential(&federated, &headers).as_deref(), Some("session.token"));
            assert!(fleet_credential(&Caller::Operator, &headers).is_none());
            assert!(fleet_credential(&Caller::Ungated, &headers).is_none());
            headers.insert(header::AUTHORIZATION, "Bearer explicit-token".parse().unwrap());
            assert_eq!(fleet_credential(&federated, &headers).as_deref(), Some("explicit-token"));
            headers.insert(header::AUTHORIZATION, "Basic operator".parse().unwrap());
            assert!(fleet_credential(&federated, &headers).is_none());
        }

        #[test]
        fn all_server_tokens_are_delegated_without_widening_namespace_scope() {
            let authority = store();
            for fleet in [false, true] {
                let (_, raw) = authority.mint(NewToken { tunnel: false,
                    fleet, name: "regional-reader".into(), admin: AdminScope::View,
                    namespace: Some("team-a".into()), deployments: vec![], expires_in_secs: None,
                }, NOW).unwrap();
                let caller = Caller::Token(authority.verify(&raw, NOW).unwrap());
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(header::AUTHORIZATION, format!("Bearer {raw}").parse().unwrap());
                assert_eq!(fleet_credential(&caller, &headers), fleet.then(|| raw.clone()));
                assert!(fleet_reach(&caller, Some("team-a")).is_ok());
                assert!(fleet_reach(&caller, Some("team-b")).is_err());
                assert!(fleet_reach(&caller, None).is_err());
                if fleet {
                    let directory = tempfile::tempdir().unwrap();
                    let follower = TokenStore::new(directory.path().join("tokens.json"));
                    follower.replace_mirror("authority", authority.fleet_export(NOW)).unwrap();
                    let mirrored = Caller::Token(follower.verify(&raw, NOW).unwrap());
                    assert_eq!(fleet_credential(&mirrored, &headers).as_deref(), Some(raw.as_str()));
                    assert!(fleet_reach(&mirrored, Some("team-b")).is_err());
                }
                headers.remove(header::AUTHORIZATION);
                headers.insert(header::COOKIE, "__Host-heyo-admin=unrelated.session".parse().unwrap());
                assert!(fleet_credential(&caller, &headers).is_none());
            }
        }

        fn spec_in(ns: &str, body_account: Option<&str>) -> DeploymentSpec {
            serde_json::from_value(serde_json::json!({
                "id": "web",
                "namespace": ns,
                "routes": [],
                "upstreams": ["127.0.0.1:1"],
                "account_id": body_account,
            }))
            .unwrap()
        }

        /// The owner comes from the grant, not the body: a customer cannot
        /// bill its namespace to another account by naming one.
        #[test]
        fn a_federated_register_is_metered_to_the_namespace_owner() {
            let dir = tempfile::tempdir().unwrap();
            let namespaces = crate::namespaces::NamespaceStore::new(dir.path());
            let g = grant(&[("team-a", AdminScope::Admin)], false);
            let mut spec = spec_in("team-a", Some("acc-somebody-else"));
            stamp_owner(&mut spec, Some(&Caller::Federated(g.clone())), &namespaces);
            assert_eq!(spec.account_id.as_deref(), Some("acc-team-a"));
            assert_eq!(spec.user_id.as_deref(), Some("u1"));

            // A fleet admin deploying into a namespace it holds no grant for
            // (its own account is the fallback) is still stamped, not skipped.
            let mut spec = spec_in("team-b", None);
            stamp_owner(&mut spec, Some(&Caller::Federated(g)), &namespaces);
            assert_eq!(spec.account_id.as_deref(), Some("acc-own"));
        }

        /// The platform's own hands keep what they sent — including nothing.
        #[test]
        fn an_operator_register_keeps_the_body_owner() {
            let dir = tempfile::tempdir().unwrap();
            let namespaces = crate::namespaces::NamespaceStore::new(dir.path());
            for caller in [None, Some(Caller::Operator), Some(Caller::Ungated)] {
                let mut spec = spec_in("team-a", Some("acc-explicit"));
                stamp_owner(&mut spec, caller.as_ref(), &namespaces);
                assert_eq!(spec.account_id.as_deref(), Some("acc-explicit"));
                assert_eq!(spec.user_id, None);
                let mut spec = spec_in("team-a", None);
                stamp_owner(&mut spec, caller.as_ref(), &namespaces);
                assert_eq!(spec.account_id, None);
            }
        }

        /// A confined credential reaching exactly one namespace has an unnamed
        /// spec (the `default` namespace) filled in with its own; an explicit,
        /// different namespace is left for the scope check to refuse; and a
        /// caller with no single namespace rewrites nothing.
        #[test]
        fn a_confined_caller_has_its_lone_namespace_assumed() {
            let t = store();
            let raw = mint_in_namespace(&t, AdminScope::Admin, "team-a");
            let token = Caller::Token(t.verify(&raw, NOW).unwrap());

            // Unnamed spec (default) → the token's own namespace.
            let mut spec = spec_in("default", None);
            assume_namespace(&mut spec, Some(&token));
            assert_eq!(spec.namespace, "team-a");

            // An explicit, different namespace is untouched — the downstream
            // scope check refuses it rather than have it silently rewritten.
            let mut spec = spec_in("team-b", None);
            assume_namespace(&mut spec, Some(&token));
            assert_eq!(spec.namespace, "team-b");

            // A federated grant naming exactly one namespace is assumed too...
            let one = Caller::Federated(grant(&[("team-a", AdminScope::Admin)], false));
            let mut spec = spec_in("default", None);
            assume_namespace(&mut spec, Some(&one));
            assert_eq!(spec.namespace, "team-a");

            // ...but one naming several has no lone namespace to assume, and a
            // fleet, operator, ungated or absent caller never assumes at all.
            let many = Caller::Federated(grant(
                &[("team-a", AdminScope::Admin), ("team-b", AdminScope::Admin)],
                false,
            ));
            for caller in [
                Some(many),
                Some(Caller::Federated(grant(&[], true))),
                Some(Caller::Operator),
                Some(Caller::Ungated),
                None,
            ] {
                let mut spec = spec_in("default", None);
                assume_namespace(&mut spec, caller.as_ref());
                assert_eq!(spec.namespace, "default");
            }
        }

        fn spec_json(v: serde_json::Value) -> DeploymentSpec {
            serde_json::from_value(v).unwrap()
        }

        fn only_host(spec: &DeploymentSpec) -> Option<&str> {
            match spec.routes.as_slice() {
                [one] => one.host.as_deref(),
                _ => None,
            }
        }

        /// A backend that cannot be reached without a route — a site or a static
        /// upstream list — gets `<id>.<base>` when it names no host, and a VM
        /// gets one only once it has exposed a port with a route. A routeless VM
        /// stays private, and a pinned host or an absent base is left alone.
        #[test]
        fn a_hostless_deployment_is_routed_under_the_base_domain() {
            let base = Some("us2.heyo.work");

            // A routeless site is dead weight without a host — it gets one.
            let mut site = spec_json(serde_json::json!({
                "id": "docs", "routes": [], "site": { "root": "/srv/docs" },
            }));
            assume_host(&mut site, base);
            assert_eq!(only_host(&site), Some("docs.us2.heyo.work"));

            // So does a routeless static upstream list.
            let mut api = spec_json(serde_json::json!({
                "id": "api", "routes": [], "upstreams": ["127.0.0.1:9000"],
            }));
            assume_host(&mut api, base);
            assert_eq!(only_host(&api), Some("api.us2.heyo.work"));

            // A routeless VM is a headless sandbox on purpose — no host.
            let mut headless = spec_json(serde_json::json!({
                "id": "agent", "routes": [], "vm": { "driver": "firecracker", "port": 8080 },
            }));
            assume_host(&mut headless, base);
            assert!(headless.routes.is_empty());

            // A VM that has exposed a port with a (host-less) route gets a host
            // route added beside it, leaving the original route untouched.
            let mut web = spec_json(serde_json::json!({
                "id": "web", "routes": [{ "path_prefix": "/" }],
                "vm": { "driver": "firecracker", "port": 8080 },
            }));
            assume_host(&mut web, base);
            assert!(web.has_host_route());
            assert!(web.routes.iter().any(|r| r.host.as_deref() == Some("web.us2.heyo.work")));
            assert!(web.routes.iter().any(|r| r.path_prefix.as_deref() == Some("/")));

            // A pinned host is respected; nothing is added.
            let mut pinned = spec_json(serde_json::json!({
                "id": "x", "routes": [{ "host": "chosen.example.com" }],
                "site": { "root": "/srv/x" },
            }));
            assume_host(&mut pinned, base);
            assert_eq!(only_host(&pinned), Some("chosen.example.com"));

            // No base configured ⇒ host synthesis is off entirely.
            let mut no_base = spec_json(serde_json::json!({
                "id": "docs", "routes": [], "site": { "root": "/srv/docs" },
            }));
            assume_host(&mut no_base, None);
            assert!(no_base.routes.is_empty());
        }

        /// A site with no root gets a managed one under the sites dir,
        /// namespaced; a root that was named is the caller's choice and left
        /// alone; with no sites dir the empty root reaches `validate`.
        #[test]
        fn a_rootless_site_gets_a_managed_root() {
            let dir = std::path::Path::new("/var/lib/app-lb/sites");
            let mut site = spec_json(serde_json::json!({
                "id": "docs", "namespace": "team-a", "routes": [{ "host": "d" }], "site": {},
            }));
            assume_site_root(&mut site, Some(dir));
            assert_eq!(site.site.as_ref().unwrap().root, "/var/lib/app-lb/sites/team-a/docs");
            assert!(site.validate().is_ok());

            let mut named = spec_json(serde_json::json!({
                "id": "docs", "routes": [{ "host": "d" }], "site": { "root": "/srv/docs" },
            }));
            assume_site_root(&mut named, Some(dir));
            assert_eq!(named.site.as_ref().unwrap().root, "/srv/docs");

            let mut unmanaged = spec_json(serde_json::json!({
                "id": "docs", "routes": [{ "host": "d" }], "site": {},
            }));
            assume_site_root(&mut unmanaged, None);
            assert!(unmanaged.validate().is_err(), "an empty root is still refused");
        }

        fn host_sandbox(id: &str, account: Option<&str>) -> HostSandboxView {
            HostSandboxView {
                sandbox_id: id.into(),
                name: id.into(),
                status: heyo_sdk::SandboxStatus::Running,
                image: "ubuntu:24.04".into(),
                size_class: None,
                guest_ip: None,
                uptime_secs: 1,
                cpu_percent: None,
                memory_bytes: None,
                account_id: account.map(str::to_string),
                created_at: None,
            }
        }

        fn host_ids(views: Vec<HostSandboxView>) -> Vec<String> {
            views.into_iter().map(|v| v.sandbox_id).collect()
        }

        /// The host inventory is scoped by *account*, the one thing a sandbox
        /// outside every namespace still has: a namespace caller sees the
        /// sandboxes billed to the accounts behind its namespaces, the
        /// operator sees the host, and an unattributed sandbox is the
        /// operator's alone.
        #[test]
        fn host_sandboxes_are_narrowed_by_account() {
            let all = vec![
                host_sandbox("sb-a", Some("acc-team-a")),
                host_sandbox("sb-b", Some("acc-team-b")),
                host_sandbox("sb-own", Some("acc-own")),
                host_sandbox("sb-nobody", None),
            ];
            let everything = vec!["sb-a", "sb-b", "sb-own", "sb-nobody"];
            for caller in [None, Some(Caller::Operator), Some(Caller::Ungated)] {
                assert_eq!(
                    host_ids(visible_host_sandboxes(&all, caller.as_ref(), None)),
                    everything
                );
                // The operator's `namespace=` filters the table, not the host.
                assert_eq!(
                    host_ids(visible_host_sandboxes(&all, caller.as_ref(), Some("team-a"))),
                    everything
                );
            }

            let member = Caller::Federated(grant(&[("team-a", AdminScope::View)], false));
            // Direct to app-lb, no query: every account the grant names, and
            // the caller's own.
            assert_eq!(
                host_ids(visible_host_sandboxes(&all, Some(&member), None)),
                vec!["sb-a", "sb-own"]
            );
            // Through the cloud door the namespace is pinned: its owner only.
            assert_eq!(
                host_ids(visible_host_sandboxes(&all, Some(&member), Some("team-a"))),
                vec!["sb-a"]
            );
            // A namespace they do not hold yields nothing rather than everything.
            assert!(visible_host_sandboxes(&all, Some(&member), Some("team-b")).is_empty());

            let fleet = Caller::Federated(grant(&[("team-b", AdminScope::Admin)], true));
            assert_eq!(
                host_ids(visible_host_sandboxes(&all, Some(&fleet), None)),
                everything
            );
            assert_eq!(
                host_ids(visible_host_sandboxes(&all, Some(&fleet), Some("team-b"))),
                vec!["sb-b"]
            );
            // A namespace the auth service named no owner for cannot narrow.
            assert_eq!(
                host_ids(visible_host_sandboxes(&all, Some(&fleet), Some("elsewhere"))),
                everything
            );
        }

        /// An app-token is a key to deployments; the host's other tenants are
        /// not behind that door unless the token is a fleet token.
        #[test]
        fn scoped_tokens_see_no_host_sandboxes() {
            let all = vec![host_sandbox("sb-a", Some("acc-team-a"))];
            let s = store();
            let token = |namespace: Option<&str>, deployments: &[&str]| {
                let secret = s
                    .mint(
                        NewToken { tunnel: false,
                            fleet: false,
                            name: "test".into(),
                            admin: AdminScope::Admin,
                            namespace: namespace.map(str::to_string),
                            deployments: deployments.iter().map(|d| d.to_string()).collect(),
                            expires_in_secs: None,
                        },
                        NOW,
                    )
                    .unwrap()
                    .1;
                Caller::Token(s.verify(&secret, NOW).unwrap())
            };
            let scoped = token(None, &["web"]);
            assert!(visible_host_sandboxes(&all, Some(&scoped), None).is_empty());
            let namespaced = token(Some("team-a"), &[]);
            assert!(visible_host_sandboxes(&all, Some(&namespaced), None).is_empty());
            let fleet = token(None, &["*"]);
            assert_eq!(host_ids(visible_host_sandboxes(&all, Some(&fleet), None)), vec!["sb-a"]);
        }

        /// A federated caller presents a bearer the local store does not know;
        /// `authorize` will have resolved it into `Presented::federated`.
        fn federated_at(
            t: &TokenStore,
            g: &Arc<crate::federated::Grant>,
            matched: &str,
            path: &str,
            target_ns: Option<&str>,
            want: AdminScope,
        ) -> Verdict {
            decide_access(
                Some(&basic()),
                t,
                &Presented {
                    header: Some("Bearer eyJ.heyo.jwt"),
                    matched: Some(matched),
                    path,
                    query: None,
                    target_namespace: target_ns,
                    federated: Some(g.clone()),
                },
                want,
                NOW,
            )
        }

        #[test]
        fn a_federated_grant_reaches_its_namespaces_and_nothing_else() {
            let t = store();
            let g = grant(&[("team-a", AdminScope::Admin), ("team-b", AdminScope::Admin)], false);
            let on = |ns: Option<&str>| {
                federated_at(&t, &g, "/deployments/:id/exec", "/deployments/web/exec", ns, AdminScope::Admin)
            };
            assert!(matches!(on(Some("team-a")), Verdict::Allow(Caller::Federated(_))));
            assert!(matches!(on(Some("team-b")), Verdict::Allow(_)));
            assert!(matches!(on(Some("team-c")), Verdict::Forbidden(_)));
            assert!(matches!(on(Some("default")), Verdict::Forbidden(_)));
            assert!(matches!(on(None), Verdict::Forbidden(_)));
        }

        #[test]
        fn a_federated_grant_may_list_and_create_but_not_roam_the_fleet() {
            let t = store();
            let g = grant(&[("team-a", AdminScope::Admin)], false);
            let at = |m: &str, p: &str| federated_at(&t, &g, m, p, None, AdminScope::Admin);
            assert!(matches!(at("/deployments", "/deployments"), Verdict::Allow(_)));
            assert!(matches!(at("/metrics", "/metrics"), Verdict::Allow(_)));
            // Walled in the handler, like `/secrets`.
            assert!(matches!(at("/tokens", "/tokens"), Verdict::Allow(_)));
            assert!(matches!(at("/secrets", "/secrets"), Verdict::Allow(_)));
            assert!(matches!(at("/ingress", "/ingress"), Verdict::Allow(_)));
            assert!(matches!(at("/jobs", "/jobs"), Verdict::Forbidden(_)));
            assert!(matches!(
                federated_at(&t, &g, "/feeds/:namespace", "/feeds/team-a", None, AdminScope::View),
                Verdict::Allow(_)
            ));
            assert!(matches!(
                federated_at(&t, &g, "/feeds/:namespace", "/feeds/team-b", None, AdminScope::View),
                Verdict::Forbidden(_)
            ));
        }

        #[test]
        fn a_view_grant_cannot_mutate_in_its_namespace() {
            let t = store();
            let g = grant(&[("team-a", AdminScope::View), ("team-b", AdminScope::Admin)], false);
            let on = |ns: &str, want: AdminScope| {
                federated_at(&t, &g, "/deployments/:id", "/deployments/web", Some(ns), want)
            };
            assert!(matches!(on("team-a", AdminScope::View), Verdict::Allow(_)));
            assert!(matches!(on("team-a", AdminScope::Admin), Verdict::Forbidden(_)));
            assert!(matches!(on("team-b", AdminScope::Admin), Verdict::Allow(_)));
            // With no target to judge by, any admin namespace admits an admin route.
            assert!(matches!(
                federated_at(&t, &g, "/deployments", "/deployments", None, AdminScope::Admin),
                Verdict::Allow(_)
            ));
        }

        #[test]
        fn a_fleet_grant_roams() {
            let t = store();
            let g = grant(&[], true);
            let at = |m: &str, p: &str| federated_at(&t, &g, m, p, None, AdminScope::Admin);
            assert!(matches!(at("/tokens", "/tokens"), Verdict::Allow(_)));
            assert!(matches!(at("/secrets", "/secrets"), Verdict::Allow(_)));
            assert!(matches!(
                federated_at(&t, &g, "/deployments/:id", "/deployments/web", Some("anything"), AdminScope::Admin),
                Verdict::Allow(_)
            ));
            assert!(!Caller::Federated(g).confined());
        }

        #[test]
        fn a_local_token_is_preferred_over_a_grant() {
            let t = store();
            let hdr = format!("Bearer {}", mint_in_namespace(&t, AdminScope::Admin, "team-a"));
            let g = grant(&[("team-b", AdminScope::Admin)], false);
            let verdict = decide_access(
                Some(&basic()),
                &t,
                &Presented {
                    header: Some(&hdr),
                    matched: Some("/deployments/:id"),
                    path: "/deployments/web",
                    query: None,
                    target_namespace: Some("team-b"),
                    federated: Some(g),
                },
                AdminScope::Admin,
                NOW,
            );
            // The token, not the grant, is the caller: team-b is out of reach.
            assert!(matches!(verdict, Verdict::Forbidden(_)));
        }

        #[test]
        fn federation_is_ignored_when_no_gate_is_configured() {
            let t = store();
            let g = grant(&[("team-a", AdminScope::View)], false);
            let verdict = decide_access(
                None,
                &t,
                &Presented {
                    header: Some("Bearer eyJ.heyo.jwt"),
                    matched: Some("/tokens"),
                    path: "/tokens",
                    query: None,
                    target_namespace: None,
                    federated: Some(g),
                },
                AdminScope::Admin,
                NOW,
            );
            assert!(matches!(verdict, Verdict::Allow(Caller::Ungated)));
        }

        /// heyvm's image catalog is shared by every namespace now that images
        /// are named by content, so its routes are fleet-only: a namespace
        /// token reads none of it and changes none of it.
        #[test]
        fn image_routes_are_fleet_only_and_mutations_need_admin() {
            let t = store();
            let ns = format!("Bearer {}", mint_in_namespace(&t, AdminScope::Admin, "team-a"));
            let view = format!("Bearer {}", mint(&t, AdminScope::View, &["*"]));
            let admin = format!("Bearer {}", mint(&t, AdminScope::Admin, &["*"]));
            let at = |hdr: &str, matched: &str, path: &str, want: AdminScope| {
                on(Some(&basic()), &t, Some(hdr), matched, path, want)
            };
            for (m, p, want) in [
                ("/images", "/images", AdminScope::View),
                ("/images/sweep", "/images/sweep", AdminScope::Admin),
                ("/images/:name/offload", "/images/img-a/offload", AdminScope::Admin),
                ("/images/:name", "/images/img-a", AdminScope::Admin),
            ] {
                assert!(matches!(at(&ns, m, p, want), Verdict::Forbidden(_)), "{m} for a namespace token");
                assert!(matches!(at(&admin, m, p, want), Verdict::Allow(_)), "{m} for a fleet admin");
            }
            assert!(matches!(at(&view, "/images", "/images", AdminScope::View), Verdict::Allow(_)));
            assert!(matches!(at(&view, "/images/:name", "/images/img-a", AdminScope::Admin), Verdict::Forbidden(_)));
        }

        #[test]
        fn the_feed_route_is_walled_by_namespace() {
            let t = store();
            let ns_hdr = format!("Bearer {}", mint_in_namespace(&t, AdminScope::View, "team-a"));
            let fleet_hdr = format!("Bearer {}", mint(&t, AdminScope::View, &["*"]));
            let scoped_hdr = format!("Bearer {}", mint(&t, AdminScope::View, &["web"]));
            let at = |hdr: &str, path: &str| {
                decide_access(
                    Some(&basic()),
                    &t,
                    &Presented {
                        header: Some(hdr),
                        matched: Some("/feeds/:namespace"),
                        path,
                        query: None,
                        target_namespace: None,
                    federated: None,
                    },
                    AdminScope::View,
                    NOW,
                )
            };

            assert!(matches!(at(&ns_hdr, "/feeds/team-a"), Verdict::Allow(_)));
            // The `.xml` spelling is the same feed.
            assert!(matches!(at(&ns_hdr, "/feeds/team-a.xml"), Verdict::Allow(_)));
            assert!(matches!(at(&ns_hdr, "/feeds/team-b"), Verdict::Forbidden(_)));
            // Fleet scope reads any feed; a deployment-list token reads none —
            // which namespaces exist is fleet information.
            assert!(matches!(at(&fleet_hdr, "/feeds/team-a"), Verdict::Allow(_)));
            assert!(matches!(at(&scoped_hdr, "/feeds/team-a"), Verdict::Forbidden(_)));
        }

        /// A namespace's plugin routes are walled by the namespace in their
        /// path, and a federated grant's tier is measured in that namespace.
        #[test]
        fn namespace_plugin_routes_are_walled_by_namespace() {
            let t = store();
            let ns_view = format!("Bearer {}", mint_in_namespace(&t, AdminScope::View, "team-a"));
            let ns_admin =
                format!("Bearer {}", mint_in_namespace(&t, AdminScope::Admin, "team-a"));
            let fleet_hdr = format!("Bearer {}", mint(&t, AdminScope::Admin, &["*"]));
            let scoped_hdr = format!("Bearer {}", mint(&t, AdminScope::Admin, &["web"]));
            let at = |hdr: Option<&str>,
                      federated: Option<Arc<crate::federated::Grant>>,
                      matched: &str,
                      path: &str,
                      want: AdminScope| {
                decide_access(
                    Some(&basic()),
                    &t,
                    &Presented {
                        header: hdr,
                        matched: Some(matched),
                        path,
                        query: None,
                        target_namespace: namespace_plugin_target(matched, path),
                        federated,
                    },
                    want,
                    NOW,
                )
            };
            const SURFACE: &str = "/namespaces/:name/plugins/:id/*rest";
            const ITEM: &str = "/namespaces/:name/plugins/:id";
            const LIST: &str = "/namespaces/:name/plugins";
            const CONSOLE: &str = "/namespaces/:name/plugin-console";
            const FRAME: &str = "/namespaces/:name/plugin-console/:id";

            // The plugin console pages sit behind the same wall.
            for (m, p) in [
                (CONSOLE, "/namespaces/team-a/plugin-console"),
                (FRAME, "/namespaces/team-a/plugin-console/obs"),
            ] {
                assert!(matches!(at(Some(&ns_view), None, m, p, AdminScope::View), Verdict::Allow(_)));
                let other = p.replace("team-a", "team-b");
                assert!(matches!(at(Some(&ns_admin), None, m, &other, AdminScope::View), Verdict::Forbidden(_)));
            }

            // Its own namespace: read the list and the plugin's pages.
            for (m, p) in [
                (LIST, "/namespaces/team-a/plugins"),
                (SURFACE, "/namespaces/team-a/plugins/obs/api/fleet"),
            ] {
                assert!(matches!(at(Some(&ns_view), None, m, p, AdminScope::View), Verdict::Allow(_)));
            }
            // Another namespace: refused, on every tier.
            for (m, p, want) in [
                (LIST, "/namespaces/team-b/plugins", AdminScope::View),
                (SURFACE, "/namespaces/team-b/plugins/obs/api/fleet", AdminScope::View),
                (ITEM, "/namespaces/team-b/plugins/obs", AdminScope::Admin),
            ] {
                assert!(matches!(at(Some(&ns_admin), None, m, p, want), Verdict::Forbidden(_)));
            }
            // Installing is CRUD tier: a view token cannot, an admin one can.
            let install = "/namespaces/team-a/plugins/obs";
            assert!(matches!(
                at(Some(&ns_view), None, ITEM, install, AdminScope::Admin),
                Verdict::Forbidden(_)
            ));
            assert!(matches!(
                at(Some(&ns_admin), None, ITEM, install, AdminScope::Admin),
                Verdict::Allow(_)
            ));
            // Fleet scope reaches any namespace; a deployment-list token none.
            assert!(matches!(
                at(Some(&fleet_hdr), None, ITEM, "/namespaces/team-b/plugins/obs", AdminScope::Admin),
                Verdict::Allow(_)
            ));
            assert!(matches!(
                at(Some(&scoped_hdr), None, LIST, "/namespaces/team-a/plugins", AdminScope::View),
                Verdict::Forbidden(_)
            ));

            // Admin in team-b and view in team-a must not post in team-a.
            let g = grant(&[("team-a", AdminScope::View), ("team-b", AdminScope::Admin)], false);
            let alerts = "/namespaces/team-a/plugins/obs/api/alerts";
            assert!(matches!(
                at(Some("Bearer eyJ.heyo.jwt"), Some(g.clone()), SURFACE, alerts, AdminScope::Admin),
                Verdict::Forbidden(_)
            ));
            assert!(matches!(
                at(Some("Bearer eyJ.heyo.jwt"), Some(g.clone()), SURFACE, alerts, AdminScope::View),
                Verdict::Allow(_)
            ));
            assert!(matches!(
                at(
                    Some("Bearer eyJ.heyo.jwt"),
                    Some(g),
                    SURFACE,
                    "/namespaces/team-b/plugins/obs/api/alerts",
                    AdminScope::Admin
                ),
                Verdict::Allow(_)
            ));
        }

        #[test]
        fn a_namespace_token_reaches_single_jobs_but_not_the_job_list() {
            let t = store();
            let hdr = format!("Bearer {}", mint_in_namespace(&t, AdminScope::Admin, "team-a"));
            let at = |matched: &str, path: &str| on(Some(&basic()), &t, Some(&hdr), matched, path, AdminScope::Admin);
            assert!(matches!(at("/jobs/:job_id", "/jobs/job-1"), Verdict::Allow(_)));
            assert!(matches!(at("/jobs", "/jobs"), Verdict::Forbidden(_)));
        }

        /// A namespace token narrowed to some of the namespace's deployments
        /// reaches the plugin pages but cannot install for the whole room.
        #[test]
        fn installing_needs_the_whole_namespace() {
            let t = store();
            let narrow = t
                .mint(
                    NewToken { tunnel: false,
                        fleet: false,
                        name: "narrow".into(),
                        admin: AdminScope::Admin,
                        namespace: Some("team-a".into()),
                        deployments: vec!["web".into()],
                        expires_in_secs: None,
                    },
                    NOW,
                )
                .unwrap()
                .1;
            let narrow = Caller::Token(t.verify(&narrow, NOW).unwrap());
            assert!(narrow.reaches_namespace("team-a"));
            assert!(refuse_unless_administers(Some(&narrow), "team-a").is_some());
            let whole = Caller::Token(
                t.verify(&mint_in_namespace(&t, AdminScope::Admin, "team-a"), NOW)
                    .unwrap(),
            );
            assert!(refuse_unless_administers(Some(&whole), "team-a").is_none());
            assert!(refuse_unless_administers(Some(&whole), "team-b").is_some());
            assert!(refuse_unless_administers(None, "team-a").is_none());
        }

        #[test]
        fn no_configured_credential_means_no_gate() {
            let t = store();
            let v = on(None, &t, None, "/deployments", "/deployments", AdminScope::Admin);
            assert!(matches!(allowed(v), Caller::Ungated));
        }

        #[test]
        fn basic_auth_still_works_and_is_unscoped() {
            let t = store();
            let auth = basic();
            let hdr = format!("Basic {}", b64_basic("admin", "hunter2"));

            let caller = allowed(on(
                Some(&auth),
                &t,
                Some(&hdr),
                "/deployments/:id/exec",
                "/deployments/anything/exec",
                AdminScope::Admin,
            ));
            assert!(matches!(caller, Caller::Operator));
            assert!(caller.may_touch("anything", None));
            assert!(caller.covers_fleet());
            assert!(
                caller.visible().is_none(),
                "the operator credential must not be narrowed"
            );
        }

        #[test]
        fn a_bearer_token_authenticates_where_basic_would() {
            let t = store();
            let secret = mint(&t, AdminScope::Admin, &["*"]);
            let hdr = format!("Bearer {secret}");
            let caller = allowed(on(
                Some(&basic()),
                &t,
                Some(&hdr),
                "/deployments",
                "/deployments",
                AdminScope::Admin,
            ));
            assert!(matches!(caller, Caller::Token(_)));
        }

        #[test]
        fn a_revoked_token_is_unauthorized_not_forbidden() {
            let t = store();
            let secret = mint(&t, AdminScope::Admin, &["*"]);
            let id = t.list()[0].id.clone();
            t.revoke(&id);

            let hdr = format!("Bearer {secret}");
            assert!(matches!(
                on(Some(&basic()), &t, Some(&hdr), "/deployments", "/deployments", AdminScope::Admin),
                Verdict::Unauthorized
            ));
        }

        #[test]
        fn garbage_credentials_are_unauthorized() {
            let t = store();
            let auth = basic();
            for header in [
                None,
                Some("Bearer applb_000000000000_nope"),
                Some("Bearer "),
                Some("Basic bm9wZTpub3Bl"),
                Some("applb_000000000000_nope"),
                Some("Token applb_000000000000_nope"),
            ] {
                assert!(
                    matches!(
                        on(Some(&auth), &t, header, "/deployments", "/deployments", AdminScope::Admin),
                        Verdict::Unauthorized
                    ),
                    "{header:?} should not authenticate",
                );
            }
        }

        #[test]
        fn a_view_token_reads_metrics_but_cannot_reach_the_crud_tier() {
            let t = store();
            let secret = mint(&t, AdminScope::View, &["*"]);
            let hdr = format!("Bearer {secret}");
            let auth = basic();

            allowed(on(Some(&auth), &t, Some(&hdr), "/metrics", "/metrics", AdminScope::View));

            let why = forbidden_because(on(
                Some(&auth),
                &t,
                Some(&hdr),
                "/deployments",
                "/deployments",
                AdminScope::Admin,
            ));
            assert!(why.contains("admin scope"), "{why}");
        }

        #[test]
        fn a_data_plane_only_token_cannot_read_the_admin_api_at_all() {
            let t = store();
            // `admin: none` — the token an application carries to get past its own
            // deployment's gate, and nothing more.
            let secret = mint(&t, AdminScope::None, &["sb-1"]);
            let hdr = format!("Bearer {secret}");
            let auth = basic();

            assert!(matches!(
                on(Some(&auth), &t, Some(&hdr), "/metrics", "/metrics", AdminScope::View),
                Verdict::Forbidden(_)
            ));
            assert!(matches!(
                on(Some(&auth), &t, Some(&hdr), "/deployments/:id/exec", "/deployments/sb-1/exec", AdminScope::Admin),
                Verdict::Forbidden(_)
            ));
        }

        #[test]
        fn a_scoped_token_reaches_its_own_deployment_and_no_other() {
            let t = store();
            let secret = mint(&t, AdminScope::Admin, &["sb-1"]);
            let hdr = format!("Bearer {secret}");
            let auth = basic();

            for route in [
                ("/deployments/:id", "/deployments/sb-1"),
                ("/deployments/:id/exec", "/deployments/sb-1/exec"),
                (
                    "/deployments/:id/operations",
                    "/deployments/sb-1/operations",
                ),
                (
                    "/deployments/:id/operations/:op_id",
                    "/deployments/sb-1/operations/op_1",
                ),
                ("/deployments/:id/files", "/deployments/sb-1/files"),
                ("/deployments/:id/transfers", "/deployments/sb-1/transfers"),
                (
                    "/deployments/:id/transfers/:tid",
                    "/deployments/sb-1/transfers/tr_1",
                ),
                (
                    "/deployments/:id/transfers/:tid/apply",
                    "/deployments/sb-1/transfers/tr_1/apply",
                ),
                ("/deployments/:id/shell", "/deployments/sb-1/shell"),
                ("/deployments/:id/scaling", "/deployments/sb-1/scaling"),
                ("/deployments/:id/stop", "/deployments/sb-1/stop"),
                ("/deployments/:id/start", "/deployments/sb-1/start"),
                ("/deployments/:id/restart", "/deployments/sb-1/restart"),
                ("/deployments/:id/jobs", "/deployments/sb-1/jobs"),
                (
                    "/deployments/:id/vms/:sandbox_id",
                    "/deployments/sb-1/vms/applb-x",
                ),
            ] {
                allowed(on(Some(&auth), &t, Some(&hdr), route.0, route.1, AdminScope::Admin));
            }

            let why = forbidden_because(on(
                Some(&auth),
                &t,
                Some(&hdr),
                "/deployments/:id/exec",
                "/deployments/sb-2/exec",
                AdminScope::Admin,
            ));
            assert!(why.contains("sb-2"), "the message should name the deployment: {why}");
        }

        #[test]
        fn a_scoped_token_is_refused_the_fleet_wide_routes() {
            let t = store();
            let secret = mint(&t, AdminScope::Admin, &["sb-1"]);
            let hdr = format!("Bearer {secret}");
            let auth = basic();

            // Creating deployments, reading the secret store and listing every job
            // are not about the one deployment this token was given.
            for route in [
                "/fleet",
                "/fleet-hosts",
                "/fleet-hosts/:host",
                "/fleet/deployments",
                "/fleet/gateways/:id/metrics",
                "/fleet/network",
                "/services",
                "/usage",
                "/control-plane/config",
                "/deployments",
                "/secrets",
                "/secrets/:id",
                "/jobs",
                "/jobs/:job_id",
                "/certs",
                "/tokens",
                "/tokens/:id",
            ] {
                assert!(
                    matches!(
                        on(Some(&auth), &t, Some(&hdr), route, route, AdminScope::Admin),
                        Verdict::Forbidden(_)
                    ),
                    "{route} should be refused a deployment-scoped token",
                );
            }
        }

        #[test]
        fn control_plane_configuration_requires_fleet_admin() {
            let t = store();
            let route = "/control-plane/config";
            let view = format!("Bearer {}", mint(&t, AdminScope::View, &["*"]));
            let admin = format!("Bearer {}", mint(&t, AdminScope::Admin, &["*"]));
            let namespace = format!("Bearer {}", mint_in_namespace(&t, AdminScope::Admin, "team-a"));
            for credential in [&view, &namespace] {
                assert!(matches!(on(Some(&basic()), &t, Some(credential), route, route, AdminScope::Admin), Verdict::Forbidden(_)));
            }
            assert!(matches!(on(Some(&basic()), &t, None, route, route, AdminScope::Admin), Verdict::Unauthorized));
            assert!(matches!(on(Some(&basic()), &t, Some(&admin), route, route, AdminScope::Admin), Verdict::Allow(_)));
        }

        /// Minting is how you escalate, so it must not be reachable by anything
        /// less than a fleet-wide admin token.
        #[test]
        fn a_scoped_token_cannot_mint_itself_a_wider_one() {
            let t = store();
            let secret = mint(&t, AdminScope::Admin, &["sb-1"]);
            let hdr = format!("Bearer {secret}");
            assert!(matches!(
                on(Some(&basic()), &t, Some(&hdr), "/tokens", "/tokens", AdminScope::Admin),
                Verdict::Forbidden(_)
            ));
        }

        /// Every route that can refuse a deployment refuses it in the same
        /// words, so a caller cannot tell "exists, not yours" from "never
        /// existed" by reading the body. The register path is the one that had
        /// to be brought into line: it decides partly from a deployment the
        /// caller cannot see, and it used to name the caller's *own* namespace
        /// in the refusal — which was both wrong and a tell that something
        /// invisible had been consulted.
        #[test]
        fn every_refusal_names_only_the_id_the_caller_supplied() {
            let t = store();
            let secret = t
                .mint(
                    NewToken { tunnel: false,
                        fleet: false,
                        name: "sam".into(),
                        admin: AdminScope::Admin,
                        namespace: Some("sam".into()),
                        deployments: Vec::new(),
                        expires_in_secs: None,
                    },
                    NOW,
                )
                .unwrap()
                .1;
            let hdr = format!("Bearer {secret}");

            // The gate's wording, for an id in somebody else's namespace and for
            // one that does not exist: the same sentence, naming only the id.
            for id in ["bob-web", "never-existed"] {
                let why = forbidden_because(on(
                    Some(&basic()),
                    &t,
                    Some(&hdr),
                    "/deployments/:id",
                    &format!("/deployments/{id}"),
                    AdminScope::Admin,
                ));
                assert_eq!(why, out_of_scope(id), "{id}");
                // Nothing about a namespace, the caller's or anyone's: a body
                // that mentions one is describing something unseen.
                assert!(!why.contains("namespace"), "{why}");
                assert!(!why.contains("sam"), "{why}");
            }

            // And the register path answers with that identical string, so
            // POST cannot be told apart from GET/PUT/DELETE by its body.
            assert_eq!(out_of_scope("bob-web"), out_of_scope("bob-web"));
            assert!(!out_of_scope("bob-web").contains("register"));
        }

        /// A namespace token's picker is its own room and nothing else, even
        /// before anything is in it. The registry answers "what is in a
        /// namespace"; only the token itself can answer "which namespace is
        /// mine", which is why an empty room still has to appear.
        #[test]
        fn a_namespace_token_sees_its_own_room_when_it_is_still_empty() {
            let t = store();
            let secret = t
                .mint(
                    NewToken { tunnel: false,
                        fleet: false,
                        name: "sam".into(),
                        admin: AdminScope::Admin,
                        namespace: Some("sam".into()),
                        // Empty, which for a namespace token means everything
                        // *there* rather than nothing — see `AppToken::namespace`.
                        deployments: Vec::new(),
                        expires_in_secs: None,
                    },
                    NOW,
                )
                .unwrap()
                .1;
            let hdr = format!("Bearer {secret}");
            let caller = allowed(on(
                Some(&basic()),
                &t,
                Some(&hdr),
                "/namespaces",
                "/namespaces",
                AdminScope::View,
            ));
            assert!(caller.confined(), "a namespace token is walled");
            assert_eq!(own_namespaces(Some(&caller)), ["sam".to_string()]);

            // And it is walled *out* of everyone else's, which is the whole
            // point: bob's deployments are invisible whatever they are called.
            assert!(caller.may_view("web", "sam"));
            assert!(!caller.may_view("web", "bob"));
            assert!(!caller.reaches_namespace("bob"));
        }

        /// The unconfined callers carry no room of their own, so the index is
        /// whatever the registry shows them — inventing a namespace here would
        /// be inventing a confinement.
        #[test]
        fn an_unconfined_caller_carries_no_namespace_of_its_own() {
            let t = store();
            let fleet = format!("Bearer {}", mint(&t, AdminScope::Admin, &["*"]));
            let scoped = format!("Bearer {}", mint(&t, AdminScope::View, &["sb-1"]));
            for hdr in [&fleet, &scoped] {
                let caller = allowed(on(
                    Some(&basic()),
                    &t,
                    Some(hdr),
                    "/namespaces",
                    "/namespaces",
                    AdminScope::View,
                ));
                assert!(own_namespaces(Some(&caller)).is_empty());
            }
            assert!(own_namespaces(Some(&Caller::Operator)).is_empty());
            assert!(own_namespaces(Some(&Caller::Ungated)).is_empty());
            assert!(own_namespaces(None).is_empty());

            // A deployment-scoped token is not confined: its wall is a list of
            // ids, and it still narrows `/namespaces` through `may_view`.
            let caller = allowed(on(
                Some(&basic()),
                &t,
                Some(&scoped),
                "/namespaces",
                "/namespaces",
                AdminScope::View,
            ));
            assert!(!caller.confined());
            assert!(caller.may_view("sb-1", "anything"));
            assert!(!caller.may_view("sb-9", "anything"));
        }

        #[test]
        fn metrics_narrows_itself_rather_than_refusing_a_scoped_token() {
            let t = store();
            let secret = mint(&t, AdminScope::View, &["sb-1", "sb-2"]);
            let hdr = format!("Bearer {secret}");

            let caller = allowed(on(
                Some(&basic()),
                &t,
                Some(&hdr),
                "/metrics",
                "/metrics",
                AdminScope::View,
            ));
            assert_eq!(
                caller.visible().expect("a scoped token narrows the answer"),
                ["sb-1".to_string(), "sb-2".to_string()],
            );
        }

        #[test]
        fn a_fleet_scoped_token_narrows_nothing() {
            let t = store();
            let secret = mint(&t, AdminScope::View, &["*"]);
            let hdr = format!("Bearer {secret}");
            let caller = allowed(on(
                Some(&basic()),
                &t,
                Some(&hdr),
                "/metrics",
                "/metrics",
                AdminScope::View,
            ));
            assert!(caller.visible().is_none());
        }

        #[test]
        fn a_query_token_works_on_the_shell_route_and_nowhere_else() {
            let t = store();
            let secret = mint(&t, AdminScope::Admin, &["sb-1"]);
            let auth = basic();
            let query = format!("cols=80&app_token={secret}&rows=24");

            // The one route a browser cannot send a header to.
            let v = decide_access(
                Some(&auth),
                &t,
                &Presented {
                    header: None,
                    matched: Some("/deployments/:id/shell"),
                    path: "/deployments/sb-1/shell",
                    query: Some(&query),
                    target_namespace: None,
                federated: None,
                },
                AdminScope::Admin,
                NOW,
            );
            assert!(matches!(allowed(v), Caller::Token(_)));

            // Everywhere else it is not a credential at all, because everywhere
            // else can use a header — and a token in a URL lands in access logs.
            for (matched, path) in [
                ("/deployments/:id/exec", "/deployments/sb-1/exec"),
                ("/deployments/:id", "/deployments/sb-1"),
                ("/metrics", "/metrics"),
            ] {
                assert!(
                    matches!(
                        decide_access(
                            Some(&auth),
                            &t,
                            &Presented {
                                header: None,
                                matched: Some(matched),
                                path,
                                query: Some(&query),
                                target_namespace: None,
                            federated: None,
                            },
                            AdminScope::Admin,
                            NOW,
                        ),
                        Verdict::Unauthorized
                    ),
                    "{matched} must not accept a credential in the query string",
                );
            }
        }

        #[test]
        fn the_query_token_still_has_to_be_in_scope() {
            let t = store();
            let secret = mint(&t, AdminScope::Admin, &["sb-1"]);
            let query = format!("app_token={secret}");
            assert!(matches!(
                decide_access(
                    Some(&basic()),
                    &t,
                    &Presented {
                        header: None,
                        matched: Some("/deployments/:id/shell"),
                        path: "/deployments/sb-2/shell",
                        query: Some(&query),
                        target_namespace: None,
                    federated: None,
                    },
                    AdminScope::Admin,
                    NOW,
                ),
                Verdict::Forbidden(_)
            ));
        }

        #[test]
        fn an_expired_token_stops_working_without_anyone_revoking_it() {
            let t = store();
            let secret = t
                .mint(
                    NewToken { tunnel: false,
                        fleet: false,
                        name: "short".into(),
                        admin: AdminScope::Admin,
                        namespace: None,
                        deployments: vec!["*".into()],
                        expires_in_secs: Some(60),
                    },
                    NOW,
                )
                .unwrap()
                .1;
            let hdr = format!("Bearer {secret}");
            let auth = basic();
            let at = |now| {
                decide_access(
                    Some(&auth),
                    &t,
                    &Presented {
                        header: Some(&hdr),
                        matched: Some("/deployments"),
                        path: "/deployments",
                        query: None,
                        target_namespace: None,
                    federated: None,
                    },
                    AdminScope::Admin,
                    now,
                )
            };
            assert!(matches!(at(NOW + 59), Verdict::Allow(_)));
            assert!(matches!(at(NOW + 60), Verdict::Unauthorized));
        }

        /// The id is read positionally out of the real path, so this pins the
        /// assumption that every deployment route is `/deployments/:id/…`.
        #[test]
        fn the_deployment_is_read_off_the_matched_route() {
            assert_eq!(
                deployment_of("/deployments/:id/exec", "/deployments/sb-1/exec"),
                Some("sb-1")
            );
            assert_eq!(
                deployment_of("/deployments/:id", "/deployments/sb-1"),
                Some("sb-1")
            );
            assert_eq!(
                deployment_of("/deployments/:id/vms/:sandbox_id", "/deployments/sb-1/vms/x"),
                Some("sb-1")
            );
            // Not a deployment route, however much the path looks like one.
            assert_eq!(deployment_of("/deployments", "/deployments"), None);
            assert_eq!(deployment_of("/jobs/:job_id", "/jobs/deployments"), None);
            assert_eq!(deployment_of("/metrics", "/metrics"), None);
        }

        #[test]
        fn bearer_parsing_is_exact() {
            assert_eq!(bearer(Some("Bearer abc")), Some("abc"));
            assert_eq!(bearer(Some("Bearer  abc ")), Some("abc"));
            assert_eq!(bearer(Some("bearer abc")), None, "the scheme is case-sensitive here");
            assert_eq!(bearer(Some("Bearer")), None);
            assert_eq!(bearer(Some("Bearer ")), None);
            assert_eq!(bearer(Some("Basic abc")), None);
            assert_eq!(bearer(None), None);
        }
    }

    /// Basic credentials as the header value they must produce, for the gate
    /// tests. Deliberately re-derived rather than reusing `DashboardAuth`'s own
    /// encoding, so a change to that encoding fails a test instead of silently
    /// agreeing with itself.
    fn b64_basic(user: &str, password: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    }

    #[test]
    fn ct_eq_matches_std_eq() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"ab", b"abc"));
    }

    #[test]
    fn the_alert_tile_counts_only_the_alerts_the_caller_and_namespace_can_see() {
        let alert = |deployment: Option<&str>, severity: crate::siem::Severity| crate::siem::Alert {
            id: 0, identity: Default::default(), ts: 0, last_ts: 0, rule: "auth.bruteforce",
            severity, title: String::new(),
            client: None, deployment: deployment.map(str::to_string), path: None, technique: None,
            count: 1, ecs: None, bot: None,
        };
        use crate::siem::Severity::{Critical, High, Low};
        let alerts = [
            alert(Some("other-app"), Critical),
            alert(Some("other-app"), Low),
            alert(None, High),
            alert(Some("mine"), High),
            alert(Some("mine-too"), Low),
        ];
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // No limits: every attributed alert. (The unfiltered operator tile does
        // not come here; it reads the ring's own totals, unattributed included.)
        assert_eq!(count_visible_alerts(&alerts, None, None), (4, 2));
        // A brand-new namespace with no deployments sees nothing at all.
        assert_eq!(count_visible_alerts(&alerts, None, Some(&[])), (0, 0));
        assert_eq!(count_visible_alerts(&alerts, Some(&[]), None), (0, 0));
        // A namespace sees its own deployments' alerts, never another's or the unattributed.
        let mine = ids(&["mine", "mine-too"]);
        assert_eq!(count_visible_alerts(&alerts, Some(&mine), Some(&mine)), (2, 1));
        assert_eq!(count_visible_alerts(&alerts, Some(&ids(&["mine"])), Some(&mine)), (1, 1));
    }
}

/// Wire-contract fixtures for the clients that re-declare these types.
/// A child module rather than part of `mod tests` above, because it needs to see
/// the private response structs and nothing else in this file needs to see it.
#[cfg(test)]
#[path = "wire_golden.rs"]
pub(crate) mod wire_golden;
