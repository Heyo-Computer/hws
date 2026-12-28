//! One admin API across the fleet (`docs/design/fleet-shared-state.md`,
//! "One admin API"): any member's admin listener answers any admin call.
//!
//! **What moves.** A call that acts where a deployment runs — anything under
//! `/deployments/:id/` for a deployment this host does not run, an operation,
//! transfer or job another host minted, a VM another host holds, a plugin
//! another host is home to — is forwarded **once** to the host that owns it,
//! and its answer is streamed back (WebSocket upgrades included). Fleet state
//! (namespaces, secrets, tokens, …) is written wherever the call lands, as
//! before. Listing calls (`GET /deployments`, `GET /metrics`, one `spread`
//! deployment) ask every live member in parallel and merge what they say.
//!
//! **How a hop reaches a peer's admin API.** The same way a tenant hop
//! reaches a peer (`fleet_hop`): HTTPS to the peer's `APP_LB_FLEET_ADDRESS`
//! on 443, carrying `x-heyo-fleet-hop` and the sealed peer token. Its `Host`
//! (and SNI) is a name the peer routes to *its own* admin deployment — the
//! shared admin name the client used when the peer routes it, else a route of
//! the peer's admin deployment as the fleet's registry shows it, else
//! `APP_LB_FLEET_ADMIN_HOST`. So the admin port is never exposed: the peer's
//! ingress admits the hop by its token, runs its edge checks, and passes the
//! hop headers through to its admin listener only (`request_control`), which
//! checks the token again in constant time.
//!
//! **Trust.** The token says only "a fleet member sent this". The home host
//! re-authorizes the caller's own credential (`Authorization`, cookies —
//! tokens are fleet state), so a token without reach is refused there. A
//! forwarded call is never forwarded again: a hop that would need another
//! answers 503.

use crate::fleet_hop::{CLIENT_SEAL, FleetHop, HOP, Inbound, TOKEN};
use crate::fleet_pg::{HostFacts, HostRow};
use crate::fleet_sync::Fleet;
use crate::registry::Registry;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Which host answered a forwarded call.
pub const SERVED_BY: &str = "x-heyo-fleet-served-by";
/// A merged answer missing some member's part: `1`.
pub const PARTIAL: &str = "x-heyo-fleet-partial";
/// The members a merged answer is missing, comma separated.
pub const UNREACHABLE: &str = "x-heyo-fleet-unreachable";
/// The client, as this host's ingress saw it, on a request it passes to the
/// admin listener. Set by the ingress only (it removes any a client sent).
pub const CLIENT: &str = "x-heyo-fleet-client";
pub const ADMIN_HOST_ENV: &str = "APP_LB_FLEET_ADMIN_HOST";
pub const DRIVERS_ENV: &str = "APP_LB_FLEET_DRIVERS";
pub const BUILDS_IMAGES_ENV: &str = "APP_LB_FLEET_BUILDS_IMAGES";
pub const FANOUT_TIMEOUT_ENV: &str = "APP_LB_FLEET_FANOUT_TIMEOUT_MS";
const DEFAULT_FANOUT_TIMEOUT: Duration = Duration::from_millis(3000);
/// The driver a spec that names none boots with.
const DEFAULT_DRIVER: &str = "firecracker";
/// The largest body read to place a deployment or find the VM it names.
const MAX_PEEK: usize = 16 << 20;
/// The largest answer merged from one member.
const MAX_MERGE: usize = 64 << 20;

// ---- host-scoped ids ------------------------------------------------------

static ID_HOST: OnceLock<String> = OnceLock::new();

/// Between a minting host's name and the id it minted. Never in a fleet host
/// name, an id app-lb mints, or base64url.
pub const ID_SEP: char = '~';

/// In fleet mode: prefix the ids this host mints (operations, transfers,
/// jobs) with its name, so another member can send a call naming one here.
pub fn set_id_host(host: &str) {
    let _ = ID_HOST.set(host.to_string());
}

/// `id`, scoped to this host in fleet mode; unchanged on a single server.
pub fn scoped(id: String) -> String {
    match ID_HOST.get() {
        Some(host) => format!("{host}{ID_SEP}{id}"),
        None => id,
    }
}

/// The host that minted `id`, if it is host-scoped. An id from before ids
/// were scoped names none, and is this host's.
pub fn owner_of(id: &str) -> Option<&str> {
    let (host, rest) = id.split_once(ID_SEP)?;
    (!rest.is_empty() && crate::config::is_valid_fleet_host(host)).then_some(host)
}

// ---- routing --------------------------------------------------------------

/// What an admin call is about, as far as where it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Fleet state, or a host-local surface: answered here.
    Local,
    /// Acts where deployment `id` runs.
    Deployment {
        id: String,
        /// A VM it names in its path or query.
        vm: Option<String>,
        /// The host that minted an operation or transfer id it names.
        owner: Option<String>,
        /// It may name a VM in its JSON body (`sandbox_id`).
        body_vm: bool,
    },
    /// An id a host minted, outside a deployment: `/jobs/:id`, `/transfers/:token`.
    Owned(Option<String>),
    /// Acts where plugin `id` runs.
    Plugin(String),
    /// Reads the central collector, or the deployment's per-host collector.
    ObsLogs { id: String, vm: Option<String> },
    /// `POST /deployments`: a new deployment is placed.
    Register,
    /// `GET /deployments`.
    List,
    /// `GET /metrics`.
    Metrics,
}

/// Whether the query string sets `key` to exactly `value`.
fn query_has(query: Option<&str>, key: &str, value: &str) -> bool {
    query.is_some_and(|q| form_urlencoded::parse(q.as_bytes()).any(|(k, v)| k == key && v == value))
}

pub fn classify(method: &Method, path: &str, query: Option<&str>) -> Route {
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    let query_vm = || {
        query.and_then(|q| {
            form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == "sandbox_id")
                .map(|(_, v)| v.into_owned())
                .filter(|v| !v.is_empty())
        })
    };
    match segs.as_slice() {
        ["deployments"] if method == Method::GET => Route::List,
        ["deployments"] if method == Method::POST => Route::Register,
        // `scope=host` asks for this host's own answer, as a fleet hop gets
        // it: a per-host collector (app-obs with `APP_OBS_SCOPE=host`) keeps
        // this member's share of the history, and the merged answer keeps
        // only the first member's figures for a spread deployment.
        ["metrics"] if method == Method::GET && query_has(query, "scope", "host") => Route::Local,
        ["metrics"] if method == Method::GET => Route::Metrics,
        // The erasure handler admits this shard request only from a verified
        // peer, then re-authorizes the original caller. It must never recurse.
        ["deployments", _, "erasure"] if method == Method::POST && query_has(query, "scope", "host") => Route::Local,
        ["deployments", id] => Route::Deployment { id: id.to_string(), vm: None, owner: None, body_vm: false },
        ["deployments", id, rest @ ..] => {
            let vm = match rest {
                ["vms" | "adoptions" | "disks", sandbox, ..] => Some(sandbox.to_string()),
                _ => query_vm(),
            };
            let owner = match rest {
                ["operations" | "transfers", op, ..] => owner_of(op).map(str::to_string),
                _ => None,
            };
            let body_vm = method == Method::POST && matches!(rest, ["exec"] | ["operations"] | ["transfers"]);
            Route::Deployment { id: id.to_string(), vm, owner, body_vm }
        }
        ["jobs", job, ..] | ["transfers", job, ..] => Route::Owned(owner_of(job).map(str::to_string)),
        // One member's own app-obs, read through its app-lb: the member named
        // in the path answers, so a per-host collector can ask its peers for
        // their share of a fleet-wide query without any of them listening
        // beyond loopback. Answered there, never fanned out or forwarded on.
        ["fleet", "obs", host, _, ..] if method == Method::GET => Route::Owned(Some(host.to_string())),
        // The configured collector topology decides where stored logs live.
        // Keep the namespace path and credential intact across the hop.
        ["namespaces", _, "plugins", "obs", "api", "deployments", id, "logs"]
            if method == Method::GET => Route::ObsLogs {
                id: id.to_string(), vm: query_vm(),
            },
        ["api", "plugins", id, ..] => Route::Plugin(id.to_string()),
        ["namespaces", _, "plugins", id] if method != Method::GET => Route::Plugin(id.to_string()),
        ["namespaces", _, "plugins", id, _, ..] => Route::Plugin(id.to_string()),
        _ => Route::Local,
    }
}

// ---- the forwarder --------------------------------------------------------

/// How a peer's admin API is reached.
#[derive(Debug, Clone)]
enum Peers {
    /// Production: its ingress, by a name it routes to its admin listener.
    Ingress { admin_host: Option<String> },
    /// Tests: straight to each host's admin listener at a base URL.
    #[cfg(test)]
    Direct(HashMap<String, String>),
}

/// One fleet member's admin API, ready to call.
struct Target {
    base: String,
    host_header: Option<String>,
    client: reqwest::Client,
}

pub struct FleetAdmin {
    host: String,
    hop: Arc<FleetHop>,
    fleet: Arc<Fleet>,
    registry: Arc<Registry>,
    plugins: Arc<crate::plugins::PluginHost>,
    admin_addr: String,
    fanout_timeout: Duration,
    peers: Peers,
    clients: Mutex<HashMap<(String, SocketAddr), reqwest::Client>>,
    /// This host's facts and capacity as last computed, for placing on
    /// itself without waiting for its own heartbeat to come back.
    local_facts: Mutex<Option<HostFacts>>,
    local_capacity: Mutex<Option<crate::fleet_pg::Capacity>>,
    /// Homes this host chose in the last [`PLACED_WINDOW`], counted as VMs
    /// on those hosts until their own reports catch up, so a burst of
    /// registrations does not pile onto the host that looked emptiest.
    placed: Mutex<Vec<(String, std::time::Instant)>>,
}

impl std::fmt::Debug for FleetAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetAdmin").field("host", &self.host).finish_non_exhaustive()
    }
}

fn error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (status, axum::Json(json!({ "error": message.into(), "code": code }))).into_response()
}

const HOP_BY_HOP: &[&str] = &[
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
    "te", "trailer", "transfer-encoding", "upgrade", "host",
];

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.get(header::UPGRADE).is_some()
        && headers
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
}

impl FleetAdmin {
    pub fn new(
        host: &str,
        hop: Arc<FleetHop>,
        fleet: Arc<Fleet>,
        registry: Arc<Registry>,
        plugins: Arc<crate::plugins::PluginHost>,
        admin_addr: &str,
    ) -> Self {
        let fanout_timeout = std::env::var(FANOUT_TIMEOUT_ENV)
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .map_or(DEFAULT_FANOUT_TIMEOUT, Duration::from_millis);
        let admin_host = std::env::var(ADMIN_HOST_ENV)
            .ok()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty());
        Self {
            host: host.to_string(),
            hop,
            fleet,
            registry,
            plugins,
            admin_addr: admin_addr.to_string(),
            fanout_timeout,
            peers: Peers::Ingress { admin_host },
            clients: Mutex::new(HashMap::new()),
            local_facts: Mutex::new(None),
            local_capacity: Mutex::new(None),
            placed: Mutex::new(Vec::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn direct(mut self, peers: HashMap<String, String>) -> Self {
        self.peers = Peers::Direct(peers);
        self.fanout_timeout = Duration::from_millis(1500);
        self
    }

    pub fn set_local_facts(&self, facts: HostFacts) {
        *self.local_facts.lock().unwrap() = Some(facts);
    }

    pub fn set_local_capacity(&self, capacity: Option<crate::fleet_pg::Capacity>) {
        *self.local_capacity.lock().unwrap() = capacity;
    }

    /// What a request's hop headers say.
    pub fn inbound(&self, headers: &HeaderMap) -> Inbound {
        self.hop.inbound(headers)
    }

    // -- where things are --

    /// The host that runs a deployment this host does not.
    fn home_of(&self, spec: &crate::config::DeploymentSpec) -> Result<String, String> {
        let placement = spec.placement.as_ref();
        if let Some(home) = placement.and_then(|p| p.home.clone()) {
            return Ok(home);
        }
        // A spread deployment that excludes this host: a member it runs on.
        if let Some(p) = crate::fleet_placement::placer()
            && let Some(h) = p.peer_ready(&spec.id).or_else(|| p.peer_targeted(&spec.id))
        {
            return Ok(h);
        }
        self.fleet
            .live_members()
            .into_iter()
            .map(|m| m.host)
            .find(|h| h != &self.host && placement.is_none_or(|p| p.includes(h)))
            .ok_or_else(|| format!("no live fleet host runs {}", spec.id))
    }

    /// The host that holds VM `sandbox`, as members last published it.
    pub fn vm_host(&self, sandbox: &str) -> Option<String> {
        if self.local_facts.lock().unwrap().as_ref().is_some_and(|f| f.vms.contains_key(sandbox)) {
            return Some(self.host.clone());
        }
        self.fleet
            .live_members()
            .into_iter()
            .find(|m| m.facts.as_ref().is_some_and(|f| f.vms.contains_key(sandbox)))
            .map(|m| m.host)
            .or_else(|| crate::disk_tombstone::get(&self.registry,sandbox).ok().flatten()
                .and_then(|record| record.controller_host))
    }

    /// Where a deployment-scoped call runs: `None` here.
    #[allow(clippy::result_large_err)]
    fn deployment_target(&self, id: &str, vm: Option<&str>, owner: Option<&str>) -> Result<Option<String>, Response> {
        let elsewhere = |h: &str| (h != self.host).then(|| h.to_string());
        if let Some(record)=vm.and_then(|sandbox|crate::disk_tombstone::get(&self.registry,sandbox).ok().flatten())
            .filter(|record|record.deployment==id) {
            if let Some(host)=record.controller_host {return Ok(elsewhere(&host));}
        }
        if let Some(d) = self.registry.get(id) {
            if let Some(owner) = owner {
                return Ok(elsewhere(owner));
            }
            // Only a spread deployment has VMs on other hosts.
            if crate::fleet_placement::spreads(&d.spec)
                && let Some(host) = vm.and_then(|v| self.vm_host(v))
            {
                return Ok(elsewhere(&host));
            }
            return Ok(None);
        }
        let Some(spec) = self.registry.foreign().get(id).cloned() else {
            // Unknown anywhere: answered here, 404 as ever.
            return Ok(None);
        };
        if let Some(owner) = owner {
            return Ok(elsewhere(owner));
        }
        if let Some(host) = vm.and_then(|v| self.vm_host(v)) {
            return Ok(elsewhere(&host));
        }
        match self.home_of(&spec) {
            Ok(home) => Ok(elsewhere(&home)),
            Err(e) => Err(error(StatusCode::SERVICE_UNAVAILABLE, "fleet_home_unreachable", e)),
        }
    }

    /// This member's name in the fleet (`APP_LB_FLEET_HOST`).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Every known peer, including offline members and explicitly placed
    /// homes no longer in membership. None may disappear from an erasure report.
    pub fn erasure_peers(&self) -> Result<Vec<String>, &'static str> {
        if !self.hop.forwards() { return Err("fleet forwarding is disabled"); }
        let mut hosts = self.fleet.known_hosts();
        hosts.extend(self.registry.all_specs().iter().filter_map(|spec|
            spec.placement.as_ref().and_then(|p| p.home.clone())));
        hosts.retain(|host| host != &self.host);
        hosts.sort();
        hosts.dedup();
        Ok(hosts)
    }

    fn plugin_target(&self, id: &str) -> Option<String> {
        self.plugins.home_of(id).filter(|h| h != &self.host)
    }

    #[allow(clippy::result_large_err)]
    fn obs_target(&self, id: &str, vm: Option<&str>) -> Result<Option<String>, Response> {
        match self.plugins.home_of("obs") {
            Some(home) => Ok((home != self.host).then_some(home)),
            None => self.deployment_target(id, vm, None),
        }
    }

    // -- the middleware --

    /// Whether this call may leave this host — be forwarded, or fan out to
    /// every member — so must first show a credential this host recognizes.
    ///
    /// Forwarding sits outside this host's auth layers on purpose (the home
    /// host runs them itself), so without this an anonymous `GET /metrics`
    /// would cost every member a request, and a `POST /deployments` would be
    /// read (16 MiB) and sent on, before anything refused it. Tier and scope
    /// stay the home host's to judge; only "no credential at all" stops here.
    /// A hop (already checked by the member that sent it), a call answered
    /// here, and the routes whose path *is* the credential — a one-time
    /// transfer URL, a plugin's machine routes — never need one.
    pub fn may_leave(&self, req: &Request<Body>) -> bool {
        if !self.hop.forwards() || self.inbound(req.headers()) != Inbound::None {
            return false;
        }
        let path = req.uri().path();
        match classify(req.method(), path, req.uri().query()) {
            Route::Local => false,
            Route::Owned(_) => !path.trim_start_matches('/').starts_with("transfers/"),
            Route::Plugin(id) => !path.trim_start_matches('/').starts_with(&format!("api/plugins/{id}/machine")),
            _ => true,
        }
    }

    /// Answer one admin call: here, by forwarding it once, or by asking
    /// every member.
    pub async fn handle(self: &Arc<Self>, req: Request<Body>, next: axum::middleware::Next) -> Response {
        match self.inbound(req.headers()) {
            Inbound::Refused => {
                tracing::warn!("refused an admin fleet hop without the fleet's token");
                return error(StatusCode::FORBIDDEN, "fleet_hop_refused", "fleet hop refused");
            }
            Inbound::Valid { origin, .. } => return self.hop_in(&origin, req, next).await,
            Inbound::None => {}
        }
        // Forwarding is the tenant hop's switch too (`APP_LB_FLEET_FORWARD`).
        if !self.hop.forwards() {
            return next.run(req).await;
        }
        let route = classify(req.method(), req.uri().path(), req.uri().query());
        match route {
            Route::Local => next.run(req).await,
            Route::List => self.fan_out(req, next, Merge::List, None).await,
            Route::Metrics => self.fan_out(req, next, Merge::Metrics, None).await,
            Route::Owned(owner) => match owner.filter(|h| h != &self.host) {
                Some(host) => self.forward(&host, req).await,
                None => next.run(req).await,
            },
            Route::Plugin(id) => match self.plugin_target(&id) {
                Some(host) => self.forward(&host, req).await,
                None => next.run(req).await,
            },
            Route::ObsLogs { id, vm } => match self.obs_target(&id, vm.as_deref()) {
                Ok(Some(host)) => self.forward(&host, req).await,
                Ok(None) => next.run(req).await,
                Err(response) => response,
            },
            Route::Register => self.place(None, req, next).await,
            Route::Deployment { id, vm, owner, body_vm } => {
                let known = self.registry.get(&id).is_some() || self.registry.foreign().contains_key(&id);
                if req.method() == Method::PUT && !known && req.uri().path().trim_matches('/').split('/').count() == 2 {
                    // A PUT that creates: placed like a register.
                    return self.place(Some(id), req, next).await;
                }
                let (req, vm) = if body_vm && vm.is_none() && self.registry.get(&id).is_some_and(|d| crate::fleet_placement::spreads(&d.spec)) {
                    match peek_sandbox(req).await {
                        Ok(peeked) => peeked,
                        Err(r) => return r,
                    }
                } else {
                    (req, vm)
                };
                match self.deployment_target(&id, vm.as_deref(), owner.as_deref()) {
                    Err(r) => r,
                    Ok(Some(host)) => self.forward(&host, req).await,
                    Ok(None) => {
                        let spread = (req.method() == Method::GET
                            && req.uri().path().trim_matches('/').split('/').count() == 2)
                            .then(|| self.registry.get(&id))
                            .flatten()
                            .filter(|d| crate::fleet_placement::spreads(&d.spec));
                        match spread {
                            Some(d) => {
                                let placement = d.spec.placement.clone();
                                self.fan_out(req, next, Merge::One, placement.as_ref()).await
                            }
                            None => next.run(req).await,
                        }
                    }
                }
            }
        }
    }

    /// A call another member forwarded: answered here and nowhere else.
    async fn hop_in(&self, origin: &str, req: Request<Body>, next: axum::middleware::Next) -> Response {
        let route = classify(req.method(), req.uri().path(), req.uri().query());
        let onward = match &route {
            Route::Deployment { id, vm, owner, .. } => self.deployment_target(id, vm.as_deref(), owner.as_deref()).ok().flatten(),
            Route::ObsLogs { id, vm } => self.obs_target(id, vm.as_deref()).ok().flatten(),
            Route::Owned(owner) => owner.clone().filter(|h| h != &self.host),
            Route::Plugin(id) => self.plugin_target(id),
            _ => None,
        };
        if let Some(host) = onward {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "fleet_hop_loop",
                format!("forwarded here by {origin}, but this runs on {host}; a fleet hop is never forwarded again"),
            );
        }
        next.run(req).await
    }

    // -- placement --

    /// Place a new deployment (`POST /deployments`, or a `PUT` that creates).
    async fn place(self: &Arc<Self>, put_id: Option<String>, req: Request<Body>, next: axum::middleware::Next) -> Response {
        let (mut parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, MAX_PEEK).await {
            Ok(b) => b,
            Err(_) => return error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", "deployment spec too large"),
        };
        let rebuilt = |parts: axum::http::request::Parts, bytes: bytes::Bytes| Request::from_parts(parts, Body::from(bytes));
        // Whatever does not parse is the handler's to refuse.
        let Ok(mut spec) = serde_json::from_slice::<Value>(&bytes) else {
            return next.run(rebuilt(parts, bytes)).await;
        };
        let id = put_id.or_else(|| spec.get("id").and_then(Value::as_str).map(str::to_string));
        if let Some(id) = &id {
            if self.registry.get(id).is_some() {
                return next.run(rebuilt(parts, bytes)).await;
            }
            if let Some(theirs) = self.registry.foreign().get(id).cloned() {
                // A replace goes to the host that runs it.
                return match self.home_of(&theirs) {
                    Ok(home) if home != self.host => self.forward(&home, rebuilt(parts, bytes)).await,
                    Ok(_) => next.run(rebuilt(parts, bytes)).await,
                    Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, "fleet_home_unreachable", e),
                };
            }
        }
        let builds = spec_builds(&spec);
        let Some(driver) = spec_driver(&spec) else {
            // Not a VM pool (static upstreams, a site, a tunnel): its upstreams
            // and files are this host's, so it stays here.
            return next.run(rebuilt(parts, bytes)).await;
        };
        let members = self.members_with_me();
        let decision = match spec.get("placement").filter(|p| !p.is_null()) {
            None => match choose_home_with(&self.host, &members, &driver, builds, &self.recent_placements(), random_unit()) {
                Ok(home) => {
                    self.placed.lock().unwrap().push((home.clone(), std::time::Instant::now()));
                    spec["placement"] = json!({ "mode": "pinned", "home": home });
                    tracing::info!(deployment = ?id, %home, %driver, "placed a new deployment by driver and capacity");
                    Ok(home)
                }
                Err(e) => Err(error(StatusCode::CONFLICT, "no_capable_host", e)),
            },
            Some(placement) => check_explicit(&self.host, &members, placement, &driver, builds)
                .map_err(|e| error(StatusCode::CONFLICT, "driver_unsupported", e)),
        };
        let home = match decision {
            Ok(home) => home,
            Err(r) => return r,
        };
        let bytes = bytes::Bytes::from(serde_json::to_vec(&spec).expect("a parsed spec serializes"));
        parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
        if home == self.host {
            return next.run(rebuilt(parts, bytes)).await;
        }
        let placed: Option<crate::config::DeploymentSpec> = serde_json::from_slice(&bytes).ok();
        let response = self.forward(&home, rebuilt(parts, bytes)).await;
        if response.status().is_success()
            && let Some(mut placed) = placed
        {
            placed.normalize();
            self.registry.note_foreign(placed);
        }
        response
    }

    /// Homes chosen here in the last [`PLACED_WINDOW`], per host.
    fn recent_placements(&self) -> HashMap<String, u32> {
        let mut placed = self.placed.lock().unwrap();
        placed.retain(|(_, at)| at.elapsed() < PLACED_WINDOW);
        let mut counts = HashMap::new();
        for (host, _) in placed.iter() {
            *counts.entry(host.clone()).or_insert(0) += 1;
        }
        counts
    }

    /// Every member's row, with this host's own facts as freshly computed.
    fn members_with_me(&self) -> Vec<HostRow> {
        let mut members = self.fleet.live_members();
        let mine = self.local_facts.lock().unwrap().clone();
        let my_capacity = *self.local_capacity.lock().unwrap();
        match members.iter_mut().find(|m| m.host == self.host) {
            Some(me) => {
                if mine.is_some() {
                    me.facts = mine;
                }
                if my_capacity.is_some() {
                    me.capacity = my_capacity;
                }
            }
            None => members.push(HostRow {
                host: self.host.clone(),
                address: None,
                state: self
                    .fleet
                    .member(&self.host)
                    .map(|m| m.state)
                    .unwrap_or_else(|| crate::fleet_placement::ACTIVE.to_string()),
                boot_id: String::new(),
                age_secs: 0.0,
                capacity: my_capacity,
                facts: mine,
            }),
        }
        members
    }

    // -- the hop --

    /// How to reach `host`'s admin API.
    async fn target(&self, host: &str, original_host: Option<&str>) -> Result<Target, String> {
        match &self.peers {
            #[cfg(test)]
            Peers::Direct(map) => {
                if self.fleet.live_member(host).is_none() {
                    return Err(format!("home host {host} unreachable: the deployment's home host is not a live fleet member"));
                }
                let base = map.get(host).ok_or_else(|| format!("home host {host} unreachable: not a fleet member"))?;
                let client = self.client(host, "127.0.0.1:1".parse().unwrap(), None)?;
                Ok(Target { base: base.clone(), host_header: None, client })
            }
            Peers::Ingress { admin_host } => {
                let address = self.hop.address_of(host).await.map_err(|e| format!("home host {host} unreachable: {e}"))?;
                let name = self.admin_name(host, original_host, admin_host.as_deref()).ok_or_else(|| {
                    format!(
                        "home host {host} has no admin route this host knows: give its host-scoped admin \
                         deployment the shared admin name, or set {ADMIN_HOST_ENV}"
                    )
                })?;
                let client = self.client(&name, address, Some(address))?;
                Ok(Target { base: format!("https://{name}"), host_header: Some(name), client })
            }
        }
    }

    /// The name `peer` routes to its own admin listener: the one the client
    /// used, if `peer`'s admin deployment has it, else that deployment's
    /// first exact route, else the configured shared admin name.
    fn admin_name(&self, peer: &str, original_host: Option<&str>, configured: Option<&str>) -> Option<String> {
        let foreign = self.registry.foreign();
        let mut names: Vec<String> = foreign
            .values()
            .filter(|s| s.placement.as_ref().and_then(|p| p.home.as_deref()) == Some(peer))
            .filter(|s| s.upstreams.iter().any(|u| crate::auth::same_listener(&self.admin_addr, u)))
            .flat_map(|s| s.routes.iter().filter_map(|r| r.host.clone()))
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        names.sort();
        let original = original_host.map(|h| h.split(':').next().unwrap_or(h).trim().to_ascii_lowercase());
        if let Some(o) = original.filter(|o| names.contains(o)) {
            return Some(o);
        }
        names.into_iter().next().or_else(|| configured.map(str::to_string))
    }

    fn client(&self, name: &str, addr: SocketAddr, resolve: Option<SocketAddr>) -> Result<reqwest::Client, String> {
        let mut clients = self.clients.lock().unwrap();
        if let Some(c) = clients.get(&(name.to_string(), addr)) {
            return Ok(c.clone());
        }
        let mut builder = reqwest::Client::builder()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(Duration::from_secs(30));
        if let Some(a) = resolve {
            builder = builder.resolve(name, a);
        }
        let client = builder.build().map_err(|e| format!("fleet admin client: {e}"))?;
        if clients.len() > 64 {
            clients.clear();
        }
        clients.insert((name.to_string(), addr), client.clone());
        Ok(client)
    }

    /// The request as it goes to `target`: the caller's method, path, query,
    /// body and credentials, plus this host's hop headers.
    fn outbound(&self, target: &Target, parts: &Head, upgrade: bool) -> Result<reqwest::RequestBuilder, String> {
        let token = self.hop.token().ok_or("this host has no fleet peer token yet")?;
        let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let mut rb = target.client.request(parts.method.clone(), format!("{}{path}", target.base));
        let mut headers = HeaderMap::new();
        for (name, value) in &parts.headers {
            let n = name.as_str();
            if HOP_BY_HOP.contains(&n) || n == HOP || n == TOKEN || n == CLIENT || n == CLIENT_SEAL || n == "x-forwarded-for" {
                continue;
            }
            headers.append(name.clone(), value.clone());
        }
        if upgrade {
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            if let Some(u) = parts.headers.get(header::UPGRADE) {
                headers.insert(header::UPGRADE, u.clone());
            }
        }
        if let Some(h) = &target.host_header {
            headers.insert(header::HOST, HeaderValue::from_str(h).map_err(|e| e.to_string())?);
        }
        headers.insert(HeaderName::from_static(HOP), HeaderValue::from_str(&self.host).map_err(|e| e.to_string())?);
        headers.insert(HeaderName::from_static(TOKEN), HeaderValue::from_str(&token).map_err(|e| e.to_string())?);
        // Only a client this host's own ingress vouched for — its seal checks
        // out — never one the caller claimed. The peer's ingress otherwise
        // judges this host.
        if let Some(client) = self.hop.vouched_client(&parts.headers) {
            headers.insert(HeaderName::from_static("x-forwarded-for"), client.clone());
        }
        rb = rb.headers(headers);
        Ok(rb)
    }

    /// Forward one call to `host` and stream its answer back.
    pub async fn forward(&self, host: &str, req: Request<Body>) -> Response {
        let original_host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string);
        let target = match self.target(host, original_host.as_deref()).await {
            Ok(t) => t,
            Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, "fleet_home_unreachable", e),
        };
        let (mut parts, body) = req.into_parts();
        let upgrade = is_upgrade(&parts.headers);
        let on_upgrade = if upgrade { parts.extensions.remove::<hyper::upgrade::OnUpgrade>() } else { None };
        let rb = match self.outbound(&target, &Head { method: parts.method.clone(), uri: parts.uri.clone(), headers: parts.headers.clone() }, upgrade) {
            Ok(rb) => rb,
            Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, "fleet_hop_unavailable", e),
        };
        let rb = if upgrade { rb } else { rb.body(reqwest::Body::wrap_stream(body.into_data_stream())) };
        tracing::debug!(%host, method = %parts.method, path = %parts.uri.path(), "forwarding an admin call to its home host");
        let resp = match rb.send().await {
            Ok(r) => r,
            Err(e) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "fleet_home_unreachable",
                    format!("home host {host} unreachable: {e}"),
                );
            }
        };
        let status = resp.status();
        let mut out = Response::builder().status(status.as_u16());
        for (name, value) in resp.headers() {
            if HOP_BY_HOP.contains(&name.as_str()) && !(status == StatusCode::SWITCHING_PROTOCOLS && (name == header::UPGRADE || name == header::CONNECTION)) {
                continue;
            }
            out = out.header(name, value);
        }
        if let Ok(v) = HeaderValue::from_str(host) {
            out = out.header(SERVED_BY, v);
        }
        if status == StatusCode::SWITCHING_PROTOCOLS {
            let Some(on_upgrade) = on_upgrade else {
                return error(StatusCode::BAD_GATEWAY, "fleet_hop_upgrade", "the home host upgraded a call that asked for none");
            };
            let host = host.to_string();
            tokio::spawn(async move {
                let peer = match resp.upgrade().await {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(%host, error = %e, "fleet admin hop: the home host's upgrade failed");
                        return;
                    }
                };
                let client = match on_upgrade.await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!(error = %e, "fleet admin hop: the client's upgrade failed");
                        return;
                    }
                };
                let mut client = hyper_util::rt::TokioIo::new(client);
                let mut peer = peer;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut peer).await;
            });
            return out.body(Body::empty()).unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
        }
        out.body(Body::from_stream(resp.bytes_stream()))
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
    }

    // -- fan-out --

    /// The members asked for a merged answer.
    fn peers(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self
            .fleet
            .live_members()
            .into_iter()
            .filter(|m| m.host != self.host)
            .map(|m| m.host)
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }

    async fn fetch(&self, host: &str, parts: &Head) -> Result<(StatusCode, Value), String> {
        let original_host = parts.headers.get(header::HOST).and_then(|v| v.to_str().ok());
        let target = self.target(host, original_host).await?;
        let rb = self.outbound(&target, parts, false)?.timeout(self.fanout_timeout);
        let resp = rb.send().await.map_err(|e| format!("{host}: {e}"))?;
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let bytes = read_capped(resp, MAX_MERGE).await.map_err(|e| format!("{host}: {e}"))?;
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok((status, value))
    }

    /// Answer here, ask every other live member the same, and merge. A
    /// member that does not answer in time is named, never dropped silently.
    async fn fan_out(&self, mut req: Request<Body>, next: axum::middleware::Next, merge: Merge, only: Option<&crate::config::Placement>) -> Response {
        let peers: Vec<String> = self
            .peers()
            .into_iter()
            // A spread deployment is asked of the members it runs on: another
            // holds it as foreign and would answer 503 (its hop is never
            // forwarded on), which read as a member missing from every answer.
            .filter(|h| only.is_none_or(|p| p.includes(h)))
            .collect();
        if peers.is_empty() {
            return next.run(req).await;
        }
        // A merged answer is not this host's, so neither is its validator:
        // a 304 from this host (or a peer) for its own part would hide the
        // others' changes. The merged body gets its own ETag below.
        let if_none_match = req.headers_mut().remove(header::IF_NONE_MATCH);
        req.headers_mut().remove(header::IF_MODIFIED_SINCE);
        let head = Head::of(&req);
        let parts = &head;
        let asks = futures::future::join_all(peers.iter().map(|h| self.fetch(h, parts)));
        let (response, answers) = tokio::join!(next.run(req), asks);
        if !response.status().is_success() {
            return response;
        }
        let (rparts, rbody) = response.into_parts();
        let Ok(bytes) = axum::body::to_bytes(rbody, MAX_MERGE).await else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "merge_failed", "this host's answer could not be read");
        };
        let Ok(mine) = serde_json::from_slice::<Value>(&bytes) else {
            return Response::from_parts(rparts, Body::from(bytes));
        };
        let mut theirs = Vec::new();
        let mut unreachable = Vec::new();
        for (host, answer) in peers.iter().zip(answers) {
            match answer {
                Ok((status, value)) if status.is_success() => theirs.push((host.clone(), value)),
                // A member that does not run a spread deployment says so.
                Ok((StatusCode::NOT_FOUND, _)) if merge == Merge::One => {}
                Ok((status, _)) => unreachable.push(format!("{host} ({status})")),
                Err(e) => {
                    tracing::debug!(%host, error = %e, "fleet member did not answer a merged read");
                    unreachable.push(host.clone());
                }
            }
        }
        let merged = match merge {
            Merge::List => merge_lists(&self.host, mine, theirs),
            Merge::One => merge_one(&self.host, mine, theirs),
            Merge::Metrics => merge_metrics(&self.host, mine, theirs, &unreachable),
        };
        let body = serde_json::to_vec(&merged).expect("json serializes");
        let etag = merged_etag(&body);
        let mut out = Response::from_parts(rparts, Body::empty());
        out.headers_mut().remove(header::CONTENT_LENGTH);
        out.headers_mut().remove(header::LAST_MODIFIED);
        if let Ok(v) = HeaderValue::from_str(&etag) {
            out.headers_mut().insert(header::ETAG, v);
        }
        // Only a complete answer can be "not modified": a partial one may be
        // missing exactly what changed.
        let unchanged = unreachable.is_empty()
            && if_none_match
                .as_ref()
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(',').any(|t| t.trim() == etag || t.trim() == "*"));
        if unchanged {
            *out.status_mut() = StatusCode::NOT_MODIFIED;
            out.headers_mut().remove(header::CONTENT_TYPE);
        } else {
            *out.body_mut() = Body::from(body);
        }
        if !unreachable.is_empty() {
            out.headers_mut().insert(PARTIAL, HeaderValue::from_static("1"));
            if let Ok(v) = HeaderValue::from_str(&unreachable.join(", ")) {
                out.headers_mut().insert(UNREACHABLE, v);
            }
        }
        out
    }
}

/// What is sent on of a request: everything but its body and extensions.
struct Head {
    method: Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
}

impl Head {
    fn of(req: &Request<Body>) -> Self {
        Self { method: req.method().clone(), uri: req.uri().clone(), headers: req.headers().clone() }
    }
}

/// A peer's answer, read only up to `cap` bytes: a member that sends more is
/// refused as it streams, not after it has all been held in memory.
async fn read_capped(resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    use futures::StreamExt;
    if resp.content_length().is_some_and(|n| n > cap as u64) {
        return Err("answer too large to merge".into());
    }
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        if out.len() + chunk.len() > cap {
            return Err("answer too large to merge".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// A strong validator for a merged body: its SHA-256.
fn merged_etag(body: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(body);
    let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("\"fleet-{hex}\"")
}

/// Read a JSON body for the `sandbox_id` it names, and put it back.
async fn peek_sandbox(req: Request<Body>) -> Result<(Request<Body>, Option<String>), Response> {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, MAX_PEEK)
        .await
        .map_err(|_| error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", "request body too large"))?;
    let vm = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v.get("sandbox_id").and_then(Value::as_str).map(str::to_string))
        .filter(|v| !v.is_empty());
    Ok((Request::from_parts(parts, Body::from(bytes)), vm))
}

/// Whether a spec builds its image (`build`), which only a host whose daemon
/// has Docker can do.
fn spec_builds(spec: &Value) -> bool {
    spec.get("build").is_some_and(|b| !b.is_null())
}

/// The driver a spec's VM pool boots with; `None` when it has no VM pool.
fn spec_driver(spec: &Value) -> Option<String> {
    let vm = spec.get("vm").filter(|v| v.is_object())?;
    Some(vm.get("driver").and_then(Value::as_str).unwrap_or(DEFAULT_DRIVER).to_string())
}

/// How long a home this host chose counts as one more VM there: long enough
/// for the pool's first replica to boot and show up in that host's report.
const PLACED_WINDOW: Duration = Duration::from_secs(120);

/// A uniform draw in `[0, 1)`.
fn random_unit() -> f64 {
    let mut b = [0u8; 8];
    if openssl::rand::rand_bytes(&mut b).is_err() {
        return 0.0;
    }
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

/// How strongly a capable host attracts a new pool: its free memory, divided
/// by one more than the VMs it already runs (plus those just placed on it).
/// Free memory alone sends every pool to the biggest host until it is nearly
/// full; dividing by the VM count spreads pools out while every host still
/// has room. Zero when its capacity is unknown.
fn placement_weight(m: &HostRow, recent: &HashMap<String, u32>) -> f64 {
    let Some(capacity) = m.capacity else { return 0.0 };
    let vms = m.facts.as_ref().and_then(|f| f.vm_count).unwrap_or(0)
        + recent.get(&m.host).copied().unwrap_or(0);
    capacity.mem_free_mb as f64 / (1.0 + f64::from(vms))
}

/// Where a new VM pool that names no placement runs, with a fresh random draw
/// and nothing placed recently. See [`choose_home_with`].
pub fn choose_home(me: &str, members: &[HostRow], driver: &str, builds: bool) -> Result<String, String> {
    choose_home_with(me, members, driver, builds, &HashMap::new(), random_unit())
}

/// Where a new VM pool that names no placement runs: a live, `active`
/// member that says it boots `driver` and is not full, drawn at random with
/// probability in proportion to [`placement_weight`] (`pick` is the draw, in
/// `[0, 1)`). Free memory and `full` are the host's
/// [`crate::fleet_pg::Capacity`], the same numbers the spread split weighs;
/// a host is full for a while after its daemon refuses a create for
/// capacity, or while it has almost no memory left. A capable host whose
/// capacity is unknown is drawn only when no capable host's is known, and
/// then the one with the most idle vCPUs (then the first name) is taken.
/// Members that publish no facts — an older binary, a daemon that would not
/// say — are not chosen automatically; with none known capable, the
/// receiving host keeps it, as before, unless it knows it cannot boot
/// `driver`. A spec that `builds` its image also needs a host that says it
/// can build images: every build runs on the deployment's home, so a home
/// without Docker fails every build.
pub fn choose_home_with(
    me: &str,
    members: &[HostRow],
    driver: &str,
    builds: bool,
    recent: &HashMap<String, u32>,
    pick: f64,
) -> Result<String, String> {
    let mut capable: Vec<&HostRow> = members
        .iter()
        .filter(|m| m.state == crate::fleet_placement::ACTIVE)
        .filter(|m| m.host == me || m.address.is_some())
        .filter(|m| m.facts.as_ref().and_then(|f| f.supports(driver)) == Some(true))
        .filter(|m| !builds || m.facts.as_ref().and_then(|f| f.builds_images) == Some(true))
        .filter(|m| !m.capacity.is_some_and(|c| c.full))
        .collect();
    capable.sort_by(|a, b| a.host.cmp(&b.host));
    let weights: Vec<f64> = capable.iter().map(|m| placement_weight(m, recent)).collect();
    let total: f64 = weights.iter().sum();
    if total > 0.0 {
        let mut target = pick.clamp(0.0, 1.0) * total;
        for (m, w) in capable.iter().zip(&weights) {
            if *w > 0.0 && target < *w {
                return Ok(m.host.clone());
            }
            target -= w;
        }
        // Rounding at the top of the range: the last host with any weight.
        if let Some((m, _)) = capable.iter().zip(&weights).rev().find(|(_, w)| **w > 0.0) {
            return Ok(m.host.clone());
        }
    }
    let cpu = |m: &HostRow| m.facts.as_ref().and_then(|f| f.vcpus_free).unwrap_or(0.0);
    if let Some(best) = capable
        .iter()
        .max_by(|a, b| cpu(a).partial_cmp(&cpu(b)).unwrap_or(std::cmp::Ordering::Equal).then(b.host.cmp(&a.host)))
    {
        return Ok(best.host.clone());
    }
    let me_facts = members.iter().find(|m| m.host == me).and_then(|m| m.facts.as_ref());
    if me_facts.and_then(|f| f.supports(driver)) == Some(false) {
        return Err(format!(
            "no live, active fleet host says it can boot driver {driver:?}; name one with placement.home"
        ));
    }
    if builds && me_facts.and_then(|f| f.builds_images) == Some(false) {
        return Err(format!(
            "no live, active fleet host that boots driver {driver:?} says it can build images (Docker); \
             name one with placement.home, or deploy a prebuilt image"
        ));
    }
    Ok(me.to_string())
}

/// Check a spec's own placement against what members can boot. A pinned
/// home that says it cannot boot `driver` is refused, as is a spread whose
/// listed (or, listing none, live) members include one that says it cannot:
/// the placer splits a spread across every such member, so a subset that
/// could not boot is a pool that never fills. Returns the host the
/// registration is made on.
pub fn check_explicit(me: &str, members: &[HostRow], placement: &Value, driver: &str, builds: bool) -> Result<String, String> {
    let mode = placement.get("mode").and_then(Value::as_str).unwrap_or("");
    let says_no = |host: &str| {
        members
            .iter()
            .find(|m| m.host == host)
            .and_then(|m| m.facts.as_ref())
            .and_then(|f| f.supports(driver))
            == Some(false)
    };
    match mode {
        "pinned" => {
            let home = placement.get("home").and_then(Value::as_str).unwrap_or(me);
            if says_no(home) {
                return Err(format!("fleet host {home} cannot boot driver {driver:?}"));
            }
            let cannot_build = members
                .iter()
                .find(|m| m.host == home)
                .and_then(|m| m.facts.as_ref())
                .and_then(|f| f.builds_images)
                == Some(false);
            if builds && cannot_build {
                return Err(format!(
                    "fleet host {home} cannot build images (no Docker), and this spec has a `build` block; \
                     choose another placement.home"
                ));
            }
            Ok(home.to_string())
        }
        "spread" => {
            let listed: Vec<String> = placement
                .get("hosts")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|h| h.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let mut refusing: Vec<&str> = members
                .iter()
                .filter(|m| listed.is_empty() || listed.contains(&m.host))
                .filter(|m| m.state != crate::fleet_placement::MAINTENANCE)
                .map(|m| m.host.as_str())
                .filter(|h| says_no(h))
                .collect();
            refusing.sort();
            if !refusing.is_empty() {
                return Err(format!(
                    "a spread deployment runs on every listed live host, and {} cannot boot driver {driver:?}; \
                     list only capable hosts in placement.hosts",
                    refusing.join(", ")
                ));
            }
            Ok(me.to_string())
        }
        // Malformed: the handler's validation says why.
        _ => Ok(me.to_string()),
    }
}

// ---- merging --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Merge {
    List,
    One,
    Metrics,
}

fn deployment_id(v: &Value) -> Option<&str> {
    v.get("id").and_then(Value::as_str).or_else(|| v.pointer("/spec/id").and_then(Value::as_str))
}

fn tag(v: &mut Value, key: &str, host: &str) {
    if let Some(o) = v.as_object_mut() {
        o.entry(key).or_insert_with(|| Value::from(host));
    }
}

/// Fold another host's status for the same (spread) deployment into `into`:
/// its VMs join, tagged with the host, and the counts add.
fn fold_status(into: &mut Value, from: Value, host: &str) {
    let Some(o) = into.as_object_mut() else { return };
    // An entry that came without a `hosts` list (not tagged spread) was
    // answered by the host it is tagged with; that host is the first.
    let first = o.get("host").and_then(Value::as_str).map(str::to_string);
    let hosts = o.entry("hosts").or_insert_with(|| json!(first.into_iter().collect::<Vec<_>>()));
    if let Some(a) = hosts.as_array_mut()
        && !a.iter().any(|h| h == host)
    {
        a.push(Value::from(host));
    }
    for key in ["ready", "pending", "total_in_flight", "desired_replicas"] {
        if let (Some(a), Some(b)) = (o.get(key).and_then(Value::as_u64), from.get(key).and_then(Value::as_u64)) {
            o.insert(key.into(), Value::from(a + b));
        }
    }
    for key in ["vms", "pending_vms"] {
        if let Some(theirs) = from.get(key).and_then(Value::as_array) {
            let mine = o.entry(key).or_insert_with(|| json!([]));
            if let Some(m) = mine.as_array_mut() {
                for vm in theirs {
                    let mut vm = vm.clone();
                    tag(&mut vm, "host", host);
                    m.push(vm);
                }
            }
        }
    }
}

fn start_status(v: &mut Value, host: &str) {
    let spread = v.pointer("/spec/placement/mode").and_then(Value::as_str) == Some("spread");
    tag(v, "host", host);
    if spread {
        if let Some(o) = v.as_object_mut() {
            o.insert("hosts".into(), json!([host]));
        }
        for key in ["vms", "pending_vms"] {
            if let Some(a) = v.get_mut(key).and_then(Value::as_array_mut) {
                for vm in a {
                    tag(vm, "host", host);
                }
            }
        }
    }
}

/// `GET /deployments` across members: each deployment once, tagged with the
/// host that answered for it; a spread one carries every host's VMs.
pub fn merge_lists(me: &str, mine: Value, theirs: Vec<(String, Value)>) -> Value {
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    let mut anonymous = Vec::new();
    for (host, list) in std::iter::once((me.to_string(), mine)).chain(theirs) {
        let Value::Array(items) = list else { continue };
        for mut item in items {
            let Some(id) = deployment_id(&item).map(str::to_string) else {
                anonymous.push(item);
                continue;
            };
            match out.get_mut(&id) {
                Some(existing) => fold_status(existing, item, &host),
                None => {
                    start_status(&mut item, &host);
                    out.insert(id, item);
                }
            }
        }
    }
    Value::Array(out.into_values().chain(anonymous).collect())
}

/// `GET /deployments/:id` for a spread deployment: this host's status, with
/// every other host's VMs folded in.
pub fn merge_one(me: &str, mut mine: Value, theirs: Vec<(String, Value)>) -> Value {
    start_status(&mut mine, me);
    for (host, v) in theirs {
        fold_status(&mut mine, v, &host);
    }
    mine
}

/// `GET /metrics` across members: every member's deployments and unowned
/// sandboxes, tagged with their host; pool counts summed; each member's host
/// and daemon readings under `members`. `limit`/`offset` page each member's
/// list, so a paged answer holds up to one page per member.
pub fn merge_metrics(me: &str, mut mine: Value, theirs: Vec<(String, Value)>, unreachable: &[String]) -> Value {
    let member = |host: &str, v: &Value| {
        json!({
            "host": host,
            "usage": v.get("host").cloned().unwrap_or(Value::Null),
            "daemon": v.get("daemon").cloned().unwrap_or(Value::Null),
            "uptime_secs": v.get("uptime_secs").cloned().unwrap_or(Value::Null),
        })
    };
    let mut members = vec![member(me, &mine)];
    let Some(o) = mine.as_object_mut() else { return mine };
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(a) = o.get_mut("deployments").and_then(Value::as_array_mut) {
        for d in a.iter_mut() {
            tag(d, "host", me);
            if let Some(id) = deployment_id(d) {
                seen.insert(id.to_string());
            }
        }
    }
    if let Some(a) = o.get_mut("host_sandboxes").and_then(Value::as_array_mut) {
        for s in a.iter_mut() {
            tag(s, "host", me);
        }
    }
    for (host, v) in theirs {
        members.push(member(&host, &v));
        if let Some(theirs) = v.get("deployments").and_then(Value::as_array) {
            let mut added = 0u64;
            let list = o.entry("deployments").or_insert_with(|| json!([]));
            if let Some(list) = list.as_array_mut() {
                for d in theirs {
                    let id = deployment_id(d).map(str::to_string);
                    if let Some(id) = &id
                        && !seen.insert(id.clone())
                    {
                        // A spread deployment: listed once, by its first host.
                        if let Some(existing) = list.iter_mut().find(|x| deployment_id(x) == Some(id)) {
                            // The entry's own host, not this one: it may have
                            // been listed first by another member.
                            let first = existing.get("host").and_then(Value::as_str).unwrap_or(me).to_string();
                            let hosts = existing.as_object_mut().map(|e| e.entry("hosts").or_insert_with(|| json!([first])));
                            if let Some(Value::Array(h)) = hosts
                                && !h.iter().any(|x| x == host.as_str())
                            {
                                h.push(Value::from(host.as_str()));
                            }
                            // Its VMs on this member join the entry, each
                            // tagged with the member that runs it: without
                            // them a collector polling this answer never
                            // learns those VMs exist, so never tails them.
                            // The entry's pool and metrics stay the first
                            // member's; only the VM list is fleet-wide.
                            if let Some(vms) = d.get("vms").and_then(Value::as_array)
                                && let Some(Value::Array(list)) =
                                    existing.as_object_mut().map(|e| e.entry("vms").or_insert_with(|| json!([])))
                            {
                                for vm in vms {
                                    let mut vm = vm.clone();
                                    tag(&mut vm, "host", &host);
                                    list.push(vm);
                                }
                            }
                        }
                        continue;
                    }
                    let mut d = d.clone();
                    tag(&mut d, "host", &host);
                    list.push(d);
                    added += 1;
                }
            }
            if let Some(m) = o.get("matched").and_then(Value::as_u64) {
                o.insert("matched".into(), Value::from(m + added));
            }
        }
        if let Some(theirs) = v.get("host_sandboxes").and_then(Value::as_array) {
            let list = o.entry("host_sandboxes").or_insert_with(|| json!([]));
            if let Some(list) = list.as_array_mut() {
                for s in theirs {
                    let mut s = s.clone();
                    tag(&mut s, "host", &host);
                    list.push(s);
                }
            }
        }
        if let (Some(Value::Object(fleet)), Some(Value::Object(their))) = (o.get_mut("fleet"), v.get("fleet")) {
            for (k, n) in their {
                if let (Some(a), Some(b)) = (fleet.get(k).and_then(Value::as_u64), n.as_u64()) {
                    fleet.insert(k.clone(), Value::from(a + b));
                }
            }
        }
        if let (Some(a), Some(b)) = (o.get("tracked_deployments").and_then(Value::as_u64), v.get("tracked_deployments").and_then(Value::as_u64)) {
            o.insert("tracked_deployments".into(), Value::from(a + b));
        }
    }
    o.insert("members".into(), Value::Array(members));
    o.insert("partial".into(), Value::Bool(!unreachable.is_empty()));
    o.insert("hosts_unreachable".into(), json!(unreachable));
    mine
}

// ---- facts ----------------------------------------------------------------

/// The drivers an app-lb boots through heyvmd, of those the daemon says it
/// supports. `lxc` is not among them: app-lb runs it through Incus itself, so
/// heyvmd never lists it, and [`FactsService::lxc`] adds it instead.
const APP_LB_DRIVERS: &[&str] = &["firecracker", "kvm", "libvirt", "apple_virt", "apple_container"];

/// `APP_LB_FLEET_DRIVERS`, when set: the operator's word on what this host
/// boots. heyvmd's `/capabilities` lists every driver it was built with on
/// Linux, whether or not the host has KVM or libvirt, so a host that cannot
/// boot one of them should say so here.
pub fn drivers_from_env() -> Option<Vec<String>> {
    let raw = std::env::var(DRIVERS_ENV).ok()?;
    let list: Vec<String> = raw
        .split(',')
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    Some(list)
}

/// Ask the daemon which drivers it boots (`GET /capabilities`).
async fn probe_drivers(daemon: &str) -> Option<Vec<String>> {
    if !daemon.starts_with("http") {
        return None;
    }
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().ok()?;
    let resp = client.get(format!("{}/capabilities", daemon.trim_end_matches('/'))).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: Value = resp.json().await.ok()?;
    let list = v.get("supportedDrivers")?.as_array()?;
    Some(
        list.iter()
            .filter_map(Value::as_str)
            .filter(|d| APP_LB_DRIVERS.contains(d))
            .map(str::to_string)
            .collect(),
    )
}

/// The drivers heyvmd reported, plus `lxc` when this host runs Incus.
pub fn with_lxc(mut drivers: Vec<String>, lxc: bool) -> Vec<String> {
    if lxc && !drivers.iter().any(|d| d == "lxc") {
        drivers.push("lxc".into());
    }
    drivers
}

/// This host's facts, from what it already knows.
pub fn facts(
    registry: &Registry,
    usage: &crate::metrics::HostUsageSnapshot,
    drivers: Option<Vec<String>>,
    builds_images: Option<bool>,
) -> HostFacts {
    let mut vms = BTreeMap::new();
    for d in registry.deployments().values() {
        if !crate::fleet_placement::spreads(&d.spec) {
            continue;
        }
        for b in d.backends().iter() {
            vms.insert(b.sandbox_id.clone(), d.spec.id.clone());
        }
        for s in &d.state().suspended {
            vms.insert(s.clone(), d.spec.id.clone());
        }
    }
    HostFacts {
        drivers,
        vcpus_free: (usage.available && usage.cpu_count > 0)
            .then(|| usage.cpu_count as f64 * (1.0 - (usage.cpu_percent / 100.0).clamp(0.0, 1.0))),
        vms,
        vm_count: crate::fleet_placement::host_vms(),
        builds_images,
    }
}

/// `APP_LB_FLEET_BUILDS_IMAGES`, when set (`1`/`true` or `0`/`false`): the
/// operator's word on whether this host's daemon builds images.
pub fn builds_images_from_env() -> Option<bool> {
    match std::env::var(BUILDS_IMAGES_ENV).ok()?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Whether a `docker` executable is on `path` (a `PATH`-style list) or in the
/// usual install locations. heyvmd builds images by running the Docker CLI
/// on this same host, so its absence means every build here fails at once
/// ("Failed to run docker CLI ... Is Docker installed?"). heyvmd's
/// `/capabilities` does not say.
pub fn docker_on(path: Option<&std::ffi::OsStr>) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let mut dirs: Vec<std::path::PathBuf> = path.map(|p| std::env::split_paths(p).collect()).unwrap_or_default();
    dirs.extend(["/usr/bin", "/usr/local/bin", "/bin"].map(std::path::PathBuf::from));
    dirs.iter().any(|d| {
        std::fs::metadata(d.join("docker")).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

/// Publishes this host's facts with its heartbeat, every few seconds.
pub struct FactsService {
    pub admin: Arc<FleetAdmin>,
    pub fleet: Arc<Fleet>,
    pub registry: Arc<Registry>,
    pub metrics: Arc<crate::metrics::Metrics>,
    pub daemon_url: Option<String>,
    /// This host can run `driver: lxc` (Incus enabled and its socket present):
    /// added to the drivers heyvmd reports, unless the operator listed them.
    pub lxc: bool,
}

#[async_trait::async_trait]
impl pingora_core::services::background::BackgroundService for FactsService {
    async fn start(&self, mut shutdown: pingora_core::server::ShutdownWatch) {
        let configured = drivers_from_env();
        let mut drivers = configured.clone();
        let builds_configured = builds_images_from_env();
        let mut builds_images = builds_configured;
        let mut probed_at: Option<std::time::Instant> = None;
        let mut docker_at: Option<std::time::Instant> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.changed() => break,
            }
            if builds_configured.is_none() && docker_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                docker_at = Some(std::time::Instant::now());
                builds_images = Some(docker_on(std::env::var_os("PATH").as_deref()));
            }
            if configured.is_none() && probed_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                probed_at = Some(std::time::Instant::now());
                if let Some(url) = &self.daemon_url
                    && let Some(found) = probe_drivers(url).await
                {
                    drivers = Some(with_lxc(found, self.lxc));
                } else if self.lxc && drivers.is_none() {
                    drivers = Some(with_lxc(Vec::new(), true));
                }
            }
            // One report: the capacity the placement controller weighs
            // (memory, `full` after a capacity refusal) and the facts admin
            // placement reads, heartbeated together.
            let facts = facts(&self.registry, &self.metrics.host_snapshot(), drivers.clone(), builds_images);
            let capacity = crate::fleet_placement::local_capacity();
            self.fleet.set_facts(&facts);
            self.fleet.set_capacity(capacity);
            self.admin.set_local_facts(facts);
            self.admin.set_local_capacity(capacity);
        }
    }
}

#[cfg(test)]
mod tests;
