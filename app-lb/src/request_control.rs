//! Manager-owned request admission, backend reservation, and retry state.
//!
//! This module deliberately knows nothing about Pingora sessions or peers. The
//! proxy adapter supplies HTTP-derived admission inputs, then translates the
//! selected [`Peer`] into its transport's peer type.

use crate::deployment::{Deployment, VmBackend};
use crate::feed::Feed;
use crate::auth::{Authenticator, Decision as AuthDecision, Identity, RequestInfo};
use crate::acme::ChallengeTable;
use crate::guard::{Decision as GuardVerdict, Guard, RequestFacts};
use crate::metrics::Metrics;
use crate::regional::Assignment;
use crate::registry::Registry;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
/// A fleet host's own health, for DNS health checks: 200 while it takes
/// clients, 503 once it drains, on any name and either listener.
pub const FLEET_HEALTHZ: &str = "/fleet/v1/healthz";
const MAX_SCANNED_UA: usize = 512;
pub const MAX_LOGIN_BODY: usize = 8192;
pub const FEED_PAGE: usize = 100;

/// Everything the manager needs to decide a request, detached from Pingora.
#[derive(Clone)]
pub struct RequestHead {
    pub method: http::Method,
    pub uri: http::Uri,
    pub headers: http::HeaderMap,
    pub peer: Option<SocketAddr>,
    pub tls_terminated: bool,
}

impl RequestHead {
    pub fn host(&self) -> Option<String> {
        let raw = self.uri.authority().map(|a| a.as_str().to_string()).or_else(|| {
            self.headers.get(http::header::HOST)?.to_str().ok().map(str::to_string)
        })?;
        let host = raw.rsplit_once('@').map_or(raw.as_str(), |(_, h)| h);
        let host = if let Some(end) = host.find(']') { &host[..=end] } else { host.split(':').next().unwrap_or(host) };
        (!host.is_empty()).then(|| host.to_ascii_lowercase())
    }

    fn secure(&self) -> bool {
        self.tls_terminated || self.headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("https"))
    }
}

#[derive(Debug)]
pub struct ResponseData {
    pub status: u16,
    pub body: String,
    pub content_type: &'static str,
    pub headers: Vec<(http::HeaderName, String)>,
    pub cache_control: Option<&'static str>,
}

impl ResponseData {
    fn plain(status: u16, body: impl Into<String>) -> Self {
        Self { status, body: body.into(), content_type: "text/plain; charset=utf-8", headers: vec![], cache_control: None }
    }
    fn auth(r: crate::auth::Response) -> Self {
        let mut headers = Vec::new();
        if let Some(value) = r.location {
            headers.push((http::header::LOCATION, value));
        }
        for cookie in r.cookies {
            headers.push((http::header::SET_COOKIE, cookie));
        }
        headers.push((http::HeaderName::from_static("x-frame-options"), "DENY".into()));
        headers.push((http::HeaderName::from_static("referrer-policy"), "same-origin".into()));
        Self { status: r.status, body: r.body, content_type: r.content_type, headers, cache_control: Some("no-store") }
    }
}

pub enum RequestDecision {
    Respond(ResponseData),
    ReadLoginBody,
    ServeSite { spec: crate::config::SiteSpec, path: String },
    Proxy,
}

pub enum HeaderModification {
    Remove(http::HeaderName),
    Set(http::HeaderName, http::HeaderValue),
    RewriteUri(String),
}

struct PendingLogin {
    gate: crate::config::AuthGate,
    deployment_id: String,
    info: OwnedRequestInfo,
    origin: Option<String>,
}

struct OwnedRequestInfo {
    host: String, path: String, query: Option<String>, cookies: Vec<String>, secure: bool,
    wants_html: bool, fronts_admin_api: bool, bearer: Option<String>, client: Option<std::net::IpAddr>,
}

impl OwnedRequestInfo {
    fn borrowed(&self) -> RequestInfo<'_> { RequestInfo { host: &self.host, path: &self.path, query: self.query.as_deref(), cookies: self.cookies.clone(), secure: self.secure, wants_html: self.wants_html, fronts_admin_api: self.fronts_admin_api, bearer: self.bearer.clone(), client: self.client } }
}

/// Split `APP_LB_STRIP_COOKIES` into its entries: comma-separated, trimmed,
/// empties dropped. Each entry is a cookie name, optionally followed by
/// `@<issuer host>` (see [`StrippedCookie`]).
pub fn parse_cookie_names(raw: &str) -> Vec<String> {
    raw.split(',').map(str::trim).filter(|n| !n.is_empty()).map(str::to_string).collect()
}

/// A cookie app-lb removes before forwarding, and the hosts that issued it.
///
/// Stripping a sign-in cookie everywhere also strips it from the service that
/// set it, when that service is itself a deployment behind this app-lb: the
/// Heyo auth service reads `heyo_token` back on `/oauth/authorize` to know who
/// is signed in, and without it every sign-in lands on `/login` again. So an
/// entry may name its issuer, `heyo_token@auth.heyo.computer`, and the cookie
/// is then forwarded on requests for that host alone. Repeat the entry for a
/// second issuer. The exemption holds only when the deployment serving the
/// host is in the operator's `default` namespace, so a tenant who manages to
/// route a path on that host still never receives the cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedCookie {
    name: String,
    issuers: Vec<String>,
}

impl StrippedCookie {
    /// Group entries by cookie name. An entry with an empty name, or an empty
    /// host after `@`, is ignored with a warning rather than stripping nothing
    /// or everything by accident.
    pub fn from_entries(entries: &[String]) -> Vec<StrippedCookie> {
        let mut out: Vec<StrippedCookie> = Vec::new();
        for entry in entries {
            let (name, issuer) = match entry.split_once('@') {
                Some((n, h)) => (n.trim(), Some(h.trim().trim_end_matches('.').to_ascii_lowercase())),
                None => (entry.trim(), None),
            };
            if name.is_empty() || issuer.as_deref() == Some("") {
                tracing::warn!(entry = %entry, "ignoring an APP_LB_STRIP_COOKIES entry with no cookie name or no issuer host");
                continue;
            }
            let rule = match out.iter_mut().position(|r| r.name == name) {
                Some(i) => &mut out[i],
                None => { out.push(StrippedCookie { name: name.to_string(), issuers: Vec::new() }); out.last_mut().unwrap() }
            };
            if let Some(host) = issuer { if !rule.issuers.contains(&host) { rule.issuers.push(host); } }
        }
        out
    }

    /// Whether a request for `host`, served by a deployment in `namespace`,
    /// keeps this cookie: only on its issuer, and only for the operator.
    fn kept_for(&self, host: Option<&str>, namespace: &str) -> bool {
        namespace == crate::config::DEFAULT_NAMESPACE
            && host.is_some_and(|h| self.issuers.iter().any(|i| i == h))
    }
}

/// The cookie names to strip from a request for `host` served by a deployment
/// in `namespace`.
fn cookies_to_strip<'a>(rules: &'a [StrippedCookie], host: Option<&str>, namespace: &str) -> Vec<&'a str> {
    rules.iter().filter(|r| !r.kept_for(host, namespace)).map(|r| r.name.as_str()).collect()
}

/// The `Cookie` header to forward with `names` removed, or `None` when nothing
/// needs to change. Every `Cookie` header on the request is considered (HTTP/2
/// may split them), and the survivors are joined into one with `"; "`, which
/// is how RFC 9113 says they recombine for HTTP/1.1. `Some(None)` means no
/// cookie survives and the header should go. A header that is not valid
/// visible ASCII cannot be parsed into pairs, so it is dropped whole rather
/// than forwarded with a named cookie possibly still inside it.
fn strip_cookies(headers: &http::HeaderMap, names: &[&str]) -> Option<Option<http::HeaderValue>> {
    if names.is_empty() || !headers.contains_key(http::header::COOKIE) {
        return None;
    }
    let mut kept = Vec::new();
    let mut changed = false;
    for value in headers.get_all(http::header::COOKIE) {
        let Ok(text) = value.to_str() else {
            changed = true;
            continue;
        };
        for pair in text.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let name = pair.split_once('=').map_or(pair, |(n, _)| n).trim();
            if names.contains(&name) {
                changed = true;
            } else {
                kept.push(pair);
            }
        }
    }
    if !changed {
        return None;
    }
    if kept.is_empty() {
        return Some(None);
    }
    // Every piece came from a valid header value and `"; "` is visible ASCII,
    // so the join is a valid value too; fall back to removal regardless.
    Some(http::HeaderValue::from_str(&kept.join("; ")).ok())
}

/// Manager-side authority boundary. Workers supply request data and execute the
/// resulting transport instructions; stores and admission counters remain here.
pub struct RequestControl {
    registry: Arc<Registry>, metrics: Arc<Metrics>, challenges: Arc<ChallengeTable>, auth: Arc<Authenticator>,
    guard: Arc<Guard>, feed: Arc<Feed>, auth_providers: Arc<crate::auth_providers::AuthProviderStore>,
    secrets: Arc<crate::secrets::SecretStore>,
    strip_cookies: Arc<[StrippedCookie]>,
    /// In fleet mode: admitting hops from peers, and forwarding requests for
    /// deployments placed on another host (`fleet_hop`).
    hop: Option<Arc<crate::fleet_hop::FleetHop>>,
    /// Per-namespace IP allow lists, checked once a request is routed.
    security_groups: Option<Arc<crate::security_groups::SecurityGroups>>,
}

/// Where a request is forwarded when its deployment runs on another host.
struct HopOut {
    home: String,
    /// The request's host: the SNI and `Host` the home host sees.
    sni: String,
    origin: String,
    token: Arc<str>,
    client: Option<std::net::IpAddr>,
    proto: &'static str,
}

const MAX_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Internal,
    Connect,
}

#[derive(Debug)]
pub struct RequestError {
    pub kind: ErrorKind,
    pub message: &'static str,
}

impl RequestError {
    fn internal(message: &'static str) -> Self {
        Self {
            kind: ErrorKind::Internal,
            message,
        }
    }
    fn connect(message: &'static str) -> Self {
        Self {
            kind: ErrorKind::Connect,
            message,
        }
    }
}

/// Transport-independent result of backend selection and reservation.
pub struct Peer {
    pub address: SocketAddr,
    pub tls: bool,
    pub sni: String,
    /// For a tunnel: the node behind it. `address` is then the manager's
    /// bridge to it, which a worker with its own dialer goes around, so a
    /// manager restart does not cut what the worker is carrying.
    pub tunnel: Option<TunnelTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelTarget {
    pub node_id: String,
    pub relay_url: Option<String>,
    pub epoch: Option<String>,
}

#[derive(Default)]
pub struct RequestState {
    deployment: Option<Arc<Deployment>>,
    backend: Option<Arc<VmBackend>>,
    failed: Vec<String>,
    attempts: usize,
    regional_assignment: Option<Assignment>,
    identity: Option<Identity>,
    route_prefix: Option<String>,
    /// The matched route's `upstream_host`, and the host the client asked for,
    /// which travels on as `X-Forwarded-Host`.
    upstream_host: Option<(String, Option<String>)>,
    gateway_token: Option<String>,
    /// The upstream `Cookie` header once `APP_LB_STRIP_COOKIES` has been
    /// applied: `None` leaves the request's own header alone, `Some(None)`
    /// removes it, `Some(Some(v))` replaces it.
    cookie_rewrite: Option<Option<http::HeaderValue>>,
    forward_identity: bool,
    pending_login: Option<PendingLogin>,
    /// This request arrived as a fleet hop: it is served here or nowhere.
    hop_in: bool,
    /// This host is in a fleet: the fleet's headers are never passed on.
    fleet: bool,
    /// This request goes to its deployment's home host, once.
    hop_out: Option<HopOut>,
    /// The deployment fronts this host's admin API, in a fleet: the admin
    /// listener is told the client this host judged, and — for a valid hop
    /// — the hop, with the fleet's token for it to check again
    /// (`fleet_admin`). `Some(None)`: not a hop.
    admin_hop: Option<Option<(String, Arc<str>)>>,
    /// With `admin_hop`: the seal that proves to the admin listener this host
    /// named `client` ([`crate::fleet_hop::FleetHop::seal_client`]).
    admin_client_seal: Option<String>,
    /// The client, as this host judged it: the socket peer, a fleet hop's
    /// vouched client, or a tunnel ingress's dialer's word. Told to a
    /// tunnel's remote app-lb, which has no socket peer of its own.
    client: Option<std::net::IpAddr>,
    /// A security group refused this request, or would have in monitor mode:
    /// told to the security monitor with the access.
    group_denial: Option<crate::siem::GroupDenial>,
}

impl RequestState {
    /// The security group that refused (or, monitoring, would have refused)
    /// this request.
    pub fn group_denial(&self) -> Option<&crate::siem::GroupDenial> {
        self.group_denial.as_ref()
    }
    pub fn deployment(&self) -> Option<&Arc<Deployment>> {
        self.deployment.as_ref()
    }
    /// The client this host judged the request to come from, once `decide`
    /// has run: a fleet hop's vouched client rather than the peer host.
    pub fn client(&self) -> Option<std::net::IpAddr> {
        self.client
    }
    #[cfg(test)]
    pub(crate) fn set_hop_in_for_test(&mut self) {
        self.hop_in = true;
    }
    #[cfg(test)]
    pub(crate) fn set_client_for_test(&mut self, ip: std::net::IpAddr) {
        self.client = Some(ip);
    }
    pub fn set_deployment(&mut self, deployment: Arc<Deployment>) {
        self.deployment = Some(deployment);
    }
    pub fn backend(&self) -> Option<&Arc<VmBackend>> {
        self.backend.as_ref()
    }
    /// This request was forwarded here by another fleet host, which has
    /// already counted it for billing (see [`crate::usage`]).
    pub fn arrived_as_hop(&self) -> bool {
        self.hop_in
    }
    /// The home host this request is being forwarded to, if it is a hop.
    pub fn hop_target(&self) -> Option<&str> {
        self.hop_out.as_ref().map(|h| h.home.as_str())
    }
    pub fn regional_assignment(&self) -> Option<&Assignment> {
        self.regional_assignment.as_ref()
    }

    pub fn forwarding_modifications(&self, uri: &http::Uri) -> Result<Vec<HeaderModification>, String> {
        fn value(value: &str, description: &str) -> Result<http::HeaderValue, String> {
            http::HeaderValue::from_str(value)
                .map_err(|error| format!("invalid {description} header: {error}"))
        }

        let mut out = Vec::new();
        // In a fleet, whatever arrived under the fleet's names goes no further.
        if self.fleet {
            for name in [crate::fleet_hop::HOP, crate::fleet_hop::TOKEN, crate::fleet_admin::CLIENT, crate::fleet_hop::CLIENT_SEAL] {
                out.push(HeaderModification::Remove(http::HeaderName::from_static(name)));
            }
        }
        // Except to this host's own admin listener, which answers admin calls
        // forwarded by peers and forwards its own: it needs the hop and the
        // client, and checks the token itself.
        if let (Some(admin), None) = (&self.admin_hop, &self.hop_out) {
            if let Some((origin, token)) = admin {
                out.push(HeaderModification::Set(http::HeaderName::from_static(crate::fleet_hop::HOP), value(origin, "fleet hop")?));
                out.push(HeaderModification::Set(http::HeaderName::from_static(crate::fleet_hop::TOKEN), value(token, "fleet token")?));
            }
            if let Some(ip) = self.client {
                out.push(HeaderModification::Set(http::HeaderName::from_static(crate::fleet_admin::CLIENT), value(&ip.to_string(), "fleet client")?));
                if let Some(seal) = &self.admin_client_seal {
                    out.push(HeaderModification::Set(http::HeaderName::from_static(crate::fleet_hop::CLIENT_SEAL), value(seal, "fleet client seal")?));
                }
            }
        }
        if let Some(hop) = &self.hop_out {
            // To the home host, which runs every check again: only what it
            // needs to know who sent this and who the client is.
            out.extend(crate::auth::IDENTITY_HEADERS.iter().map(|name| HeaderModification::Remove(http::HeaderName::from_static(name))));
            out.push(HeaderModification::Set(http::HeaderName::from_static(crate::fleet_hop::HOP), value(&hop.origin, "fleet hop")?));
            out.push(HeaderModification::Set(http::HeaderName::from_static(crate::fleet_hop::TOKEN), value(&hop.token, "fleet token")?));
            match hop.client {
                Some(ip) => out.push(HeaderModification::Set(http::HeaderName::from_static("x-forwarded-for"), value(&ip.to_string(), "forwarded-for")?)),
                None => out.push(HeaderModification::Remove(http::HeaderName::from_static("x-forwarded-for"))),
            }
            out.push(HeaderModification::Set(http::HeaderName::from_static("x-forwarded-proto"), http::HeaderValue::from_static(hop.proto)));
            return Ok(out);
        }
        if self.hop_in {
            // A peer's identity headers are never trusted: the auth gate below
            // sets them again from this host's own decision.
            out.extend(crate::auth::IDENTITY_HEADERS.iter().map(|name| HeaderModification::Remove(http::HeaderName::from_static(name))));
        }
        if let Some(assignment) = &self.regional_assignment {
            if let Some((spec, token, environment)) = &assignment.forward {
                let mut headers = http::HeaderMap::new();
                crate::gateway::write_forward_headers(&mut headers, spec, token).map_err(|e| e.to_string())?;
                out.extend(headers.into_iter().filter_map(|(n, v)| n.map(|n| HeaderModification::Set(n, v))));
                out.push(HeaderModification::Set(http::HeaderName::from_static(crate::regional::GENERATION), value(&assignment.generation.to_string(), "generation")?));
                out.push(HeaderModification::Set(http::HeaderName::from_static(crate::regional::ENVIRONMENT), value(environment, "environment")?));
            }
        }
        if let (Some(spec), Some(token)) = (self.deployment.as_ref().and_then(|d| d.spec.gateway.as_ref()), self.gateway_token.as_deref()) {
            let mut headers = http::HeaderMap::new();
            crate::gateway::write_forward_headers(&mut headers, spec, token).map_err(|e| e.to_string())?;
            out.extend(headers.into_iter().filter_map(|(n, v)| n.map(|n| HeaderModification::Set(n, v))));
        }
        if let Some(prefix) = self.route_prefix.as_deref() {
            out.push(HeaderModification::RewriteUri(strip_uri_prefix(uri, prefix)));
        }
        // After the hop branch above, deliberately: a peer routes by the host
        // the client sent, so only the host that serves the request rewrites it.
        if let Some((upstream, original)) = &self.upstream_host {
            out.push(HeaderModification::Set(http::header::HOST, value(upstream, "upstream host")?));
            if let Some(original) = original {
                out.push(HeaderModification::Set(http::HeaderName::from_static("x-forwarded-host"), value(original, "forwarded host")?));
            }
        }
        // A tunnel's remote app-lb sees the dialer, not the visitor: tell it
        // who this host judged the visitor to be. Whatever the client sent
        // under this name was stripped at ingress.
        if self.deployment.as_ref().is_some_and(|d| d.spec.tunnel.is_some()) {
            let name = http::HeaderName::from_static(crate::proxy::TUNNEL_CLIENT_IP);
            match self.client {
                Some(ip) => out.push(HeaderModification::Set(name, value(&ip.to_string(), "tunnel client")?)),
                None => out.push(HeaderModification::Remove(name)),
            }
        }
        match &self.cookie_rewrite {
            None => {}
            Some(None) => out.push(HeaderModification::Remove(http::header::COOKIE)),
            Some(Some(v)) => out.push(HeaderModification::Set(http::header::COOKIE, v.clone())),
        }
        if self.deployment.as_ref().is_some_and(|d| d.spec.auth.is_some()) {
            out.extend(crate::auth::IDENTITY_HEADERS.iter().map(|name| HeaderModification::Remove(http::HeaderName::from_static(name))));
            if let Some(token) = self.identity.as_ref().and_then(|i| i.session_token.as_deref()) {
                out.push(HeaderModification::Set(http::header::AUTHORIZATION, value(&format!("Bearer {token}"), "authorization")?));
            }
            if self.forward_identity {
                if let Some(identity) = &self.identity {
                    out.push(HeaderModification::Set(http::HeaderName::from_static("x-auth-request-user"), value(&crate::auth::header_safe(&identity.subject), "identity subject")?));
                    let email = crate::auth::header_safe(&identity.email);
                    if !email.is_empty() { out.push(HeaderModification::Set(http::HeaderName::from_static("x-auth-request-email"), value(&email, "identity email")?)); }
                    if let Some(name) = &identity.name {
                        let name = crate::auth::header_safe(name);
                        if !name.is_empty() { out.push(HeaderModification::Set(http::HeaderName::from_static("x-auth-request-name"), value(&name, "identity name")?)); }
                    }
                }
            }
        }
        Ok(out)
    }
    /// Apply the deployment's backend admission policy once. The adapter owns
    /// header parsing/removal; this state owns the resulting regional
    /// assignment so it cannot be replayed against another backend generation.
    pub fn admit(
        &mut self,
        deployment: &Deployment,
        headers: &http::HeaderMap,
        secrets: &crate::secrets::SecretStore,
    ) -> Result<Option<String>, u16> {
        if let Some(router) = &deployment.regional {
            let discovery = deployment
                .spec
                .discovery
                .as_ref()
                .expect("regional discovery configured");
            let assignment = router.admit(
                discovery.regional.as_ref().unwrap(),
                &discovery.service_id,
                discovery.region.as_deref().unwrap(),
                headers,
                secrets,
            )?;
            self.regional_assignment = Some(assignment);
            Ok(None)
        } else if [crate::regional::GENERATION, crate::regional::ENVIRONMENT]
            .iter()
            .any(|header| headers.contains_key(*header))
        {
            Err(403)
        } else {
            crate::gateway::admit(deployment.spec.gateway.as_ref(), headers, secrets)
        }
    }
    #[cfg(test)]
    pub(crate) fn set_reserved_backend(&mut self, backend: Arc<VmBackend>) {
        self.backend = Some(backend);
    }

    /// Release the in-flight slot exactly once.
    pub fn release(&mut self) {
        if let Some(backend) = self.backend.take() {
            backend.release();
        }
    }

    /// End the whole request, including its generation-pinned assignment.
    /// An attempt failure releases only the backend; completion releases both.
    pub fn complete(&mut self) {
        self.release();
        self.regional_assignment.take();
    }

    /// Record a failed connection and return its backend for diagnostics.
    pub fn connection_failed(&mut self) -> Option<Arc<VmBackend>> {
        let backend = self.backend.as_ref().cloned();
        if let Some(backend) = &backend {
            backend.set_healthy(false);
            self.failed.push(backend.peer.clone());
        }
        self.release();
        backend
    }

    pub fn retry_allowed(&self) -> bool {
        self.regional_assignment.is_none() && self.hop_out.is_none() && self.attempts < MAX_ATTEMPTS
    }

    /// Select and reserve the next peer. Reservation happens before DNS awaits,
    /// preserving the cordon/drain admission boundary.
    pub async fn next_peer(
        &mut self,
        registry: &Registry,
        metrics: &Metrics,
        feed: &Feed,
    ) -> Result<Peer, RequestError> {
        let mut deployment = self
            .deployment
            .clone()
            .ok_or_else(|| RequestError::internal("no deployment in request state"))?;
        self.attempts += 1;
        if self.attempts > MAX_ATTEMPTS {
            return Err(RequestError::connect("exhausted upstream retries"));
        }
        self.release();

        if let Some(assignment) = &self.regional_assignment {
            if self.attempts != 1 || !assignment.backend.try_acquire() {
                return Err(RequestError::connect(
                    "regional assignment unavailable; replay forbidden",
                ));
            }
            let backend = assignment.backend.clone();
            self.backend = Some(backend.clone());
            let address = resolve_peer(&backend.address).await.ok_or_else(|| {
                RequestError::connect("regional assignment address did not resolve")
            })?;
            return Ok(peer(&backend, address));
        }

        let address = loop {
            let observed = deployment.clone();
            let changed = observed.ready_signal.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(current) = registry.get(&deployment.spec.id) {
                if !Arc::ptr_eq(&current, &deployment) {
                    check_flat_admission_refresh(&deployment, &current)?;
                    drop(changed);
                    deployment = current;
                    self.deployment = Some(deployment.clone());
                    continue;
                }
            }
            let backend = match deployment.select(&self.failed) {
                Some(backend) => backend,
                None => match tokio::select! {
                    result = wait_for_capacity(&deployment, &self.failed, metrics, feed) => result,
                    _ = &mut changed => continue,
                } {
                    Some(backend) => backend,
                    None => {
                        return Err(RequestError::connect(
                            "no healthy backend available for deployment",
                        ));
                    }
                },
            };
            if !backend.try_acquire() {
                self.failed.push(backend.peer.clone());
                continue;
            }
            self.backend = Some(backend.clone());
            match resolve_peer(&backend.address).await {
                Some(address) => break address,
                None => {
                    tracing::warn!(peer = %backend.peer, "upstream address did not resolve; marking unhealthy");
                    backend.set_healthy(false);
                    self.failed.push(backend.peer.clone());
                    self.release();
                }
            }
        };
        Ok(peer(
            self.backend
                .as_ref()
                .expect("selected backend remains in request state"),
            address,
        ))
    }
}

impl RequestControl {
    #[allow(clippy::too_many_arguments)]
    pub fn new(registry: Arc<Registry>, metrics: Arc<Metrics>, challenges: Arc<ChallengeTable>, auth: Arc<Authenticator>, guard: Arc<Guard>, feed: Arc<Feed>, auth_providers: Arc<crate::auth_providers::AuthProviderStore>, secrets: Arc<crate::secrets::SecretStore>) -> Self {
        Self { registry, metrics, challenges, auth, guard, feed, auth_providers, secrets, strip_cookies: Arc::from([]), hop: None, security_groups: None }
    }

    /// Enforce these security groups on every routed request.
    pub fn with_security_groups(mut self, groups: Arc<crate::security_groups::SecurityGroups>) -> Self {
        self.security_groups = Some(groups);
        self
    }

    /// Fleet mode: admit peers' hops, and forward when the hop allows it.
    pub fn with_fleet_hop(mut self, hop: Option<Arc<crate::fleet_hop::FleetHop>>) -> Self {
        self.hop = hop;
        self
    }

    /// Remove these cookies from every forwarded request (`APP_LB_STRIP_COOKIES`
    /// entries), except on their issuers' hosts (see [`StrippedCookie`]).
    pub fn with_stripped_cookies(mut self, entries: Vec<String>) -> Self {
        self.strip_cookies = StrippedCookie::from_entries(&entries).into();
        self
    }

    pub async fn next_peer(&self, state: &mut RequestState) -> Result<Peer, RequestError> {
        if let Some(hop) = &state.hop_out {
            // Once: a hop is never replayed.
            state.attempts += 1;
            if state.attempts > 1 {
                return Err(RequestError::connect("a fleet hop is never replayed"));
            }
            let fleet = self.hop.as_ref().ok_or_else(|| RequestError::internal("fleet hop without fleet mode"))?;
            let address = fleet.address_of(&hop.home).await.map_err(RequestError::connect)?;
            return Ok(Peer { address, tls: true, sni: hop.sni.clone(), tunnel: None });
        }
        let mut peer = state.next_peer(&self.registry, &self.metrics, &self.feed).await?;
        peer.tunnel = state.deployment.as_ref().and_then(|d| d.spec.tunnel.as_ref()).map(|t| TunnelTarget {
            node_id: t.node_id.clone(),
            relay_url: t.relay_url.clone(),
            epoch: t.epoch.clone(),
        });
        Ok(peer)
    }

    /// The peer a request for a `spread` deployment should go to, if this
    /// host should not serve it: nothing ready here, and either a peer has
    /// replicas ready or the controller asked a peer, not this host, to run it.
    fn spread_peer(&self, deployment: &Deployment) -> Option<String> {
        let spread = deployment.spec.placement.as_ref().is_some_and(|p| p.mode == crate::config::PlacementMode::Spread);
        if !spread || deployment.backends().iter().any(|b| !b.is_draining()) {
            return None;
        }
        let placer = crate::fleet_placement::placer()?;
        placer.peer_ready(&deployment.spec.id).or_else(|| {
            (placer.mine(&deployment.spec.id) == 0).then(|| placer.peer_targeted(&deployment.spec.id)).flatten()
        })
    }

    pub async fn decide(&self, head: &RequestHead, state: &mut RequestState) -> RequestDecision {
        let host = head.host();
        let path = head.uri.path().to_string();
        if let Some(answer) = head.uri.path().strip_prefix(ACME_CHALLENGE_PREFIX).and_then(|token| self.challenges.get(token)) {
            tracing::debug!(%path, "answering ACME http-01 challenge");
            return RequestDecision::Respond(ResponseData::plain(200, answer));
        }
        if path == FLEET_HEALTHZ && let Some(placer) = crate::fleet_placement::placer() {
            let state = placer.state();
            let status = if state == crate::fleet_placement::ACTIVE { 200 } else { 503 };
            return RequestDecision::Respond(ResponseData::plain(status, format!("{state}\n")));
        }
        // A peer's hop: admitted with the fleet's token only, and then judged
        // as the client it carries.
        let hopped;
        state.fleet = self.hop.is_some();
        let mut hop_origin = None;
        let head = match self.hop.as_ref().map(|h| h.inbound(&head.headers)) {
            Some(crate::fleet_hop::Inbound::Refused) => {
                tracing::warn!(peer = ?head.peer, "refused a fleet hop without the fleet's token");
                return RequestDecision::Respond(ResponseData::plain(403, "fleet hop refused\n"));
            }
            Some(crate::fleet_hop::Inbound::Valid { client, origin }) => {
                hop_origin = Some(origin);
                state.hop_in = true;
                let mut copy = head.clone();
                if let Some(ip) = client { copy.peer = Some(SocketAddr::new(ip, 0)); }
                hopped = copy;
                &hopped
            }
            _ => head,
        };
        state.client = head.peer.map(|p| p.ip());
        let mut routed = self.registry.route(host.as_deref(), &path);
        if routed.is_none() && let Some(foreign) = self.registry.route_foreign(host.as_deref(), &path) {
            // A pinned deployment's home, or, for a spread one this host does
            // not run, the peer that should take it.
            let home = foreign.spec.placement.as_ref().and_then(|p| p.home.clone())
                .or_else(|| crate::fleet_placement::placer().and_then(|p| p.peer_ready(&foreign.spec.id).or_else(|| p.peer_targeted(&foreign.spec.id))))
                .unwrap_or_default();
            if state.hop_in {
                // Exactly one hop: never forward a forwarded request.
                return RequestDecision::Respond(ResponseData::plain(503, format!("{} runs on {home}, not here; a fleet hop is never forwarded again\n", foreign.spec.id)));
            }
            match self.hop.as_ref().filter(|h| h.forwards()).and_then(|h| h.token().map(|t| (h, t))) {
                Some((hop, token)) => {
                    state.hop_out = Some(HopOut {
                        home,
                        sni: host.clone().unwrap_or_default(),
                        origin: hop.host().to_string(),
                        token,
                        client: head.peer.map(|p| p.ip()),
                        proto: if head.secure() { "https" } else { "http" },
                    });
                    routed = Some(foreign);
                }
                None => return RequestDecision::Respond(ResponseData::plain(404, "no deployment matches this request\n")),
            }
        }
        let facts = request_facts(head, host.as_deref(), &path, routed.as_deref());
        match self.guard.decide(&facts, crate::deployment::now_secs()) {
            GuardVerdict::Block(rule) => {
                tracing::info!(rule = %rule.id, matched = %rule.describe(), client = ?facts.client, %path, "refused by a guard rule");
                if let Some(d) = routed { state.set_deployment(d); }
                return RequestDecision::Respond(ResponseData::plain(403, "blocked\n"));
            }
            GuardVerdict::WouldBlock(rule) => tracing::warn!(rule = %rule.id, matched = %rule.describe(), client = ?facts.client, %path, "would have refused this request (APP_LB_GUARD_ENFORCE=0)"),
            GuardVerdict::Pass => {}
        }
        let Some(mut deployment) = routed else {
            tracing::debug!(?host, %path, "no deployment matches request");
            return RequestDecision::Respond(ResponseData::plain(404, "no deployment matches this request\n"));
        };
        let nominates = crate::gateway::HEADERS.iter().chain([crate::regional::GENERATION, crate::regional::ENVIRONMENT, crate::regional::PROBE, crate::regional::ACTIVE_PROBE].iter()).any(|n| head.headers.contains_key(*n));
        if nominates { if let Some(staged) = self.registry.staged(&deployment.spec.id) { deployment = staged; } }
        if head.headers.contains_key(crate::regional::PROBE) || head.headers.contains_key(crate::regional::ACTIVE_PROBE) {
            let result = if deployment.spec.maintenance { Err(503) } else if let (Some(router), Some(discovery)) = (&deployment.regional, &deployment.spec.discovery) {
                let regional = discovery.regional.as_ref().unwrap();
                if head.headers.contains_key(crate::regional::ACTIVE_PROBE) {
                    router.active_probe_local(regional, &discovery.service_id, discovery.region.as_deref().unwrap(), &head.headers, &head.method, &head.uri, host.as_deref().unwrap_or(""), &deployment.spec.health, &self.secrets).await
                        .map(|r| serde_json::to_string(&r).expect("active probe receipt serializes"))
                } else {
                    router.probe_local(regional, &discovery.service_id, discovery.region.as_deref().unwrap(), &head.headers, &head.method, &head.uri, host.as_deref().unwrap_or(""), &deployment.spec.health, &self.secrets).await
                        .map(|r| serde_json::to_string(&r).expect("probe receipt serializes"))
                }
            } else { Err(403) };
            state.set_deployment(deployment);
            return RequestDecision::Respond(match result { Ok(body) => ResponseData::plain(200, body), Err(status) => ResponseData::plain(status, "candidate probe refused or unhealthy\n") });
        }
        if let Some(groups) = &self.security_groups {
            let namespace = &deployment.spec.namespace;
            match groups.check(namespace, &deployment.spec.id, state.client, crate::deployment::now_secs()) {
                crate::security_groups::Verdict::Pass => {}
                crate::security_groups::Verdict::Deny { group } => {
                    tracing::info!(deployment = %deployment.spec.id, %namespace, %group, client = ?state.client, %path, "refused by a security group");
                    state.group_denial = Some(crate::siem::GroupDenial { namespace: namespace.clone(), group, enforced: true });
                    state.set_deployment(deployment);
                    return RequestDecision::Respond(ResponseData::plain(403, "this deployment does not admit requests from your address\n"));
                }
                // The home host judges a forwarded request again; reporting it
                // here too would count it twice.
                crate::security_groups::Verdict::Monitor { group } if state.hop_out.is_none() => {
                    tracing::debug!(deployment = %deployment.spec.id, %namespace, %group, client = ?state.client, "a monitoring security group would have refused this request");
                    state.group_denial = Some(crate::siem::GroupDenial { namespace: namespace.clone(), group, enforced: false });
                }
                crate::security_groups::Verdict::Monitor { .. } => {}
            }
        }
        match state.admit(&deployment, &head.headers, &self.secrets) {
            Ok(token) => state.gateway_token = token,
            Err(status) => { state.set_deployment(deployment); return RequestDecision::Respond(ResponseData::plain(status, "gateway admission refused\n")); }
        }
        if deployment.spec.maintenance {
            state.set_deployment(deployment);
            return RequestDecision::Respond(ResponseData::plain(503, "deployment is under maintenance\n"));
        }
        state.route_prefix = matched_strip_prefix(&deployment, host.as_deref(), &path);
        state.upstream_host = matched_upstream_host(&deployment, host.as_deref(), &path)
            .map(|upstream| (upstream, host.clone()));
        state.cookie_rewrite = strip_cookies(&head.headers, &cookies_to_strip(&self.strip_cookies, host.as_deref(), &deployment.spec.namespace));
        if let Some(mut gate) = deployment.spec.auth.clone() {
            if let Some(name) = gate.provider_ref.as_deref() {
                match self.auth_providers.get(&deployment.spec.namespace, name) {
                    Some(provider) => gate = provider.resolve(&gate),
                    None => { tracing::warn!(deployment = %deployment.spec.id, namespace = %deployment.spec.namespace, "auth gate references an unresolvable provider; refusing the request"); state.set_deployment(deployment); return RequestDecision::Respond(ResponseData::plain(500, format!("this deployment's sign-in gate inherits the auth provider {name:?}, which is not declared in its namespace\n"))); }
                }
            }
            let Some(route_host) = host.as_deref() else { state.set_deployment(deployment); return RequestDecision::Respond(ResponseData::plain(400, "this deployment requires sign-in, which needs a Host header\n")); };
            let auth_host = if gate.jwt_policy().is_some_and(|p| p.login_endpoint.is_some()) { head.uri.authority().map(|a| a.as_str()).or_else(|| head.headers.get(http::header::HOST).and_then(|v| v.to_str().ok())).unwrap_or(route_host) } else { route_host };
            let info = owned_request_info(head, auth_host, &path, self.auth.fronts_admin_api(&deployment.spec));
            state.forward_identity = gate.forward_identity;
            if path == gate.login_path() && head.method == http::Method::POST && gate.jwt_policy().is_some_and(|p| p.login_endpoint.is_some()) {
                state.pending_login = Some(PendingLogin { gate, deployment_id: deployment.spec.id.clone(), info, origin: head.headers.get("origin").and_then(|v| v.to_str().ok()).map(str::to_string) });
                state.set_deployment(deployment);
                return RequestDecision::ReadLoginBody;
            }
            match self.auth.decide(&gate, &deployment.spec.id, &deployment.spec.namespace, &info.borrowed()).await {
                AuthDecision::Allow(identity) => state.identity = *identity,
                AuthDecision::Answered(response) => { state.set_deployment(deployment); return RequestDecision::Respond(ResponseData::auth(response)); }
            }
        }
        if let Some((status, location)) = matched_redirect(&deployment, host.as_deref(), &head.uri) {
            state.set_deployment(deployment);
            return RequestDecision::Respond(ResponseData { status, body: String::new(), content_type: "text/plain; charset=utf-8", headers: vec![(http::header::LOCATION, location)], cache_control: None });
        }
        // A `spread` deployment with nothing ready here goes to a peer that
        // has replicas ready, or that is asked to boot one when this host is
        // not; otherwise it waits here for a cold start.
        // A client that still comes here directly is what a drain waits out.
        if !state.hop_in && let Some(placer) = crate::fleet_placement::placer()
            && deployment.spec.placement.as_ref().is_some_and(|p| p.mode == crate::config::PlacementMode::Spread) {
            placer.note_direct();
        }
        if state.hop_out.is_none() && !state.hop_in
            && let Some(peer) = self.spread_peer(&deployment)
            && let Some((hop, token)) = self.hop.as_ref().filter(|h| h.forwards()).and_then(|h| h.token().map(|t| (h, t)))
        {
            state.hop_out = Some(HopOut {
                home: peer,
                sni: host.clone().unwrap_or_default(),
                origin: hop.host().to_string(),
                token,
                client: head.peer.map(|p| p.ip()),
                proto: if head.secure() { "https" } else { "http" },
            });
        }
        // Everything past here is the home host's to serve: its feed, its
        // site files, its backends.
        if state.hop_out.is_some() {
            state.set_deployment(deployment);
            return RequestDecision::Proxy;
        }
        if let Some(expose) = deployment.spec.feed.as_ref().and_then(|f| f.expose.as_deref()) && path == expose {
            let link = match &host { Some(h) if head.secure() => format!("https://{h}{path}"), Some(h) => format!("http://{h}{path}"), None => path.clone() };
            let doc = crate::feed::rss(&deployment.spec.namespace, &link, &self.feed.recent(&deployment.spec.namespace, FEED_PAGE));
            state.set_deployment(deployment);
            return RequestDecision::Respond(ResponseData { status: 200, body: doc, content_type: "application/rss+xml; charset=utf-8", headers: vec![], cache_control: Some("public, max-age=300") });
        }
        if let Some(spec) = deployment.spec.site.clone() { state.set_deployment(deployment); return RequestDecision::ServeSite { spec, path }; }
        if state.fleet && self.auth.fronts_admin_api(&deployment.spec) {
            let token = self.hop.as_ref().and_then(|h| h.token());
            state.admin_hop = Some(hop_origin.zip(token));
            state.admin_client_seal = state.client.zip(self.hop.as_ref()).and_then(|(ip, h)| h.seal_client(&ip.to_string()));
        }
        // A tunnel with nothing to forward to is a remote app-lb that is not
        // there: its lease lapsed, or it does not answer. Say so, rather than
        // the bare 500 a failed upstream selection becomes.
        if deployment.spec.tunnel.is_some() && !deployment.backends().iter().any(|b| b.is_available()) {
            let mut offline = ResponseData::plain(503, "this tunnel is offline: the app-lb behind it is not connected\n");
            offline.headers.push((http::header::RETRY_AFTER, "30".into()));
            return RequestDecision::Respond(offline);
        }
        state.set_deployment(deployment);
        RequestDecision::Proxy
    }

    pub async fn continue_login(&self, state: &mut RequestState, body: &[u8]) -> RequestDecision {
        if body.len() > MAX_LOGIN_BODY { return RequestDecision::Respond(ResponseData::plain(413, "sign-in request is too large\n")); }
        let Some(pending) = state.pending_login.take() else { return RequestDecision::Respond(ResponseData::plain(500, "sign-in continuation is not pending\n")); };
        RequestDecision::Respond(ResponseData::auth(self.auth.heyo_login_submit(&pending.gate, &pending.deployment_id, &pending.info.borrowed(), pending.origin.as_deref(), body).await))
    }
}

fn request_facts<'a>(
    head: &'a RequestHead,
    host: Option<&'a str>,
    path: &'a str,
    deployment: Option<&'a Deployment>,
) -> RequestFacts<'a> {
    RequestFacts {
        client: head.peer.map(|peer| peer.ip()),
        host,
        path,
        method: head.method.as_str(),
        deployment: deployment.map(|deployment| deployment.spec.id.as_str()),
        user_agent: head.headers.get(http::header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.get(..MAX_SCANNED_UA).unwrap_or(value)),
    }
}

fn owned_request_info(head: &RequestHead, host: &str, path: &str, fronts_admin_api: bool) -> OwnedRequestInfo {
    OwnedRequestInfo { host: host.to_string(), path: path.to_string(), query: head.uri.query().map(str::to_string), cookies: head.headers.get_all(http::header::COOKIE).iter().filter_map(|v| v.to_str().ok()).map(str::to_string).collect(), secure: head.secure(), wants_html: head.headers.get(http::header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("text/html")), fronts_admin_api, bearer: head.headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string), client: head.peer.map(|p| p.ip()) }
}

fn matched_strip_prefix(deployment: &Deployment, host: Option<&str>, path: &str) -> Option<String> {
    deployment.spec.routes.iter().filter(|r| r.strip_prefix && r.matches(host, path)).max_by_key(|r| r.specificity()).and_then(|r| r.path_prefix.clone())
}

/// The `upstream_host` of the rule this request matched, chosen as routing chose
/// the deployment: the most specific match.
fn matched_upstream_host(deployment: &Deployment, host: Option<&str>, path: &str) -> Option<String> {
    deployment.spec.routes.iter().filter(|r| r.matches(host, path)).max_by_key(|r| r.specificity())?.upstream_host.clone()
}

/// The status and `Location` when the rule this request matched redirects. The
/// rule is chosen exactly as routing chose the deployment — the most specific
/// match — so a redirecting host on a site never shadows its serving host.
fn matched_redirect(deployment: &Deployment, host: Option<&str>, uri: &http::Uri) -> Option<(u16, String)> {
    let rule = deployment.spec.routes.iter().filter(|r| r.matches(host, uri.path())).max_by_key(|r| r.specificity())?;
    let redirect = rule.redirect.as_ref()?;
    let path = match rule.path_prefix.as_deref().filter(|_| rule.strip_prefix) {
        Some(prefix) => match uri.path().strip_prefix(prefix).unwrap_or(uri.path()) {
            "" => "/".to_string(),
            s if s.starts_with('/') => s.to_string(),
            s => format!("/{s}"),
        },
        None => uri.path().to_string(),
    };
    Some((redirect.status, redirect.location(&path, uri.query())))
}

fn strip_uri_prefix(uri: &http::Uri, prefix: &str) -> String {
    let suffix = uri.path().strip_prefix(prefix).unwrap_or(uri.path());
    let mut rewritten = if suffix.is_empty() { "/".to_string() } else if suffix.starts_with('/') { suffix.to_string() } else { format!("/{suffix}") };
    if let Some(query) = uri.query() { rewritten.push('?'); rewritten.push_str(query); }
    rewritten
}

impl Drop for RequestState {
    fn drop(&mut self) {
        self.release();
    }
}

fn peer(backend: &VmBackend, address: SocketAddr) -> Peer {
    Peer {
        address,
        tls: backend.tls,
        sni: backend.sni.clone(),
        tunnel: None,
    }
}

fn check_flat_admission_refresh(
    previous: &Deployment,
    current: &Deployment,
) -> Result<(), RequestError> {
    if current.spec.gateway != previous.spec.gateway
        || current.regional.is_some()
        || previous.regional.is_some()
    {
        return Err(RequestError::connect(
            "gateway policy changed after admission",
        ));
    }
    Ok(())
}

async fn resolve_peer(peer: &str) -> Option<SocketAddr> {
    tokio::net::lookup_host(peer).await.ok()?.next()
}

pub async fn wait_for_capacity(
    deployment: &Arc<Deployment>,
    exclude: &[String],
    metrics: &Metrics,
    feed: &Feed,
) -> Option<Arc<VmBackend>> {
    if !deployment.can_grow() {
        return None;
    }
    let _waiter = deployment.track_waiter();
    metrics.record_cold_start_wait(&deployment.spec.id);
    deployment.scale_signal.notify_one();
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(deployment.spec.scaling.cold_start_timeout_secs);
    tracing::info!(deployment = %deployment.spec.id,
        timeout_secs = deployment.spec.scaling.cold_start_timeout_secs,
        "holding request for cold start");
    loop {
        let notified = deployment.ready_signal.notified();
        if let Some(backend) = deployment.select(exclude) {
            metrics.record_cold_start_hit(&deployment.spec.id);
            return Some(backend);
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            tracing::warn!(deployment = %deployment.spec.id, "cold start timed out with no VM available");
            metrics.record_cold_start_timeout(&deployment.spec.id);
            feed.issue(
                &deployment.spec,
                format!("{}: cold start timed out", deployment.spec.id),
                format!(
                    "a request waited {}s and no VM became available",
                    deployment.spec.scaling.cold_start_timeout_secs
                ),
                crate::deployment::now_secs(),
            );
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeploymentSpec;

    /// A tunnel's backend is a bridge the dialer gives it; without one the
    /// tunnel says it is offline, and with one the node is told the client.
    mod tunnels {
        use super::*;

        #[tokio::test]
        async fn an_offline_tunnel_says_so_and_a_live_one_is_told_the_client() {
            let dir = tempfile::tempdir().unwrap();
            let registry = Arc::new(Registry::new(dir.path().join("state.json")));
            let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
                "id": "desktop", "namespace": "sam", "routes": [{"host": "desktop--sam.example"}],
                "tunnel": {"node_id": "ab".repeat(32)},
            }))
            .unwrap();
            let deployment = registry.upsert(spec);
            let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets"), None));
            let control = RequestControl::new(
                registry,
                Arc::new(Metrics::new()),
                Arc::new(crate::acme::ChallengeTable::new()),
                Arc::new(crate::auth::Authenticator::new(vec![7; 32], secrets.clone(), None, None)),
                Arc::new(crate::guard::Guard::new(dir.path().join("guard"), true)),
                Arc::new(Feed::new()),
                Arc::new(crate::auth_providers::AuthProviderStore::new(dir.path().join("providers"))),
                secrets,
            );
            let mut forged = http::HeaderMap::new();
            forged.insert(crate::proxy::TUNNEL_CLIENT_IP, "6.6.6.6".parse().unwrap());
            let head = RequestHead {
                method: http::Method::GET,
                uri: "http://desktop--sam.example/x".parse().unwrap(),
                headers: forged,
                peer: Some("198.51.100.7:5000".parse().unwrap()),
                tls_terminated: true,
            };

            let mut state = RequestState::default();
            match control.decide(&head, &mut state).await {
                RequestDecision::Respond(r) => {
                    assert_eq!(r.status, 503);
                    assert!(r.headers.iter().any(|(n, _)| n == http::header::RETRY_AFTER));
                }
                _ => panic!("an unbridged tunnel answers for itself"),
            }

            deployment.set_backends(vec![Arc::new(crate::deployment::VmBackend::for_upstream("127.0.0.1:9".into()))]);
            let mut state = RequestState::default();
            assert!(matches!(control.decide(&head, &mut state).await, RequestDecision::Proxy));
            let mods = state.forwarding_modifications(&"/x".parse().unwrap()).unwrap();
            assert!(mods.iter().any(|m| matches!(m,
                HeaderModification::Set(n, v) if n == crate::proxy::TUNNEL_CLIENT_IP && v == "198.51.100.7")),
                "the socket peer, not what the client claimed");
        }
    }

    /// The fleet hop's decisions, on us4: `local` runs here, `theirs` is
    /// pinned to us5.
    mod fleet_hop {
        use super::*;
        use crate::fleet_hop::{FleetHop, HOP, TOKEN};

        struct Fixture {
            control: RequestControl,
            _dir: tempfile::TempDir,
        }

        fn fixture(forward: bool) -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let fleet_dir = dir.path().join("fleet");
            std::fs::create_dir_all(&fleet_dir).unwrap();
            let write = |id: &str, home: &str| {
                let spec = serde_json::json!({
                    "spec": {"id": id, "routes": [{"host": format!("{id}.example")}], "upstreams": ["127.0.0.1:9"],
                             "placement": {"mode": "pinned", "home": home}}
                });
                std::fs::write(fleet_dir.join(format!("{id}.json")), serde_json::to_vec(&spec).unwrap()).unwrap();
            };
            write("local", "us4");
            write("theirs", "us5");
            // This host's admin deployment, fronting its admin listener.
            let admin = serde_json::json!({
                "spec": {"id": "admin-us4", "routes": [{"host": "us.example"}], "upstreams": ["127.0.0.1:9090"],
                         "placement": {"mode": "pinned", "home": "us4"}}
            });
            std::fs::write(fleet_dir.join("admin-us4.json"), serde_json::to_vec(&admin).unwrap()).unwrap();
            let fleet_records: Arc<dyn crate::fleet_store::Collection> = Arc::new(
                crate::fleet_store::FileCollection::new(&fleet_dir, ".json", crate::fleet_store::FileOptions::PLAIN),
            );
            let registry = Arc::new(Registry::new(dir.path().join("state.json")).with_fleet(fleet_records, "us4"));
            registry.load().unwrap();
            let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets"), None));
            let pg = crate::fleet_pg::PgStore::open_in("postgres://u@127.0.0.1:9/x", "us4", Duration::from_secs(1), "fleet").unwrap();
            let fleet = crate::fleet_sync::Fleet::new(pg, dir.path().join("meta.json"), vec![0; 32]);
            let hop = Arc::new(FleetHop::new("us4", fleet, forward));
            hop.set_token(Some("s3cret".into()));
            let control = RequestControl::new(
                registry,
                Arc::new(Metrics::new()),
                Arc::new(crate::acme::ChallengeTable::new()),
                Arc::new(crate::auth::Authenticator::with_admin_addr(vec![7; 32], secrets.clone(), None, None, Some("127.0.0.1:9090".into()))),
                Arc::new(crate::guard::Guard::new(dir.path().join("guard"), true)),
                Arc::new(Feed::new()),
                Arc::new(crate::auth_providers::AuthProviderStore::new(dir.path().join("providers"))),
                secrets,
            )
            .with_fleet_hop(Some(hop));
            Fixture { control, _dir: dir }
        }

        fn head(host: &str, headers: &[(&'static str, &str)]) -> RequestHead {
            let mut h = http::HeaderMap::new();
            for (k, v) in headers {
                h.insert(*k, v.parse().unwrap());
            }
            RequestHead {
                method: http::Method::GET,
                uri: format!("http://{host}/x").parse().unwrap(),
                headers: h,
                peer: Some("198.51.100.7:5000".parse().unwrap()),
                tls_terminated: true,
            }
        }

        fn names(mods: &[HeaderModification]) -> Vec<String> {
            mods.iter()
                .map(|m| match m {
                    HeaderModification::Set(n, v) => format!("set {n}={}", v.to_str().unwrap()),
                    HeaderModification::Remove(n) => format!("remove {n}"),
                    HeaderModification::RewriteUri(u) => format!("rewrite {u}"),
                })
                .collect()
        }

        #[tokio::test]
        async fn a_request_for_another_hosts_deployment_hops_there_once() {
            let f = fixture(true);
            let mut state = RequestState::default();
            let decision = f.control.decide(&head("theirs.example", &[(TOKEN, "client-sent")]), &mut state).await;
            assert!(matches!(decision, RequestDecision::Proxy));
            let mods = names(&state.forwarding_modifications(&"/x".parse().unwrap()).unwrap());
            assert!(mods.contains(&"remove x-heyo-fleet-token".to_string()), "{mods:?}");
            assert!(mods.contains(&"set x-heyo-fleet-hop=us4".to_string()));
            assert!(mods.contains(&"set x-heyo-fleet-token=s3cret".to_string()));
            assert!(mods.contains(&"set x-forwarded-for=198.51.100.7".to_string()), "the client, not what it claimed");
            assert!(mods.contains(&"set x-forwarded-proto=https".to_string()));
            assert!(!state.retry_allowed(), "never replayed");
            // us5 is not a live member here, so there is no address: a connect
            // error, not a guess.
            assert!(f.control.next_peer(&mut state).await.is_err());
            assert!(f.control.next_peer(&mut state).await.is_err(), "and no second attempt");
        }

        #[tokio::test]
        async fn a_hop_without_the_token_is_refused() {
            let f = fixture(true);
            let mut state = RequestState::default();
            let decision = f.control.decide(&head("local.example", &[(HOP, "us5")]), &mut state).await;
            assert!(matches!(decision, RequestDecision::Respond(ResponseData { status: 403, .. })));
            let decision = f.control.decide(&head("local.example", &[(HOP, "us5"), (TOKEN, "wrong!")]), &mut RequestState::default()).await;
            assert!(matches!(decision, RequestDecision::Respond(ResponseData { status: 403, .. })));
        }

        #[tokio::test]
        async fn a_hop_is_never_forwarded_again() {
            let f = fixture(true);
            let hop = [(HOP, "us5"), (TOKEN, "s3cret")];
            let decision = f.control.decide(&head("theirs.example", &hop), &mut RequestState::default()).await;
            assert!(matches!(decision, RequestDecision::Respond(ResponseData { status: 503, .. })), "not a bounce");
        }

        #[tokio::test]
        async fn a_hop_for_a_local_deployment_is_served_here_as_its_client() {
            let f = fixture(true);
            let mut state = RequestState::default();
            let hop = [(HOP, "us5"), (TOKEN, "s3cret"), ("x-forwarded-for", "203.0.113.9"), ("x-auth-request-email", "forged@x")];
            let decision = f.control.decide(&head("local.example", &hop), &mut state).await;
            assert!(matches!(decision, RequestDecision::Proxy));
            assert!(state.hop_in && state.hop_out.is_none());
            assert_eq!(state.client(), Some("203.0.113.9".parse().unwrap()), "the hop's client, not the peer host");
            let mods = names(&state.forwarding_modifications(&"/x".parse().unwrap()).unwrap());
            assert!(mods.contains(&"remove x-auth-request-email".to_string()), "{mods:?}");
            assert!(mods.contains(&"remove x-heyo-fleet-token".to_string()));
            assert!(!mods.iter().any(|m| m.starts_with("set x-heyo-fleet")));
        }

        /// The admin listener forwards admin calls itself (`fleet_admin`), so
        /// what reaches it says who the client is — as this host judged it —
        /// and, for a peer's hop, carries the hop for it to check again.
        #[tokio::test]
        async fn this_hosts_admin_listener_is_told_the_client_and_the_hop() {
            let f = fixture(true);
            let mut state = RequestState::default();
            let claimed = [(crate::fleet_admin::CLIENT, "10.0.0.1"), ("x-forwarded-for", "10.0.0.2")];
            assert!(matches!(f.control.decide(&head("us.example", &claimed), &mut state).await, RequestDecision::Proxy));
            let mods = names(&state.forwarding_modifications(&"/x".parse().unwrap()).unwrap());
            assert!(mods.contains(&"remove x-heyo-fleet-client".to_string()), "{mods:?}");
            assert!(mods.contains(&"set x-heyo-fleet-client=198.51.100.7".to_string()), "the socket peer, not a claim: {mods:?}");
            // Sealed, so the admin listener can tell this host named it.
            assert!(mods.contains(&"remove x-heyo-fleet-client-seal".to_string()), "{mods:?}");
            let seal = crate::fleet_hop::client_seal(b"s3cret", "198.51.100.7");
            assert!(mods.contains(&format!("set x-heyo-fleet-client-seal={seal}")), "{mods:?}");
            assert!(!mods.iter().any(|m| m.starts_with("set x-heyo-fleet-hop")), "not a hop");

            let mut state = RequestState::default();
            let hop = [(HOP, "us5"), (TOKEN, "s3cret"), ("x-forwarded-for", "203.0.113.9")];
            assert!(matches!(f.control.decide(&head("us.example", &hop), &mut state).await, RequestDecision::Proxy));
            let mods = names(&state.forwarding_modifications(&"/x".parse().unwrap()).unwrap());
            assert!(mods.contains(&"set x-heyo-fleet-hop=us5".to_string()), "{mods:?}");
            assert!(mods.contains(&"set x-heyo-fleet-token=s3cret".to_string()));
            assert!(mods.contains(&"set x-heyo-fleet-client=203.0.113.9".to_string()));

            // Any other deployment never sees the fleet's headers.
            let mut state = RequestState::default();
            assert!(matches!(f.control.decide(&head("local.example", &hop), &mut state).await, RequestDecision::Proxy));
            let mods = names(&state.forwarding_modifications(&"/x".parse().unwrap()).unwrap());
            assert!(!mods.iter().any(|m| m.starts_with("set x-heyo-fleet")), "{mods:?}");
        }

        #[tokio::test]
        async fn without_forwarding_another_hosts_deployment_is_not_found() {
            let f = fixture(false);
            let decision = f.control.decide(&head("theirs.example", &[]), &mut RequestState::default()).await;
            assert!(matches!(decision, RequestDecision::Respond(ResponseData { status: 404, .. })));
        }
    }

    #[test]
    fn owned_request_head_prefers_authority_and_preserves_socket_and_tls_facts() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::HOST, "stale.example:8080".parse().unwrap());
        headers.append(http::header::COOKIE, "a=1".parse().unwrap());
        headers.append(http::header::COOKIE, "b=2".parse().unwrap());
        let head = RequestHead {
            method: http::Method::GET,
            uri: "https://User@Live.Example:443/path".parse().unwrap(),
            headers,
            peer: Some("127.0.0.1:4321".parse().unwrap()),
            tls_terminated: true,
        };
        assert_eq!(head.host().as_deref(), Some("live.example"));
        let info = owned_request_info(&head, "Live.Example:443", "/path", false);
        assert_eq!(info.cookies, ["a=1", "b=2"]);
        assert_eq!(info.client, Some("127.0.0.1".parse().unwrap()));
        assert!(info.secure);
    }

    #[test]
    fn forwarding_plan_rewrites_path_without_losing_query() {
        let mut state = RequestState::default();
        state.route_prefix = Some("/manager".into());
        let uri = "/manager/v1/read?name=a%2Fb".parse().unwrap();
        let modifications = state.forwarding_modifications(&uri).unwrap();
        assert!(matches!(
            modifications.as_slice(),
            [HeaderModification::RewriteUri(value)] if value == "/v1/read?name=a%2Fb"
        ));
    }

    #[test]
    fn forwarding_plan_sends_the_upstream_host_and_keeps_the_original() {
        let mut state = RequestState::default();
        state.upstream_host = Some(("cloud.example.com".into(), Some("preview.example.com".into())));
        let modifications = state.forwarding_modifications(&"/health".parse().unwrap()).unwrap();
        let set = |name: &http::HeaderName| modifications.iter().find_map(|m| match m {
            HeaderModification::Set(n, v) if n == name => Some(v.to_str().unwrap().to_string()),
            _ => None,
        });
        assert_eq!(set(&http::header::HOST).as_deref(), Some("cloud.example.com"));
        assert_eq!(set(&http::HeaderName::from_static("x-forwarded-host")).as_deref(), Some("preview.example.com"));

        // Without the option nothing touches the client's Host.
        let plain = RequestState::default().forwarding_modifications(&"/health".parse().unwrap()).unwrap();
        assert!(!plain.iter().any(|m| matches!(m, HeaderModification::Set(n, _) if n == http::header::HOST)));
    }

    #[test]
    fn upstream_host_comes_from_the_most_specific_matching_route() {
        let spec: crate::config::DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id": "cloud", "upstreams": ["127.0.0.1:9000"],
            "routes": [
                {"host": "cloud.example.com"},
                {"host": "app.example.com", "path_prefix": "/cloud", "strip_prefix": true, "upstream_host": "cloud.example.com"}
            ]
        })).unwrap();
        let deployment = Deployment::new(spec);
        assert_eq!(matched_upstream_host(&deployment, Some("app.example.com"), "/cloud/health").as_deref(), Some("cloud.example.com"));
        assert_eq!(matched_upstream_host(&deployment, Some("cloud.example.com"), "/health"), None);
    }

    #[test]
    fn guard_facts_trust_the_socket_peer_not_forwarding_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        let head = RequestHead {
            method: http::Method::DELETE,
            uri: "/private".parse().unwrap(),
            headers,
            peer: Some("192.0.2.4:1234".parse().unwrap()),
            tls_terminated: false,
        };
        let facts = request_facts(&head, Some("app.example"), "/private", None);
        assert_eq!(facts.client, Some("192.0.2.4".parse().unwrap()));
        assert_eq!(facts.method, "DELETE");
        assert_eq!(facts.host, Some("app.example"));
    }

    #[test]
    fn auth_forwarding_sanitizes_identity_but_rejects_invalid_session_token() {
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"app", "routes":[{"host":"app.example"}],
            "upstreams":["127.0.0.1:8000"],
            "auth":{"provider":"app-token", "forward_identity":true}
        })).unwrap();
        let mut state = RequestState::default();
        state.set_deployment(Arc::new(Deployment::new(spec)));
        state.forward_identity = true;
        state.identity = Some(Identity {
            subject: "user\nspoofed: yes".into(),
            email: String::new(),
            name: None,
            hosted_domain: None,
            session_token: Some("bad\ntoken".into()),
        });
        assert!(state.forwarding_modifications(&"/".parse().unwrap()).is_err());

        state.identity.as_mut().unwrap().session_token = Some("valid-token".into());
        let modifications = state.forwarding_modifications(&"/".parse().unwrap()).unwrap();
        assert!(modifications.iter().any(|modification| matches!(
            modification,
            HeaderModification::Set(name, value)
                if name == "x-auth-request-user" && value == "userspoofed: yes"
        )));
        assert!(!modifications.iter().any(|modification| matches!(
            modification,
            HeaderModification::Set(name, _) if name == "x-auth-request-email"
        )));
    }

    #[tokio::test]
    async fn request_decisions_preserve_acme_maintenance_and_auth_ordering() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(Registry::new(dir.path().join("state.json")));
        let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets"), None));
        let challenges = Arc::new(ChallengeTable::new());
        challenges.publish("live".into(), "live.thumbprint".into());
        let control = RequestControl::new(
            registry.clone(), Arc::new(Metrics::new()), challenges,
            Arc::new(Authenticator::new(vec![7; 32], secrets.clone(), None, None)),
            Arc::new(Guard::new(dir.path().join("guard"), true)), Arc::new(Feed::new()),
            Arc::new(crate::auth_providers::AuthProviderStore::new(dir.path().join("providers"))),
            secrets,
        );
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"app", "routes":[{"host":"app.example"}],
            "upstreams":["127.0.0.1:8000"], "maintenance":true,
            "auth":{"provider_ref":"missing"}
        })).unwrap();
        registry.upsert(spec.clone());
        let mut head = RequestHead {
            method: http::Method::GET,
            uri: "http://unrouted.example/.well-known/acme-challenge/live".parse().unwrap(),
            headers: http::HeaderMap::new(), peer: None, tls_terminated: false,
        };
        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head, &mut state).await,
            RequestDecision::Respond(r) if r.status == 200 && r.body == "live.thumbprint"));
        assert!(state.deployment().is_none());
        head.uri = "http://unrouted.example/.well-known/acme-challenge/unknown".parse().unwrap();
        assert!(matches!(control.decide(&head, &mut RequestState::default()).await,
            RequestDecision::Respond(r) if r.status == 404));
        head.uri = "http://app.example/private".parse().unwrap();
        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head, &mut state).await,
            RequestDecision::Respond(r) if r.status == 503));
        assert_eq!(state.deployment().unwrap().spec.id, "app");
        assert!(state.backend().is_none());
        let mut active = spec;
        active.maintenance = false;
        registry.upsert(active.clone());
        assert!(matches!(control.decide(&head, &mut RequestState::default()).await,
            RequestDecision::Respond(r) if r.status == 500 && r.body.contains("not declared")));
        active.auth = None;
        registry.upsert(active);
        assert!(matches!(control.decide(&head, &mut RequestState::default()).await,
            RequestDecision::Proxy));
    }

    #[tokio::test]
    async fn a_security_group_refuses_unlisted_clients_before_anything_else_runs() {
        use crate::security_groups::{GroupSpec, Mode, SecurityGroups};
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(Registry::new(dir.path().join("state.json")));
        let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets"), None));
        let groups = Arc::new(SecurityGroups::new(dir.path().join("sg.json")));
        let control = RequestControl::new(
            registry.clone(), Arc::new(Metrics::new()), Arc::new(ChallengeTable::new()),
            Arc::new(Authenticator::new(vec![7; 32], secrets.clone(), None, None)),
            Arc::new(Guard::new(dir.path().join("guard"), true)), Arc::new(Feed::new()),
            Arc::new(crate::auth_providers::AuthProviderStore::new(dir.path().join("providers"))),
            secrets,
        ).with_security_groups(groups.clone());
        for (id, host) in [("api", "api.example"), ("web", "web.example")] {
            registry.upsert(serde_json::from_value(serde_json::json!({
                "id": id, "namespace": "sam", "routes": [{"host": host}], "upstreams": ["127.0.0.1:8000"],
            })).unwrap());
        }
        let spec = |mode| GroupSpec { description: None, cidrs: vec!["203.0.113.0/24".into()], deployments: vec!["api".into()], mode };
        groups.put("sam", "office", spec(Mode::Enforce), None, 1).unwrap();
        let head = |host: &str, peer: &str| RequestHead {
            method: http::Method::GET,
            uri: format!("http://{host}/").parse().unwrap(),
            headers: http::HeaderMap::new(),
            peer: Some(SocketAddr::new(peer.parse().unwrap(), 4000)),
            tls_terminated: false,
        };
        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head("api.example", "198.51.100.1"), &mut state).await,
            RequestDecision::Respond(r) if r.status == 403));
        assert_eq!(state.group_denial(), Some(&crate::siem::GroupDenial { namespace: "sam".into(), group: "office".into(), enforced: true }));
        assert_eq!(state.deployment().unwrap().spec.id, "api", "the refusal is counted against the deployment");
        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head("api.example", "203.0.113.5"), &mut state).await, RequestDecision::Proxy));
        assert!(state.group_denial().is_none());
        // `web` is not covered.
        assert!(matches!(control.decide(&head("web.example", "198.51.100.1"), &mut RequestState::default()).await, RequestDecision::Proxy));
        // Monitor mode lets it through and says so.
        groups.put("sam", "office", spec(Mode::Monitor), None, 2).unwrap();
        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head("api.example", "198.51.100.1"), &mut state).await, RequestDecision::Proxy));
        assert!(state.group_denial().is_some_and(|d| !d.enforced));
    }

    #[tokio::test]
    async fn a_redirecting_route_answers_while_the_sites_other_host_serves() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(Registry::new(dir.path().join("state.json")));
        let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets"), None));
        let control = RequestControl::new(
            registry.clone(), Arc::new(Metrics::new()), Arc::new(ChallengeTable::new()),
            Arc::new(Authenticator::new(vec![7; 32], secrets.clone(), None, None)),
            Arc::new(Guard::new(dir.path().join("guard"), true)), Arc::new(Feed::new()),
            Arc::new(crate::auth_providers::AuthProviderStore::new(dir.path().join("providers"))),
            secrets,
        );
        registry.upsert(serde_json::from_value(serde_json::json!({
            "id":"marketing", "site":{"root":"/srv/marketing"},
            "routes":[
                {"host":"heyo.example"},
                {"host":"docs.heyo.example", "redirect":{"to":"https://heyo.example/docs"}},
                {"host":"old.heyo.example", "path_prefix":"/blog", "strip_prefix":true,
                 "redirect":{"to":"https://blog.example/", "status":308}},
                {"host":"gone.heyo.example", "redirect":{"to":"https://heyo.example/", "keep_path":false, "status":302}}
            ]
        })).unwrap());
        let decide = |uri: &'static str| {
            let control = &control;
            async move {
                let head = RequestHead { method: http::Method::GET, uri: uri.parse().unwrap(),
                    headers: http::HeaderMap::new(), peer: None, tls_terminated: true };
                control.decide(&head, &mut RequestState::default()).await
            }
        };
        let location = |d: RequestDecision| match d {
            RequestDecision::Respond(r) => {
                let to = r.headers.iter().find(|(n, _)| n == http::header::LOCATION).map(|(_, v)| v.clone());
                (r.status, to.unwrap_or_default())
            }
            _ => panic!("expected a redirect"),
        };
        assert_eq!(location(decide("https://docs.heyo.example/").await), (301, "https://heyo.example/docs/".into()));
        assert_eq!(location(decide("https://docs.heyo.example/guide/start?x=1").await),
            (301, "https://heyo.example/docs/guide/start?x=1".into()));
        assert_eq!(location(decide("https://old.heyo.example/blog/post").await), (308, "https://blog.example/post".into()));
        assert_eq!(location(decide("https://gone.heyo.example/a?b").await), (302, "https://heyo.example/".into()));
        assert!(matches!(decide("https://heyo.example/docs/").await,
            RequestDecision::ServeSite { path, .. } if path == "/docs/"));
    }

    #[test]
    fn host_and_prefix_edge_cases_survive_extraction() {
        for (raw, expected) in [(Some("Demo.Local:6188"), Some("demo.local")),
            (Some("[::1]:8080"), Some("[::1]")), (None, None)] {
            let mut head = RequestHead {
                method: http::Method::GET, uri: "/".parse().unwrap(),
                headers: http::HeaderMap::new(), peer: None, tls_terminated: false,
            };
            if let Some(raw) = raw { head.headers.insert(http::header::HOST, raw.parse().unwrap()); }
            assert_eq!(head.host().as_deref(), expected);
        }
        assert_eq!(strip_uri_prefix(&"/manager".parse().unwrap(), "/manager"), "/");
        assert_eq!(strip_uri_prefix(&"/manager?x=1".parse().unwrap(), "/manager"), "/?x=1");
    }

    #[tokio::test]
    async fn peer_resolution_is_async_and_fallible() {
        assert_eq!(
            resolve_peer("127.0.0.1:8080").await,
            Some("127.0.0.1:8080".parse().unwrap())
        );
        assert!(
            resolve_peer("localhost:8080")
                .await
                .is_some_and(|address| address.ip().is_loopback())
        );
        assert_eq!(resolve_peer("no-port").await, None);
        assert!(
            resolve_peer("definitely-not-a-real-host.invalid:80")
                .await
                .is_none()
        );
    }

    #[test]
    fn request_state_releases_once_and_on_drop() {
        let backend = Arc::new(VmBackend::new(
            "sb-1".into(),
            "10.0.0.1:80".parse().unwrap(),
        ));
        // A second request distinguishes exact-once release from a saturating
        // double release which would incorrectly erase someone else's work.
        backend.acquire();
        backend.acquire();
        let mut state = RequestState::default();
        state.set_reserved_backend(backend.clone());
        state.release();
        state.release();
        assert_eq!(backend.in_flight(), 1);
        backend.acquire();
        state.set_reserved_backend(backend.clone());
        drop(state);
        assert_eq!(
            backend.in_flight(),
            1,
            "cancellation must return the reservation"
        );
        backend.release();
    }

    #[tokio::test]
    async fn regional_completion_releases_assignment_but_failed_attempt_does_not() {
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"app", "routes":[{"host":"app.example"}],
            "discovery":{"service_id":"svc","region":"us3","regional":{
                "gateway_id":"us","backend_server_id":"host-us","environment":"test","auth":{"secret":"peer"}}}
        })).unwrap();
        let deployment = Arc::new(Deployment::new(spec));
        let router = deployment.regional.as_ref().unwrap();
        let regional = deployment.spec.discovery.as_ref().unwrap().regional.as_ref().unwrap();
        let backend = Arc::new(VmBackend::for_upstream("127.0.0.1:8888".into()));
        let snapshot = serde_json::from_value(serde_json::json!({
            "protocolVersion":1,"serviceId":"svc","environment":"test","region":"us3",
            "gatewayId":"us","bootId":router.boot_id,"version":1,"operationId":"op",
            "phase":"wait_policy_adopted","proposalGeneration":1,"activeGeneration":1,
            "drainTarget":"us3","closedThroughGeneration":0,"endpoints":[],"policies":[{
                "generation":1,"policy":{"version":1,"regions":[{"region":"us3","weight":1,
                    "gateways":[{"id":"us","backendServerId":"host-us","url":"https://us.example"}]}]}}]
        })).unwrap();
        router.apply(snapshot, regional, "svc", "us3", vec![backend.clone()]).unwrap();
        let secrets = crate::secrets::SecretStore::new("unused-request-control-test", None);
        let mut request = RequestState::default();
        request.set_deployment(deployment.clone());
        request.admit(&deployment, &http::HeaderMap::new(), &secrets).unwrap();
        let registry = Registry::new("unused-request-control-registry");
        let metrics = Metrics::new();
        let feed = Feed::new();
        request.next_peer(&registry, &metrics, &feed).await.unwrap();
        assert_eq!(backend.in_flight(), 1);
        request.connection_failed();
        assert_eq!(backend.in_flight(), 0);
        assert!(!request.retry_allowed());
        assert!(request.next_peer(&registry, &metrics, &feed).await.is_err());
        assert_eq!(router.status(regional, true)["report"]["localTarget"], 1);
        request.complete();
        assert_eq!(router.status(regional, true)["report"]["localTarget"], 0);
        assert_eq!(router.status(regional, true)["report"]["outgoingTarget"], 0);
        request.complete();
        drop(request);
    }

    #[test]
    fn stale_flat_admission_cannot_be_replayed_into_a_regional_route() {
        let flat: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"app", "routes":[{"host":"app.example"}],
            "discovery":{"service_id":"svc"}, "upstreams":["127.0.0.1:8000"]
        }))
        .unwrap();
        let previous = Deployment::new(flat.clone());
        let mut refreshed = flat.clone();
        refreshed.upstreams = vec!["127.0.0.1:8001".into()];
        assert!(check_flat_admission_refresh(&previous, &Deployment::new(refreshed)).is_ok());
        let mut regional = flat;
        regional.discovery.as_mut().unwrap().region = Some("us3".into());
        regional.discovery.as_mut().unwrap().regional = Some(serde_json::from_value(serde_json::json!({
            "gateway_id":"us", "backend_server_id":"host-us", "environment":"prod", "auth":{"secret":"peer"}
        })).unwrap());
        let current = Deployment::new(regional);
        assert!(check_flat_admission_refresh(&previous, &current).is_err());
        assert!(check_flat_admission_refresh(&current, &previous).is_err());
    }

    fn cookies(values: &[&str]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for v in values { headers.append(http::header::COOKIE, v.parse().unwrap()); }
        headers
    }

    #[test]
    fn parse_cookie_names_trims_and_drops_empties() {
        assert_eq!(parse_cookie_names(" heyo_token , ,applb_session,"), ["heyo_token", "applb_session"]);
        assert!(parse_cookie_names("").is_empty());
    }

    #[test]
    fn strip_cookies_removes_only_named_cookies_across_headers() {
        let names = vec!["heyo_token"];
        let out = strip_cookies(&cookies(&["a=1; heyo_token=secret", "b=2"]), &names);
        assert_eq!(out, Some(Some(http::HeaderValue::from_static("a=1; b=2"))));
        // Exact, case-sensitive names: neither a prefix nor a different case matches.
        assert_eq!(strip_cookies(&cookies(&["heyo_token_x=1; Heyo_Token=2"]), &names), None);
        // A value may itself contain `=`; only the name decides.
        let out = strip_cookies(&cookies(&["x=a=b; heyo_token=c=d"]), &names);
        assert_eq!(out, Some(Some(http::HeaderValue::from_static("x=a=b"))));
    }

    #[test]
    fn strip_cookies_removes_the_header_when_nothing_survives() {
        let names = vec!["heyo_token"];
        assert_eq!(strip_cookies(&cookies(&["heyo_token=secret"]), &names), Some(None));
        assert_eq!(strip_cookies(&cookies(&[" heyo_token=a ;heyo_token=b;"]), &names), Some(None));
    }

    #[test]
    fn strip_cookies_leaves_requests_alone_without_a_match_or_a_list() {
        let names = vec!["heyo_token"];
        assert_eq!(strip_cookies(&cookies(&["a=1"]), &names), None);
        assert_eq!(strip_cookies(&http::HeaderMap::new(), &names), None);
        assert_eq!(strip_cookies(&cookies(&["heyo_token=secret"]), &[]), None);
    }

    #[test]
    fn strip_cookies_drops_an_unparseable_header_rather_than_forwarding_it() {
        let names = vec!["heyo_token"];
        let mut headers = cookies(&["a=1"]);
        headers.append(http::header::COOKIE, http::HeaderValue::from_bytes(b"heyo_token=\xff").unwrap());
        assert_eq!(strip_cookies(&headers, &names), Some(Some(http::HeaderValue::from_static("a=1"))));
    }

    #[tokio::test]
    async fn configured_cookies_never_reach_the_upstream() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(Registry::new(dir.path().join("state.json")));
        let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets"), None));
        let control = RequestControl::new(
            registry.clone(), Arc::new(Metrics::new()), Arc::new(ChallengeTable::new()),
            Arc::new(Authenticator::new(vec![7; 32], secrets.clone(), None, None)),
            Arc::new(Guard::new(dir.path().join("guard"), true)), Arc::new(Feed::new()),
            Arc::new(crate::auth_providers::AuthProviderStore::new(dir.path().join("providers"))),
            secrets,
        ).with_stripped_cookies(vec!["heyo_token".into()]);
        registry.upsert(serde_json::from_value(serde_json::json!({
            "id":"app", "routes":[{"host":"app.example"}], "upstreams":["127.0.0.1:8000"]
        })).unwrap());
        let uri: http::Uri = "http://app.example/".parse().unwrap();
        let head = |values: &[&str]| RequestHead {
            method: http::Method::GET, uri: uri.clone(), headers: cookies(values), peer: None, tls_terminated: false,
        };
        let cookie_mods = |state: &RequestState| state.forwarding_modifications(&uri).unwrap().into_iter()
            .filter(|m| matches!(m, HeaderModification::Remove(n) | HeaderModification::Set(n, _) if n == http::header::COOKIE))
            .collect::<Vec<_>>();

        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head(&["a=1; heyo_token=secret"]), &mut state).await, RequestDecision::Proxy));
        assert!(matches!(cookie_mods(&state).as_slice(),
            [HeaderModification::Set(_, v)] if v == "a=1"));

        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head(&["heyo_token=secret"]), &mut state).await, RequestDecision::Proxy));
        assert!(matches!(cookie_mods(&state).as_slice(), [HeaderModification::Remove(_)]));

        let mut state = RequestState::default();
        assert!(matches!(control.decide(&head(&["a=1"]), &mut state).await, RequestDecision::Proxy));
        assert!(cookie_mods(&state).is_empty());
    }

    #[test]
    fn stripped_cookie_entries_group_issuers_by_name() {
        let rules = StrippedCookie::from_entries(&parse_cookie_names(
            "heyo_token@Auth.Heyo.Computer., applb_session, heyo_token@auth2.example, heyo_token@auth.heyo.computer, @x.example, y@",
        ));
        assert_eq!(rules, [
            StrippedCookie { name: "heyo_token".into(), issuers: vec!["auth.heyo.computer".into(), "auth2.example".into()] },
            StrippedCookie { name: "applb_session".into(), issuers: vec![] },
        ]);
    }

    #[test]
    fn an_issuer_keeps_its_cookie_only_for_an_operator_deployment() {
        let rules = StrippedCookie::from_entries(&["heyo_token@auth.heyo.computer".into(), "other".into()]);
        assert_eq!(cookies_to_strip(&rules, Some("auth.heyo.computer"), "default"), ["other"]);
        // Any other host, a tenant serving the issuer's host, or no host at all: stripped.
        assert_eq!(cookies_to_strip(&rules, Some("crm.heyo.work"), "default"), ["heyo_token", "other"]);
        assert_eq!(cookies_to_strip(&rules, Some("auth.heyo.computer"), "marketing"), ["heyo_token", "other"]);
        assert_eq!(cookies_to_strip(&rules, None, "default"), ["heyo_token", "other"]);
    }

    /// The auth service behind this app-lb reads its own session cookie back on
    /// `/oauth/authorize`; stripping it there loops every sign-in to `/login`.
    #[tokio::test]
    async fn the_issuer_receives_its_own_cookie_and_nobody_else_does() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(Registry::new(dir.path().join("state.json")));
        let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets"), None));
        let control = RequestControl::new(
            registry.clone(), Arc::new(Metrics::new()), Arc::new(ChallengeTable::new()),
            Arc::new(Authenticator::new(vec![7; 32], secrets.clone(), None, None)),
            Arc::new(Guard::new(dir.path().join("guard"), true)), Arc::new(Feed::new()),
            Arc::new(crate::auth_providers::AuthProviderStore::new(dir.path().join("providers"))),
            secrets,
        ).with_stripped_cookies(vec!["heyo_token@auth.example".into()]);
        registry.upsert(serde_json::from_value(serde_json::json!({
            "id":"auth", "routes":[{"host":"auth.example"}], "upstreams":["127.0.0.1:8000"]
        })).unwrap());
        registry.upsert(serde_json::from_value(serde_json::json!({
            "id":"app", "namespace":"tenant", "routes":[{"host":"app.example"}], "upstreams":["127.0.0.1:8001"]
        })).unwrap());
        let cookie_mods = |state: &RequestState, uri: &http::Uri| state.forwarding_modifications(uri).unwrap().into_iter()
            .filter(|m| matches!(m, HeaderModification::Remove(n) | HeaderModification::Set(n, _) if n == http::header::COOKIE))
            .count();
        for (url, stripped) in [("http://auth.example/oauth/authorize", 0), ("http://app.example/", 1)] {
            let uri: http::Uri = url.parse().unwrap();
            let head = RequestHead { method: http::Method::GET, uri: uri.clone(), headers: cookies(&["heyo_token=secret"]), peer: None, tls_terminated: false };
            let mut state = RequestState::default();
            assert!(matches!(control.decide(&head, &mut state).await, RequestDecision::Proxy), "{url}");
            assert_eq!(cookie_mods(&state, &uri), stripped, "{url}");
        }
    }
}
