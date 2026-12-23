//! The HTTP surface exposes content, never materialization — a hardlink cannot
//! cross a wire.
//!
//! So there is no `materialize` route and no `gc` route. Materialization is the
//! whole point of running this next to the thing that consumes it; asking for it
//! remotely can only ever mean "send me the bytes", which is `GET /blobs/…`.
//! Garbage collection is destructive and lives in the CLI.
//!
//! Uploads stream: `PUT /blobs/{digest}` feeds the request body straight into
//! the store's blocking insert through a [`tokio_util::io::SyncIoBridge`], so a
//! twenty-gigabyte image never lands in memory. Downloads stream the same way,
//! through a [`tokio_util::io::ReaderStream`].
//!
//! A client that sends `Accept: application/vnd.art.sparse.v1` gets the blob
//! as an [`crate::asp`] stream instead — its allocated extents and nothing
//! else — and knows it did from the `Content-Type`. A heyvm rootfs is mostly
//! holes, so that is ~23 MB on the wire instead of 512 MiB for the alpine
//! image. The digest still names the logical bytes, so the client hashes what
//! it rebuilds exactly as it would a plain body.
//!
//! Everything except `/healthz` is behind the API key when one is configured.
//! `/healthz` stays open because app-lb's health probe has no credentials, and a
//! deployment whose readiness check needs a secret is a deployment that reports
//! itself unhealthy the day the secret rotates.

use crate::config::Config;
use crate::digest::Digest;
use crate::error::Error;
use crate::manifest::Manifest;
use crate::registry::Registry;
use crate::repos::RepoMeta;
use crate::store::{BlobInfo, Store, Usage};
use crate::tags::{Ref, RepoName, TagName};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use std::net::SocketAddr;
use std::sync::Arc;

/// Body cap for everything that is not a blob upload. A manifest or a tag is
/// small; anything claiming otherwise is a mistake or an attack.
const SMALL_BODY_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct ServeState {
    registry: Registry,
    api_key: Option<Arc<String>>,
    /// Reject every mutating route. For a VM that only serves content.
    read_only: bool,
    company_erasure: bool,
}

impl ServeState {
    pub fn new(registry: Registry, api_key: Option<String>, read_only: bool) -> ServeState {
        ServeState {
            registry,
            api_key: api_key.map(Arc::new),
            read_only,
            company_erasure: false,
        }
    }

    /// Enable only after every regional daemon has upgraded and inventoried
    /// its cache. Mixed-version fleets cannot issue all-cache erasure receipts.
    pub fn with_company_erasure(mut self, enabled: bool) -> Self {
        self.company_erasure = enabled;
        self
    }

    fn store(&self) -> &Store {
        self.registry.store()
    }
}

/// Set on a request that presented no credential to a daemon that has one, so
/// a listing route can show only what is public.
#[derive(Debug, Clone, Copy)]
struct Anonymous;

#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub addr: SocketAddr,
    pub api_key: Option<String>,
    pub read_only: bool,
    /// Whether the dashboard is unmounted, gated, or open.
    pub dashboard: crate::config::DashboardAccess,
    /// Serve the public hub at `/hub`.
    pub hub: bool,
    /// The hub's own host name: a request for `/` on it lands on the hub
    /// rather than the dashboard.
    pub hub_host: Option<String>,
}

/// Serve until SIGTERM or Ctrl-C.
pub async fn serve(config: &Config, opts: ServeOptions) -> crate::Result<()> {
    let store = Store::open(config)?;
    if opts.api_key.is_none() {
        tracing::warn!(
            "no API key set (ART_API_KEY); every route is open to anyone who can reach this listener"
        );
    }
    let remote = crate::registry::remote_from_env()?;
    if let Some(remote) = &remote {
        // Refuse to serve against a remote that cannot be reached or that
        // ignores conditional writes — see `Remote::probe`.
        remote.probe().await?;
        tracing::info!(remote = %remote.describe(), "global store: this daemon is a regional cache");
    }
    let registry = Registry::new(
        store.clone(),
        remote,
        crate::registry::options_from_env(config)?,
    );
    registry.start_background().await;
    let state = ServeState::new(registry.clone(), opts.api_key.clone(), opts.read_only)
        .with_company_erasure(std::env::var("ART_COMPANY_ERASURE_ENABLED").as_deref() == Ok("1"));
    let hub = opts.hub.then(|| crate::hub::HubState {
        registry: registry.clone(),
        host: opts.hub_host.clone(),
        ui: Arc::new(crate::heyo_ui::CookieConfig::from_env("ART")),
    });
    if hub.is_some() {
        tracing::info!(host = ?opts.hub_host, "public hub at /hub");
    }

    let web = match &opts.dashboard {
        crate::config::DashboardAccess::Password(creds) => {
            tracing::info!(user = %creds.user, "dashboard enabled at /dashboard");
            Some(crate::web::WebState {
                store,
                auth: Some(Arc::new(crate::admin::AdminAuth::new(
                    creds.user.clone(),
                    creds.password.clone(),
                ))),
                gate: false,
                ui: Arc::new(crate::heyo_ui::CookieConfig::from_env("ART")),
            })
        }
        crate::config::DashboardAccess::Open => {
            // Warn, not info: this one was asked for explicitly, but the
            // operator's reason for it ("the listener is private") is a fact
            // about the network that this process cannot verify, and the log is
            // the only place the assumption is written down.
            tracing::warn!(
                addr = %opts.addr,
                "dashboard open at /dashboard with no login (ART_DASHBOARD_OPEN); \
                 anyone who can reach this listener can read every tag and blob listing"
            );
            Some(crate::web::WebState {
                store,
                auth: None,
                gate: false,
                ui: Arc::new(crate::heyo_ui::CookieConfig::from_env("ART")),
            })
        }
        crate::config::DashboardAccess::Gate => {
            // Info, not warn: unlike `Open`, this one *is* gated — but by
            // something this process cannot see, so the log records the claim
            // being made on the operator's behalf.
            tracing::info!(
                addr = %opts.addr,
                "dashboard at /dashboard behind an upstream gate (ART_DASHBOARD_GATE); \
                 requests without an x-auth-request-user header are refused, and the \
                 identity shown is whatever the gate forwards"
            );
            Some(crate::web::WebState {
                store,
                auth: None,
                gate: true,
                ui: Arc::new(crate::heyo_ui::CookieConfig::from_env("ART")),
            })
        }
        crate::config::DashboardAccess::Off => {
            // Off, not open. Tag names and blob sizes describe what an
            // organisation builds; that is not a thing to expose because a
            // variable went unset.
            tracing::info!(
                "dashboard disabled — set ART_ADMIN_PASSWORD to enable it at /dashboard, \
                 or ART_DASHBOARD_OPEN=1 if the listener is already private"
            );
            None
        }
    };

    let listener = tokio::net::TcpListener::bind(opts.addr)
        .await
        .map_err(|e| Error::Io {
            context: format!("bind {}", opts.addr),
            source: e,
        })?;
    tracing::info!(
        addr = %opts.addr,
        root = %config.root.display(),
        read_only = opts.read_only,
        "artifacts daemon listening"
    );

    let app = listener_app(state, web, hub);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await
        .map_err(|e| Error::Io {
            context: "http server".into(),
            source: e,
        })
}

/// Everything one `art serve` listener answers: the API, the dashboard when
/// configured, and the hub when enabled.
pub(crate) fn listener_app(
    state: ServeState,
    web: Option<crate::web::WebState>,
    hub: Option<crate::hub::HubState>,
) -> Router {
    // The dashboard router carries the shared stylesheet and fonts; a hub
    // without a dashboard needs them mounted on their own, or every hub page
    // renders as unstyled HTML.
    let ui = if hub.is_some() && web.is_none() {
        ui_router()
    } else {
        Router::new()
    };
    // The hub claims `/` on its own host; everywhere else `/` is the
    // dashboard's, when there is one.
    match &hub {
        Some(h) if h.host.is_some() || web.is_none() => crate::hub::router(hub.clone())
            .merge(router(state))
            .merge(web_router_without_index(web)),
        _ => router(state)
            .merge(web_router(web))
            .merge(crate::hub::router(hub.clone())),
    }
    .merge(ui)
}

pub fn router(state: ServeState) -> Router {
    // Blob upload is the one route whose body is legitimately enormous; the
    // free-space guard in the store is what actually bounds it.
    let blob_upload = Router::new()
        .route("/blobs/{digest}", put(put_blob))
        .layer(DefaultBodyLimit::disable())
        .with_state(state.clone());

    let rest = Router::new()
        .route("/companies/{owner}/revocation", axum::routing::post(revoke_company_blobs))
        .route("/companies/{owner}/erasure", axum::routing::post(erase_company_blobs))
        .route("/companies/{owner}/blobs/{digest}/revocation", axum::routing::post(revoke_retained_blob))
        .route("/companies/{owner}/blobs/{digest}/erasure", axum::routing::post(erase_retained_blob))
        .route("/blobs/{digest}", get(get_blob).head(head_blob))
        // Wildcards, so a namespaced reference reaches the handler whether
        // its '/' arrives raw (`/tags/heyo/postgres:16`) or percent-encoded.
        .route("/manifests/{*reference}", get(get_manifest))
        .route("/tags", get(list_tags))
        .route(
            "/tags/{*name}",
            get(get_tag).put(put_tag).delete(delete_tag),
        )
        .route("/blobs", get(list_blobs))
        .route("/manifests", get(list_manifests).put(put_manifest))
        .route(
            "/labels/{*reference}",
            get(get_label).put(put_label).delete(delete_label),
        )
        .route(
            "/public/{*reference}",
            get(get_public).put(put_public).delete(delete_public),
        )
        .route("/repos", get(list_repos))
        .route(
            "/repos/{*repo}",
            get(get_repo).put(put_repo).delete(delete_repo),
        )
        .route("/usage", get(get_usage))
        .layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT))
        .with_state(state.clone());

    Router::new()
        .merge(blob_upload)
        .merge(rest)
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        // Registered after the auth layer, so it is not subject to it.
        .route("/healthz", get(|| async { health_response(std::env::var("ART_REVISION").ok()) }))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

fn health_response(revision: Option<String>) -> Response {
    let mut response = "ok\n".into_response();
    if let Some(value) = revision.and_then(|r| r.parse::<axum::http::HeaderValue>().ok()) {
        response.headers_mut().insert("x-heyo-revision", value);
    }
    response
}

/// The dashboard, on its own credentials — or on none, when the operator has
/// declared the listener private.
///
/// Deliberately a second router with a second auth layer rather than another
/// branch inside the API's: the two have different identities, different
/// failure modes (a redirect to a login page, not a `401` with
/// `WWW-Authenticate`), and different blast radii. Keeping them apart means an
/// edit to one cannot quietly widen the other.
pub fn web_router(web: Option<crate::web::WebState>) -> Router {
    dashboard_router(web, true)
}

/// The dashboard without its `/` redirect, for a listener whose `/` belongs to
/// the hub.
pub fn web_router_without_index(web: Option<crate::web::WebState>) -> Router {
    dashboard_router(web, false)
}

fn dashboard_router(web: Option<crate::web::WebState>, index: bool) -> Router {
    use crate::web;
    let Some(state) = web else {
        return Router::new();
    };
    let root = if index {
        Router::new().route("/", get(web::index))
    } else {
        Router::new()
    };

    root.route("/dashboard", get(web::overview))
        .route("/dashboard/blobs", get(web::blobs_page))
        .route("/dashboard/blob/{digest}", get(web::blob_page))
        .route("/dashboard/manifests", get(web::manifests_page))
        .route("/dashboard/manifest/{digest}", get(web::manifest_page))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_dashboard_auth,
        ))
        // Login and logout sit outside the gate — the login page is how you get
        // through it, and a sign-out that needs a valid session is a sign-out
        // that cannot clear a stale one.
        // The shared stylesheet, theme script and fonts, served by this binary
        // and outside the gate: a sign-in page that cannot fetch its own CSS is
        // a sign-in page nobody can read. They are static, public bytes — the
        // same ones every other Heyo app serves.
        .route("/__ui/{*path}", get(ui_asset))
        .route("/login", get(web::login_page).post(web::login_submit))
        .route("/logout", axum::routing::post(web::logout))
        .layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

/// The shared UI assets alone, for a listener that serves the hub but no
/// dashboard. Public bytes, so no gate.
pub fn ui_router() -> Router {
    Router::new().route("/__ui/{*path}", get(ui_asset))
}

/// `GET /__ui/{*path}` — the platform stylesheet, theme toggle and fonts.
///
/// Compiled into the binary, so there is no asset directory to deploy beside it
/// and nothing on disk to traverse out of. Same origin rather than a CDN: this
/// dashboard is read from private networks and over tunnels.
async fn ui_asset(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    match crate::heyo_ui::asset(&path) {
        Some(a) => (
            [
                (header::CONTENT_TYPE, a.content_type),
                (header::CACHE_CONTROL, crate::heyo_ui::cache_control(&a)),
            ],
            a.bytes,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

async fn require_dashboard_auth(
    State(st): State<crate::web::WebState>,
    req: Request,
    next: Next,
) -> Response {
    use axum_extra::extract::cookie::CookieJar;
    let jar = CookieJar::from_headers(req.headers());
    if crate::web::dashboard_authorized(&st, req.headers(), &jar) {
        return next.run(req).await;
    }
    // A browser gets a login page, not a Basic-auth prompt: the prompt cannot
    // be styled, cannot be signed out of, and teaches people to type admin
    // credentials into a chrome dialog.
    axum::response::Redirect::to("/login").into_response()
}

/// Constant-time API-key check over `Authorization: Bearer` or `X-Api-Key`.
///
/// One carve-out: a request with **no credential at all** may `GET`/`HEAD` a
/// blob that has been marked public (`PUT /public/{ref}`) — that is the whole
/// meaning of public. The carve-out is download-only and anonymous-only:
/// every other method and path still needs the key, and a *presented* wrong
/// key is still rejected even for a public blob — a client sending a stale
/// credential has a configuration error, and masking it behind the public
/// flag would hide the day the key rotated.
async fn authorize(State(st): State<ServeState>, mut req: Request, next: Next) -> Response {
    let Some(expected) = &st.api_key else {
        if req.headers().contains_key("x-art-company-owner") || req.uri().path().starts_with("/companies/") {
            return ApiError(Error::Unauthorized).into_response();
        }
        return next.run(req).await;
    };
    // `x-api-key` first: a request carrying both is the gate-plus-store shape,
    // where `Authorization` holds an app-lb token for the gate in front of this
    // store and `x-api-key` holds the store's own key (heyo-mcp sends exactly
    // that). Taking the bearer first compared the gate's token against the key
    // and refused every such request.
    let presented = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| bearer(req.headers()));

    if presented.is_none()
        && (req.method() == axum::http::Method::GET || req.method() == axum::http::Method::HEAD)
        && anon_allowed(&st, req.uri().path()).await
    {
        if req.headers().contains_key("x-art-company-owner") {
            return ApiError(Error::Unauthorized).into_response();
        }
        req.extensions_mut().insert(Anonymous);
        return next.run(req).await;
    }

    let ok = match presented {
        Some(p) => {
            use subtle::ConstantTimeEq;
            // Compare digests, not the raw keys: `ct_eq` is only constant-time
            // for equal lengths, so hashing first stops the comparison from
            // leaking the key's length.
            let a = sha2::Sha256::digest_of(p.as_bytes());
            let b = sha2::Sha256::digest_of(expected.as_bytes());
            a.ct_eq(&b).into()
        }
        None => false,
    };
    if !ok {
        // Through `IntoResponse`, not a hand-built tuple: that is what attaches
        // the `WWW-Authenticate` header, and building the response here instead
        // silently drops it.
        return ApiError(Error::Unauthorized).into_response();
    }
    let Some(owner) = req.headers().get("x-art-company-owner") else { return next.run(req).await; };
    let Ok(owner) = owner.to_str().ok().and_then(|owner| Digest::parse(owner).ok()).ok_or(()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let read = req.method() == axum::http::Method::GET || req.method() == axum::http::Method::HEAD;
    if !read && (!st.company_erasure || st.registry.remote().is_none() || !req.uri().path().starts_with("/blobs/")) {
        return (StatusCode::CONFLICT, "company blob ownership is not enabled on this store").into_response();
    }
    let scope = Arc::new(crate::ownership::RequestScope {
        owner: Some(owner.to_string()), reads: std::sync::Mutex::new(Vec::new()),
    });
    let response = crate::ownership::REQUEST.scope(scope.clone(), next.run(req)).await;
    response.map(|body| {
        use futures_util::StreamExt;
        Body::from_stream(futures_util::stream::unfold((body.into_data_stream(), scope), |(mut stream, scope)| async {
            stream.next().await.map(|chunk| (chunk, (stream, scope)))
        }))
    })
}

#[derive(serde::Deserialize)]
struct EraseCompanyBlobs {
    confirm_owner: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BlobTombstoneRequest {
    confirm_owner: String,
    #[serde(default)]
    immediate: bool,
}

fn retained_blob_receipt(record: &crate::ownership::Record, owner: &str, status: &str) -> serde_json::Value {
    serde_json::json!({"owner":owner,"digest":record.digest,"status":status,
        "revoked":record.tombstone.is_some(),"exclusive":record.exclusive(owner),
        "absence_fence":record.absence_fence,"absence_conflicted":record.absence_conflicted,
        "requested_at":record.tombstone.as_ref().map(|t| t.requested_at),
        "purge_after":record.tombstone.as_ref().map(|t| t.purge_after),
        "immediate":record.tombstone.as_ref().is_some_and(|t| t.immediate),
        "pending":record.pending,"caches":record.caches,"cleared_caches":record.cleared_caches,
        "conflicted_caches":record.conflicted_caches})
}

async fn revoke_retained_blob(State(st): State<ServeState>, Path((owner, digest)): Path<(String, String)>, Json(body): Json<BlobTombstoneRequest>)
    -> Result<Response, ApiError> {
    st.writable()?;
    if !st.company_erasure || st.registry.remote().is_none() { return Ok(StatusCode::CONFLICT.into_response()); }
    Digest::parse(&owner).map_err(Error::from)?;
    let digest = Digest::parse(&digest).map_err(Error::from)?;
    if body.confirm_owner != owner { return Ok(StatusCode::BAD_REQUEST.into_response()); }
    let record = st.registry.revoke_retained_blob(&digest, &owner, body.immediate).await?;
    let acknowledged = record.exclusive(&owner) && record.pending.is_empty();
    Ok((if acknowledged { StatusCode::OK } else { StatusCode::CONFLICT },
        Json(retained_blob_receipt(&record, &owner, if acknowledged { "retained" } else { "blocked" }))).into_response())
}

async fn erase_retained_blob(State(st): State<ServeState>, Path((owner, digest)): Path<(String, String)>, Json(body): Json<BlobTombstoneRequest>)
    -> Result<Response, ApiError> {
    st.writable()?;
    if !st.company_erasure || st.registry.remote().is_none() { return Ok(StatusCode::CONFLICT.into_response()); }
    Digest::parse(&owner).map_err(Error::from)?;
    let digest = Digest::parse(&digest).map_err(Error::from)?;
    if body.confirm_owner != owner { return Ok(StatusCode::BAD_REQUEST.into_response()); }
    let ledger = st.registry.ownership()?;
    let record = ledger.get(&digest).await?.ok_or(Error::ReadOnly)?;
    let tombstone = record.tombstone.as_ref().ok_or(Error::ReadOnly)?;
    if tombstone.owner != owner || tombstone.immediate != body.immediate { return Ok(StatusCode::CONFLICT.into_response()); }
    if crate::ownership::now() < tombstone.purge_after {
        return Ok((StatusCode::CONFLICT, Json(retained_blob_receipt(&record, &owner, "retained"))).into_response());
    }
    match st.registry.erase_retained_blob(&digest, &owner).await {
        Ok(record) => Ok((if record.complete() { StatusCode::OK } else { StatusCode::CONFLICT },
            Json(retained_blob_receipt(&record, &owner, if record.complete() { "erased" } else { "pending" }))).into_response()),
        Err(error) => {
            let mut receipt = retained_blob_receipt(&record, &owner, "blocked");
            receipt["reason"] = serde_json::Value::String(error.to_string());
            Ok((StatusCode::CONFLICT, Json(receipt)).into_response())
        }
    }
}

async fn revoke_company_blobs(State(st): State<ServeState>, Path(owner): Path<String>, Json(body): Json<EraseCompanyBlobs>)
    -> Result<Response, ApiError> {
    st.writable()?;
    if !st.company_erasure || st.registry.remote().is_none() {
        return Ok((StatusCode::CONFLICT, "company erasure is not enabled on this store").into_response());
    }
    Digest::parse(&owner).map_err(Error::from)?;
    if body.confirm_owner != owner { return Ok(StatusCode::BAD_REQUEST.into_response()); }
    st.registry.ownership()?.revoke_owner(&owner).await?;
    Ok(Json(serde_json::json!({"owner":owner,"revoked":true})).into_response())
}

async fn erase_company_blobs(State(st): State<ServeState>, Path(owner): Path<String>, Json(body): Json<EraseCompanyBlobs>)
    -> Result<Response, ApiError> {
    st.writable()?;
    if !st.company_erasure || st.registry.remote().is_none() {
        return Ok((StatusCode::CONFLICT, "company erasure is not enabled on this store").into_response());
    }
    Digest::parse(&owner).map_err(Error::from)?;
    if body.confirm_owner != owner { return Ok(StatusCode::BAD_REQUEST.into_response()); }
    let resources = st.registry.erase_company_blobs(&owner).await?;
    let complete = resources.iter().all(|resource| resource["status"] == "erased");
    Ok((if complete { StatusCode::OK } else { StatusCode::CONFLICT }, Json(serde_json::json!({
        "owner":owner,"resources":resources,"recorded_blobs_erased":complete,
        "scope":"recorded company blobs and enrolled regional caches; not external materializations"
    }))).into_response())
}

/// Whether an anonymous `GET`/`HEAD` of `path` is allowed.
///
/// Exactly what a public repository needs to be pulled, and nothing more:
///
/// - `/tags/{tag}` and `/manifests/{tag}` for a tag in a public repository;
/// - `/manifests/{digest}` and `/blobs/{digest}` for anything such a tag
///   reaches — the manifest and every blob in it;
/// - `/blobs/{digest}` for a blob marked public on its own (`PUT /public`);
/// - `/repos/{repo}` for a public repository, and `/repos`, which an anonymous
///   caller sees filtered to the public ones.
///
/// Everything is answered from the in-memory [`crate::registry::PublicIndex`]
/// except the per-blob marker, which is one `access(2)`.
async fn anon_allowed(st: &ServeState, path: &str) -> bool {
    let idx = st.registry.public_index();
    let decoded = |rest: &str| percent_decode(rest);
    if path == "/repos" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/repos/") {
        return RepoName::parse(&decoded(rest)).is_ok_and(|r| idx.repo_is_public(&r));
    }
    if let Some(rest) = path.strip_prefix("/tags/") {
        return TagName::parse(&decoded(rest)).is_ok_and(|t| idx.tag_is_public(&t));
    }
    if let Some(rest) = path.strip_prefix("/manifests/") {
        return match Ref::parse(&decoded(rest)) {
            Ok(Ref::Digest(d)) => idx.digests.contains(&d),
            Ok(Ref::Tag(t)) => idx.tag_is_public(&t),
            Err(_) => false,
        };
    }
    if let Some(rest) = path.strip_prefix("/blobs/")
        && let Ok(d) = Digest::parse(rest)
    {
        return idx.digests.contains(&d) || st.store().is_public(&d).await.unwrap_or(false);
    }
    false
}

/// Decode `%XX` escapes in a path segment. Anything malformed is left as it
/// is, and the name parser after this refuses it.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Small helper so the auth path does not depend on the `Digest` newtype.
trait DigestOf {
    fn digest_of(bytes: &[u8]) -> [u8; 32];
}
impl DigestOf for sha2::Sha256 {
    fn digest_of(bytes: &[u8]) -> [u8; 32] {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(bytes);
        let out = h.finalize();
        let mut a = [0u8; 32];
        a.copy_from_slice(&out);
        a
    }
}

fn bearer(h: &HeaderMap) -> Option<String> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    v.strip_prefix("Bearer ").map(str::to_string)
}

// ---------------------------------------------------------------------------
// Blobs
// ---------------------------------------------------------------------------

async fn head_blob(
    State(st): State<ServeState>,
    Path(digest): Path<String>,
) -> Result<Response, ApiError> {
    let d = Digest::parse(&digest).map_err(Error::from)?;
    let info = st.registry.blob_metadata(&d).await?;
    Ok(response_blob_headers(&st.registry, &info).await?.into_response())
}

/// The media type of a blob sent as [`crate::asp`], requested with `Accept`.
pub const SPARSE_MEDIA_TYPE: &str = "application/vnd.art.sparse.v1";

fn accepts_sparse(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.split(';').next().map(str::trim) == Some(SPARSE_MEDIA_TYPE))
}

async fn get_blob(
    State(st): State<ServeState>,
    Path(digest): Path<String>,
    request: HeaderMap,
) -> Result<Response, ApiError> {
    let d = Digest::parse(&digest).map_err(Error::from)?;
    let info = st.registry.ensure_blob(&d).await?;
    if accepts_sparse(&request) {
        let enc = st.store().encode_blob(&d).await?;
        let len = enc.len();
        // The encoder reads with `pread`; each chunk is a blocking read, done
        // off the runtime, and never more than one in flight.
        let stream = futures_util::stream::try_unfold(enc, |mut enc| async move {
            let (enc, chunk) = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; 1024 * 1024];
                let n = std::io::Read::read(&mut enc, &mut buf)?;
                buf.truncate(n);
                Ok::<_, std::io::Error>((enc, buf))
            })
            .await
            .map_err(std::io::Error::other)??;
            Ok::<_, std::io::Error>((!chunk.is_empty()).then_some((chunk, enc)))
        });
        let mut resp = Body::from_stream(stream).into_response();
        let mut h = response_blob_headers(&st.registry, &info).await?;
        h.insert(header::CONTENT_LENGTH, len.into());
        h.insert(header::CONTENT_TYPE, header::HeaderValue::from_static(SPARSE_MEDIA_TYPE));
        // Another representation of the same digest: a cache must not hand
        // it to a client that asked for the plain bytes.
        if let Ok(v) = header::HeaderValue::from_str(&format!("\"{}.asp\"", info.digest)) {
            h.insert(header::ETAG, v);
        }
        *resp.headers_mut() = h;
        return Ok(resp);
    }
    let file = st.store().open_blob(&d).await?;
    // Reads through the holes of a sparsified blob, which is exactly right: the
    // digest covers the logical stream, and that is what a caller expects.
    let stream = tokio_util::io::ReaderStream::new(tokio::fs::File::from_std(file));
    let mut resp = Body::from_stream(stream).into_response();
    *resp.headers_mut() = response_blob_headers(&st.registry, &info).await?;
    Ok(resp)
}

async fn put_blob(
    State(st): State<ServeState>,
    Path(digest): Path<String>,
    body: Body,
) -> Result<Response, ApiError> {
    st.writable()?;
    let expected = Digest::parse(&digest).map_err(Error::from)?;
    let lease = st.registry.begin_blob_write(&expected).await?;

    use futures_util::TryStreamExt;
    let reader = tokio_util::io::StreamReader::new(
        body.into_data_stream()
            .map_err(|e| std::io::Error::other(e.to_string())),
    );
    // Squash: an uploaded artifact is usually a disk image, and a caller who
    // knows otherwise loses nothing — a zero-run scan of incompressible data
    // finds nothing and writes everything.
    let info = st
        .store()
        .insert_async(reader, crate::Shape::SQUASH)
        .await?;

    if info.digest != expected {
        // The bytes are stored under their true name — this is a
        // content-addressed store, so there is nothing else they could be
        // called — but the caller asked for something it did not send.
        return Err(ApiError(Error::DigestMismatch {
            expected,
            actual: info.digest,
        }));
    }
    // Durable in the global store before the client hears "stored". Until
    // then the local copy is only a cache, and a region that fails here has
    // not published anything.
    st.registry.publish_blob(&info.digest).await?;
    lease.finish().await?;
    let status = if info.deduped {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    let mut result = blob_json(&info);
    if let Some(owner) = crate::ownership::current_owner() {
        let record = st.registry.ownership()?.get(&info.digest).await?
            .ok_or_else(|| ApiError(Error::Remote("ownership receipt disappeared".into())))?;
        result["company_owner"] = serde_json::json!(owner);
        result["company_exclusive"] = serde_json::json!(record.exclusive(&owner));
    }
    Ok((status, Json(result)).into_response())
}

async fn response_blob_headers(registry: &Registry, info: &BlobInfo) -> Result<HeaderMap, ApiError> {
    let mut headers = blob_headers(info);
    if registry.ownership()?.get(&info.digest).await?.is_some_and(|record| record.owner.is_some()) {
        headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("private, no-store"));
    }
    Ok(headers)
}

fn blob_headers(info: &BlobInfo) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_LENGTH, info.size.into());
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    // Immutable by construction: the name is the hash of the content.
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    if let Ok(v) = header::HeaderValue::from_str(&info.allocated.to_string()) {
        h.insert("x-art-allocated", v);
    }
    if let Ok(v) = header::HeaderValue::from_str(&format!("\"{}\"", info.digest)) {
        h.insert(header::ETAG, v);
    }
    // `GET` answers in two encodings, chosen by `Accept`.
    h.insert(header::VARY, header::HeaderValue::from_static("accept"));
    h
}

// ---------------------------------------------------------------------------
// Manifests and tags
// ---------------------------------------------------------------------------

async fn get_manifest(
    State(st): State<ServeState>,
    Path(reference): Path<String>,
) -> Result<Response, ApiError> {
    let r = Ref::parse(&reference).map_err(Error::from)?;
    let d = st.registry.resolve(&r).await?;
    let m = st.registry.manifest(&d).await?;
    Ok(Json(m).into_response())
}

async fn put_manifest(
    State(st): State<ServeState>,
    Json(m): Json<Manifest>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let d = st.registry.put_manifest(&m).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "digest": d.as_str() })),
    )
        .into_response())
}

/// Everything in the store, with whatever a person has said about it.
///
/// New, and the reason the dashboard existed before the API did: a client had no
/// way to ask "what is in here" at all — only `GET /blobs/{digest}` for
/// something it already knew the name of. A store you can only address by
/// content hash is a store you cannot browse.
///
/// Each row carries the label and the tags pointing at it, because those are the
/// two things that turn a digest into something a person recognises, and asking
/// for them per row would be a request each.
async fn list_blobs(State(st): State<ServeState>) -> Result<Response, ApiError> {
    let blobs = st.store().list_blobs().await?;
    let labels = st.store().label_map().await?;
    let tags = st.store().tags_by_digest().await?;
    let body: Vec<_> = blobs
        .iter()
        .map(|b| {
            serde_json::json!({
                "digest": b.digest.as_str(),
                "size": b.size,
                "allocated": b.allocated,
                "nlink": b.nlink,
                "name": labels.get(&b.digest).and_then(|l| l.name.clone()),
                "description": labels.get(&b.digest).and_then(|l| l.description.clone()),
                "tags": tag_names(&tags, &b.digest),
            })
        })
        .collect();
    Ok(Json(body).into_response())
}

/// The manifests, with the same treatment.
///
/// `kind` and `entries` come from the manifest itself; `name` and `description`
/// are the label, which is *not* part of it — see [`crate::labels`] for why a
/// manifest's description cannot live inside a manifest.
async fn list_manifests(State(st): State<ServeState>) -> Result<Response, ApiError> {
    let labels = st.store().label_map().await?;
    let tags = st.store().tags_by_digest().await?;
    let mut body = Vec::new();
    for d in st.store().list_manifests().await? {
        let m = st.store().get_manifest(&d).await.ok();
        body.push(serde_json::json!({
            "digest": d.as_str(),
            "kind": m.as_ref().map(|m| m.kind.clone()),
            "entries": m.as_ref().map(|m| m.entries.len()).unwrap_or(0),
            "size": m.as_ref().map(|m| m.total_size()).unwrap_or(0),
            "name": labels.get(&d).and_then(|l| l.name.clone()),
            "description": labels.get(&d).and_then(|l| l.description.clone()),
            "tags": tag_names(&tags, &d),
        }));
    }
    Ok(Json(body).into_response())
}

fn tag_names(tags: &std::collections::HashMap<Digest, Vec<TagName>>, d: &Digest) -> Vec<String> {
    tags.get(d)
        .map(|ts| ts.iter().map(|t| t.as_str().to_string()).collect())
        .unwrap_or_default()
}

/// What somebody has called this digest.
///
/// Takes a *reference*, not a digest, so `GET /labels/web-v2` works — a person
/// asking what something is called generally has the tag, not the hash.
///
/// `200` with `{"name": null, "description": null}` for an unlabelled digest
/// rather than a `404`: the digest exists, the label is what does not, and a
/// client rendering a row wants to tell those apart without special-casing an
/// error.
async fn get_label(
    State(st): State<ServeState>,
    Path(reference): Path<String>,
) -> Result<Response, ApiError> {
    let r = Ref::parse(&reference).map_err(Error::from)?;
    let d = st.registry.resolve(&r).await?;
    let label = st.store().get_label(&d).await?.unwrap_or_default();
    Ok(Json(serde_json::json!({
        "digest": d.as_str(),
        "name": label.name,
        "description": label.description,
    }))
    .into_response())
}

/// Name and describe a digest. Replaces the whole label — this is a `PUT`, and
/// a body naming only a description clears the name.
async fn put_label(
    State(st): State<ServeState>,
    Path(reference): Path<String>,
    Json(body): Json<LabelBody>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let r = Ref::parse(&reference).map_err(Error::from)?;
    let d = st.registry.resolve(&r).await?;
    // A digest the store does not hold is refused by `set_label` itself, so
    // this route and the CLI cannot disagree about it.
    let label = crate::labels::Label::new(body.name, body.description).map_err(Error::from)?;
    st.registry.set_label(&d, &label).await?;
    Ok(Json(serde_json::json!({
        "digest": d.as_str(),
        "name": label.name,
        "description": label.description,
    }))
    .into_response())
}

async fn delete_label(
    State(st): State<ServeState>,
    Path(reference): Path<String>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let r = Ref::parse(&reference).map_err(Error::from)?;
    let d = st.registry.resolve(&r).await?;
    let removed = st.registry.remove_label(&d).await?;
    Ok(Json(serde_json::json!({"digest": d.as_str(), "removed": removed})).into_response())
}

/// Whether a blob may be downloaded without a credential. Takes a reference
/// like the label routes, resolved to the blob it names.
async fn get_public(
    State(st): State<ServeState>,
    Path(reference): Path<String>,
) -> Result<Response, ApiError> {
    let r = Ref::parse(&reference).map_err(Error::from)?;
    let d = st.registry.resolve_blob(&r).await?;
    let public = st.store().is_public(&d).await?;
    Ok(Json(serde_json::json!({"digest": d.as_str(), "public": public})).into_response())
}

/// Mark a blob public — anonymously downloadable, and nothing more. Resolved
/// with `resolve_blob`, so a tag or single-entry manifest reference marks the
/// bytes it names; a multi-entry manifest is ambiguous and refused, because
/// "make this public" must not quietly pick one of its entries.
async fn put_public(
    State(st): State<ServeState>,
    Path(reference): Path<String>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let r = Ref::parse(&reference).map_err(Error::from)?;
    let d = st.registry.resolve_blob(&r).await?;
    st.registry.set_public(&d).await?;
    Ok(Json(serde_json::json!({
        "digest": d.as_str(),
        "public": true,
        // The one thing a caller does next: hand this path out.
        "url": format!("/blobs/{}", d.as_str()),
    }))
    .into_response())
}

async fn delete_public(
    State(st): State<ServeState>,
    Path(reference): Path<String>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let r = Ref::parse(&reference).map_err(Error::from)?;
    let d = st.registry.resolve_blob(&r).await?;
    let removed = st.registry.remove_public(&d).await?;
    Ok(Json(serde_json::json!({"digest": d.as_str(), "removed": removed})).into_response())
}

#[derive(serde::Deserialize)]
struct LabelBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

async fn list_tags(State(st): State<ServeState>) -> Result<Response, ApiError> {
    let tags = st.store().list_tags().await?;
    let body: Vec<_> = tags
        .iter()
        .map(|(t, d)| serde_json::json!({"tag": t.as_str(), "digest": d.as_str()}))
        .collect();
    Ok(Json(body).into_response())
}

/// What one tag points at.
///
/// A client that only wants a single tag had to `GET /tags` and filter, which
/// grows with the store rather than with the question. It matters because a tag
/// may name a *blob* rather than a manifest — `art put --tag` does exactly that
/// — so "resolve this reference" cannot always be answered by
/// `GET /manifests/{ref}`, and the fallback should not be a full listing.
async fn get_tag(
    State(st): State<ServeState>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    let t = TagName::parse(&name).map_err(Error::from)?;
    let (d, etag) = st.registry.get_tag(&t).await?;
    let mut resp =
        Json(serde_json::json!({"tag": t.as_str(), "digest": d.as_str()})).into_response();
    set_etag(&mut resp, etag.as_deref());
    Ok(resp)
}

/// The tag's ETag in the global store — what a caller sends back as
/// `If-Match` to move the tag only if nobody else has.
fn set_etag(resp: &mut Response, etag: Option<&str>) {
    if let Some(v) = etag.and_then(|e| header::HeaderValue::from_str(e).ok()) {
        resp.headers_mut().insert(header::ETAG, v);
    }
}

/// Point a tag at a digest. With `If-Match: <etag>` (from a previous `GET`),
/// only if the tag has not moved since — a compare-and-swap that holds across
/// every region sharing the global store. `412` if it lost.
async fn put_tag(
    State(st): State<ServeState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ApiError> {
    st.writable()?;
    let t = TagName::parse(&name).map_err(Error::from)?;
    let d = Digest::parse(body.trim()).map_err(Error::from)?;
    let if_match = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let etag = st.registry.set_tag(&t, &d, if_match).await?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    set_etag(&mut resp, etag.as_deref());
    Ok(resp)
}

async fn delete_tag(
    State(st): State<ServeState>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let t = TagName::parse(&name).map_err(Error::from)?;
    if !st.registry.remove_tag(&t).await? {
        return Err(ApiError(Error::TagNotFound(name)));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------
// Repositories
// ---------------------------------------------------------------------------

fn repo_json(r: &crate::store::Repository) -> serde_json::Value {
    serde_json::json!({
        "repo": r.name.as_str(),
        "public": r.meta.public,
        "description": r.meta.description,
        "updated": r.meta.updated,
        "tags": r.tags.iter().map(|(t, d)| serde_json::json!({
            "tag": t.as_str(),
            "name": t.short(),
            "digest": d.as_str(),
        })).collect::<Vec<_>>(),
    })
}

/// Every repository — anything with a namespaced tag or with metadata — and
/// its tags. An anonymous caller sees only the public ones.
async fn list_repos(
    State(st): State<ServeState>,
    anon: Option<axum::Extension<Anonymous>>,
) -> Result<Response, ApiError> {
    let repos = st.store().repositories().await?;
    let body: Vec<_> = repos
        .iter()
        .filter(|r| anon.is_none() || r.meta.public)
        .map(repo_json)
        .collect();
    Ok(Json(body).into_response())
}

async fn get_repo(
    State(st): State<ServeState>,
    Path(repo): Path<String>,
) -> Result<Response, ApiError> {
    let r = RepoName::parse(&repo).map_err(Error::from)?;
    let found = st
        .store()
        .repositories()
        .await?
        .into_iter()
        .find(|x| x.name == r)
        .ok_or_else(|| Error::RepoNotFound(r.to_string()))?;
    Ok(Json(repo_json(&found)).into_response())
}

#[derive(serde::Deserialize)]
struct RepoBody {
    #[serde(default)]
    public: bool,
    #[serde(default)]
    description: Option<String>,
}

/// Replace a repository's metadata. Making a repository public is what puts
/// it on the hub and lets anyone pull it, so it needs the API key like every
/// other write — on a daemon with a key, only its holders publish.
async fn put_repo(
    State(st): State<ServeState>,
    Path(repo): Path<String>,
    Json(body): Json<RepoBody>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let r = RepoName::parse(&repo).map_err(Error::from)?;
    let meta = RepoMeta {
        public: body.public,
        description: body
            .description
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty()),
        updated: 0,
    }
    .touched();
    st.registry.set_repo(&r, &meta).await?;
    Ok(Json(serde_json::json!({
        "repo": r.as_str(),
        "public": meta.public,
        "description": meta.description,
        "updated": meta.updated,
    }))
    .into_response())
}

/// Forget what was said about a repository. Its tags stay; it becomes private.
async fn delete_repo(
    State(st): State<ServeState>,
    Path(repo): Path<String>,
) -> Result<Response, ApiError> {
    st.writable()?;
    let r = RepoName::parse(&repo).map_err(Error::from)?;
    let removed = st.registry.remove_repo(&r).await?;
    Ok(Json(serde_json::json!({"repo": r.as_str(), "removed": removed})).into_response())
}

async fn get_usage(State(st): State<ServeState>) -> Result<Response, ApiError> {
    let u = st.store().usage().await?;
    Ok(Json(usage_json(&u)).into_response())
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

impl ServeState {
    fn writable(&self) -> Result<(), ApiError> {
        if self.read_only {
            return Err(ApiError(Error::ReadOnly));
        }
        Ok(())
    }
}

/// Wraps [`Error`] so handlers can `?` and still produce a JSON body with the
/// same slug the CLI reports.
pub struct ApiError(Error);

impl ApiError {
    fn with_status(self, status: StatusCode) -> (StatusCode, Json<serde_json::Value>) {
        let body = Json(serde_json::json!({
            "error": self.0.slug(),
            "message": self.0.to_string(),
        }));
        (status, body)
    }
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        ApiError(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            Error::Unauthorized => StatusCode::UNAUTHORIZED,
            // Forbidden, not Unauthorized: the caller's credentials are fine and
            // a better key would not help.
            Error::ReadOnly => StatusCode::FORBIDDEN,
            Error::NotFound(_) | Error::TagNotFound(_) | Error::RepoNotFound(_) => {
                StatusCode::NOT_FOUND
            }
            Error::Digest(_)
            | Error::TagName(_)
            | Error::Label(_)
            | Error::Repo(_)
            | Error::ManifestVersion(_) => StatusCode::BAD_REQUEST,
            Error::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
            Error::Missing(_) => StatusCode::CONFLICT,
            // The global store is down or refusing; this host is fine and a
            // retry may well succeed.
            Error::Remote(_) => StatusCode::SERVICE_UNAVAILABLE,
            Error::AmbiguousManifest { .. } => StatusCode::CONFLICT,
            Error::DigestMismatch { .. } => StatusCode::CONFLICT,
            Error::NoSpace { .. } => StatusCode::INSUFFICIENT_STORAGE,
            Error::LinkLimit { .. } | Error::SharedInode { .. } => StatusCode::CONFLICT,
            Error::Io { source, .. } => match source.kind() {
                std::io::ErrorKind::PermissionDenied => StatusCode::UNAUTHORIZED,
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => {
                    StatusCode::BAD_REQUEST
                }
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            },
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        if status.is_server_error() {
            tracing::error!(error = %self.0, "request failed");
        }
        let mut resp = self.with_status(status).into_response();
        if status == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            );
        }
        resp
    }
}

fn blob_json(b: &BlobInfo) -> serde_json::Value {
    serde_json::json!({
        "digest": b.digest.as_str(),
        "size": b.size,
        "allocated": b.allocated,
        "nlink": b.nlink,
        "deduped": b.deduped,
    })
}

fn usage_json(u: &Usage) -> serde_json::Value {
    serde_json::json!({
        "blobs": u.blobs,
        "logical": u.logical,
        "allocated": u.allocated,
        "manifests": u.manifests,
        "tags": u.tags,
        "fsAvailable": u.fs_available,
        "fsTotal": u.fs_total,
    })
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request as HttpRequest;
    use base64::Engine as _;
    use std::path::PathBuf;
    use std::time::Duration;
    use tower::ServiceExt;

    fn tmpdir() -> tempfile::TempDir {
        match std::env::var_os("ART_TEST_DIR").map(PathBuf::from) {
            Some(b) => tempfile::tempdir_in(b).unwrap(),
            None => tempfile::tempdir().unwrap(),
        }
    }

    fn app(d: &tempfile::TempDir, api_key: Option<&str>, read_only: bool) -> (Router, Store) {
        let store = Store::open(&Config {
            root: d.path().join("store"),
            min_free_bytes: 0,
            gc_min_age: Duration::ZERO,
            heyvm_images_dir: d.path().join("images"),
        })
        .unwrap();
        let state = ServeState::new(
            Registry::local(store.clone()),
            api_key.map(str::to_string),
            read_only,
        );
        (router(state), store)
    }

    async fn body_string(r: Response) -> String {
        String::from_utf8(to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn immediate_blob_erasure_requires_the_admitted_owner_and_policy() {
        use sha2::{Digest as _, Sha256};
        let d = tmpdir();
        let remote = crate::remote::Remote::fs(d.path().join("bucket")).unwrap();
        let store = Store::open(&Config { root:d.path().join("store"),min_free_bytes:0,
            gc_min_age:Duration::ZERO,heyvm_images_dir:d.path().join("images") }).unwrap();
        let registry = Registry::new(store,Some(remote),Default::default());
        let app = router(ServeState::new(registry.clone(),Some("secret".into()),false).with_company_erasure(true));
        let owner = "a".repeat(64);
        let bytes = b"immediate owned blob";
        let digest = format!("{:x}",Sha256::digest(bytes));
        let upload = HttpRequest::put(format!("/blobs/{digest}"))
            .header("x-api-key","secret").header("x-art-company-owner",&owner)
            .body(Body::from(bytes.to_vec())).unwrap();
        assert_eq!(app.clone().oneshot(upload).await.unwrap().status(),StatusCode::CREATED);
        let action = |owner:&str,action:&str,immediate:bool| HttpRequest::post(format!("/companies/{owner}/blobs/{digest}/{action}"))
            .header("x-api-key","secret").header(header::CONTENT_TYPE,"application/json")
            .body(Body::from(serde_json::json!({"confirm_owner":owner,"immediate":immediate}).to_string())).unwrap();
        assert!(!app.clone().oneshot(action(&"b".repeat(64),"revocation",true)).await.unwrap().status().is_success());
        let response = app.clone().oneshot(action(&owner,"revocation",true)).await.unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        let receipt:serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(receipt["purge_after"],receipt["requested_at"]);
        assert_eq!(receipt["immediate"],true);
        assert_eq!(app.clone().oneshot(action(&owner,"erasure",false)).await.unwrap().status(),StatusCode::CONFLICT);
        for _ in 0..2 {
            let response = app.clone().oneshot(action(&owner,"erasure",true)).await.unwrap();
            assert_eq!(response.status(),StatusCode::OK);
            let receipt:serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
            assert_eq!(receipt["status"],"erased");
        }
        assert!(registry.ownership().unwrap().get(&Digest::parse(&digest).unwrap()).await.unwrap().unwrap().complete());
    }

    #[tokio::test]
    async fn absent_publication_fence_survives_restart_and_full_retention() {
        use sha2::{Digest as _, Sha256};
        let d = tmpdir();
        let remote = crate::remote::Remote::fs(d.path().join("bucket")).unwrap();
        let restart = || {
            let store = Store::open(&Config { root: d.path().join("store"), min_free_bytes: 0,
                gc_min_age: Duration::ZERO, heyvm_images_dir: d.path().join("images") }).unwrap();
            let registry = Registry::new(store, Some(remote.clone()), Default::default());
            (router(ServeState::new(registry.clone(), Some("secret".into()), false).with_company_erasure(true)), registry)
        };
        let owner = "a".repeat(64);
        let bytes = b"reserved but never uploaded";
        let digest = format!("{:x}", Sha256::digest(bytes));
        let action = |owner: &str, action: &str| HttpRequest::post(format!("/companies/{owner}/blobs/{digest}/{action}"))
            .header("x-api-key", "secret").header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({"confirm_owner":owner}).to_string())).unwrap();
        let (app, registry) = restart();
        let response = app.clone().oneshot(action(&owner, "revocation")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let receipt: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(receipt["absence_fence"], true);
        assert_eq!(receipt["purge_after"].as_u64().unwrap() - receipt["requested_at"].as_u64().unwrap(), crate::ownership::RETENTION_SECONDS);
        assert!(!registry.ownership().unwrap().get(&Digest::parse(&digest).unwrap()).await.unwrap().unwrap().complete());
        drop(app); drop(registry);
        let (app, registry) = restart();
        let response = app.clone().oneshot(action(&owner, "revocation")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let retried: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(retried["requested_at"], receipt["requested_at"]);
        assert_eq!(retried["purge_after"], receipt["purge_after"]);
        assert!(!app.clone().oneshot(action(&"b".repeat(64), "revocation")).await.unwrap().status().is_success());
        assert_eq!(app.clone().oneshot(action(&owner, "erasure")).await.unwrap().status(), StatusCode::CONFLICT);
        for method in ["GET", "HEAD", "PUT"] {
            let response = app.clone().oneshot(HttpRequest::builder().method(method).uri(format!("/blobs/{digest}"))
                .header("x-api-key", "secret").header("x-art-company-owner", &owner)
                .body(Body::from(bytes.to_vec())).unwrap()).await.unwrap();
            assert!(!response.status().is_success(), "{method} must remain excluded");
        }
        let parsed = Digest::parse(&digest).unwrap();
        let mut record = registry.ownership().unwrap().get(&parsed).await.unwrap().unwrap();
        record.tombstone.as_mut().unwrap().requested_at = 1;
        record.tombstone.as_mut().unwrap().purge_after = 1 + crate::ownership::RETENTION_SECONDS;
        remote.put(&format!("company-blobs/{digest}.json"), serde_json::to_vec(&record).unwrap(), crate::remote::Cond::Always).await.unwrap();
        for _ in 0..2 {
            let response = app.clone().oneshot(action(&owner, "erasure")).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{}", body_string(response).await);
        }
        assert!(registry.ownership().unwrap().get(&parsed).await.unwrap().unwrap().complete());
        assert!(registry.begin_blob_write(&parsed).await.is_err());
        assert!(!registry.ownership().unwrap().owner_revoked(&owner).await.unwrap());
    }

    #[tokio::test]
    async fn retained_blob_is_digest_scoped_and_waits_for_retention_and_regional_receipts() {
        use sha2::{Digest as _, Sha256};
        let d = tmpdir();
        let remote = crate::remote::Remote::fs(d.path().join("bucket")).unwrap();
        let region = |name: &str| {
            let store = Store::open(&Config { root: d.path().join(name), min_free_bytes: 0,
                gc_min_age: Duration::ZERO, heyvm_images_dir: d.path().join(format!("{name}-images")) }).unwrap();
            let registry = Registry::new(store, Some(remote.clone()), Default::default());
            (router(ServeState::new(registry.clone(), Some("secret".into()), false).with_company_erasure(true)), registry)
        };
        let (app, registry) = region("first");
        let (peer, peer_registry) = region("second");
        let owner = "a".repeat(64);
        let bytes = b"retained-workspace";
        let digest = format!("{:x}", Sha256::digest(bytes));
        let sibling = format!("{:x}", Sha256::digest(b"sibling-workspace"));
        for (digest, bytes) in [(&digest, bytes.as_slice()), (&sibling, b"sibling-workspace".as_slice())] {
            let response = app.clone().oneshot(HttpRequest::put(format!("/blobs/{digest}"))
                .header("x-api-key", "secret").header("x-art-company-owner", &owner)
                .body(Body::from(bytes.to_vec())).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
        }
        let held = peer.clone().oneshot(HttpRequest::get(format!("/blobs/{digest}"))
            .header("x-api-key", "secret").header("x-art-company-owner", &owner)
            .body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(held.status(), StatusCode::OK);
        let action = |action: &str| HttpRequest::post(format!("/companies/{owner}/blobs/{digest}/{action}"))
            .header("x-api-key", "secret").header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({"confirm_owner":owner}).to_string())).unwrap();
        let response = app.clone().oneshot(action("revocation")).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT, "held response is not drained");
        let receipt: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(receipt["purge_after"].as_u64().unwrap() - receipt["requested_at"].as_u64().unwrap(), crate::ownership::RETENTION_SECONDS);
        assert_eq!(body_string(held).await.as_bytes(), bytes);
        for _ in 0..100 {
            if registry.ownership().unwrap().get(&Digest::parse(&digest).unwrap()).await.unwrap().unwrap().pending.is_empty() { break; }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let response = app.clone().oneshot(action("revocation")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let retried: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(retried["purge_after"], receipt["purge_after"]);
        assert!(!registry.ownership().unwrap().owner_revoked(&owner).await.unwrap());
        for method in ["GET", "HEAD", "PUT"] {
            let response = peer.clone().oneshot(HttpRequest::builder().method(method).uri(format!("/blobs/{digest}"))
                .header("x-api-key", "secret").header("x-art-company-owner", &owner)
                .body(Body::from(bytes.to_vec())).unwrap()).await.unwrap();
            assert!(!response.status().is_success(), "{method} must be fenced on a peer cache");
        }
        assert_eq!(app.clone().oneshot(action("erasure")).await.unwrap().status(), StatusCode::CONFLICT);
        registry.reconcile_company_cache().await.unwrap();
        assert!(registry.store().has(&Digest::parse(&digest).unwrap()).await.unwrap());
        assert!(peer_registry.store().has(&Digest::parse(&digest).unwrap()).await.unwrap());
        let response = app.clone().oneshot(HttpRequest::get(format!("/blobs/{sibling}"))
            .header("x-api-key", "secret").header("x-art-company-owner", &owner).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_string(response).await, "sibling-workspace");
        // Advance only this disposable ledger's timestamp, then restart both
        // controllers. Production never accepts caller-supplied deadlines.
        let key = format!("company-blobs/{digest}.json");
        let mut record = registry.ownership().unwrap().get(&Digest::parse(&digest).unwrap()).await.unwrap().unwrap();
        record.tombstone.as_mut().unwrap().requested_at = 1;
        record.tombstone.as_mut().unwrap().purge_after = 1 + crate::ownership::RETENTION_SECONDS;
        remote.put(&key, serde_json::to_vec(&record).unwrap(), crate::remote::Cond::Always).await.unwrap();
        drop(app); drop(registry); drop(peer); drop(peer_registry);
        let (app, restarted) = region("first");
        let response = app.clone().oneshot(action("erasure")).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT, "peer acknowledgement is still missing");
        let (_, peer) = region("second");
        peer.reconcile_company_cache().await.unwrap();
        let response = app.clone().oneshot(action("erasure")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{}", body_string(response).await);
        assert!(!restarted.store().has(&Digest::parse(&digest).unwrap()).await.unwrap());
        assert!(!peer.store().has(&Digest::parse(&digest).unwrap()).await.unwrap());
        assert_eq!(app.clone().oneshot(action("erasure")).await.unwrap().status(), StatusCode::OK);
        peer.store().insert_async(bytes.as_slice(), crate::Shape::SQUASH).await.unwrap();
        assert!(peer.reconcile_company_cache().await.is_err());
        assert_eq!(app.oneshot(action("erasure")).await.unwrap().status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn company_erasure_drains_reads_and_waits_for_every_cache_after_restart() {
        use sha2::{Digest as _, Sha256};
        let d = tmpdir();
        let remote = crate::remote::Remote::fs(d.path().join("bucket")).unwrap();
        let region = |name: &str| {
            let store = Store::open(&Config {
                root: d.path().join(name), min_free_bytes: 0, gc_min_age: Duration::ZERO,
                heyvm_images_dir: d.path().join(format!("{name}-images")),
            }).unwrap();
            let registry = Registry::new(store, Some(remote.clone()), Default::default());
            let app = router(ServeState::new(registry.clone(), Some("secret".into()), false)
                .with_company_erasure(true));
            (app, registry)
        };
        let owner = "a".repeat(64);
        let data = b"company-exclusive-rootfs";
        let digest = format!("{:x}", Sha256::digest(data));
        let blob = format!("/blobs/{digest}");
        let (first, first_registry) = region("first");
        let (second, second_registry) = region("second");
        let response = first.clone().oneshot(HttpRequest::put(&blob)
            .header("x-api-key", "secret").header("x-art-company-owner", &owner)
            .body(Body::from(data.to_vec())).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let receipt: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(receipt["company_exclusive"], true);
        let held = second.clone().oneshot(HttpRequest::get(&blob)
            .header("x-api-key", "secret").header("x-art-company-owner", &owner)
            .body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(held.status(), StatusCode::OK);
        assert_eq!(held.headers()[header::CACHE_CONTROL], "private, no-store");
        let erase = || HttpRequest::post(format!("/companies/{owner}/erasure"))
            .header("x-api-key", "secret").header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({"confirm_owner":owner}).to_string())).unwrap();
        let response = first.clone().oneshot(erase()).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(first_registry.store().has(&Digest::parse(&digest).unwrap()).await.unwrap());
        let response = first.clone().oneshot(HttpRequest::put(&blob)
            .header("x-api-key", "secret").body(Body::from(data.to_vec())).unwrap()).await.unwrap();
        assert!(!response.status().is_success(), "unscoped uploads cannot acquire revoked bytes while a reader delays purge");
        assert_eq!(body_string(held).await.as_bytes(), data);
        // Body-drop releases the durable read asynchronously. Until then the
        // HTTP erasure endpoint must remain a conflict, never an early success.
        for _ in 0..100 {
            let response = first.clone().oneshot(erase()).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            let report: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
            if report["resources"][0]["status"] == "pending" { break; }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for app in [&first, &second] {
            let response = app.clone().oneshot(HttpRequest::get(&blob)
                .header("x-api-key", "secret").header("x-art-company-owner", &owner)
                .body(Body::empty()).unwrap()).await.unwrap();
            assert!(!response.status().is_success(), "revoked cache hits must not serve bytes");
        }
        drop(second);
        drop(second_registry);
        let (_, restarted) = region("second");
        restarted.reconcile_company_cache().await.unwrap();
        let response = first.clone().oneshot(erase()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{}", body_string(response).await);
        assert!(!restarted.store().has(&Digest::parse(&digest).unwrap()).await.unwrap());
        let response = first.clone().oneshot(HttpRequest::put(&blob)
            .header("x-api-key", "secret").header("x-art-company-owner", &owner)
            .body(Body::from(data.to_vec())).unwrap()).await.unwrap();
        assert!(!response.status().is_success(), "retries cannot resurrect deleted company bytes");
        // Out-of-band reappearance invalidates a receipt and is preserved for
        // investigation rather than silently deleted on the next retry.
        restarted.store().insert_async(data.as_slice(), crate::Shape::SQUASH).await.unwrap();
        assert!(restarted.reconcile_company_cache().await.is_err());
        assert_eq!(first.oneshot(erase()).await.unwrap().status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn company_erasure_preserves_shared_and_user_owned_bytes() {
        use sha2::{Digest as _, Sha256};
        for ordinary_upload in [false, true] {
            let d = tmpdir();
            let store = Store::open(&Config {
                root: d.path().join("cache"), min_free_bytes: 0, gc_min_age: Duration::ZERO,
                heyvm_images_dir: d.path().join("images"),
            }).unwrap();
            let remote = crate::remote::Remote::fs(d.path().join("bucket")).unwrap();
            let registry = Registry::new(store, Some(remote), Default::default());
            let app = router(ServeState::new(registry, Some("secret".into()), false).with_company_erasure(true));
            let owner = "a".repeat(64);
            let other = "b".repeat(64);
            let data = b"shared-rootfs";
            let digest = format!("{:x}", Sha256::digest(data));
            let path = format!("/blobs/{digest}");
            let mut upload = HttpRequest::put(&path).header("x-api-key", "secret");
            if !ordinary_upload { upload = upload.header("x-art-company-owner", &owner); }
            let response = app.clone().oneshot(upload.body(Body::from(data.to_vec())).unwrap()).await.unwrap();
            assert!(response.status().is_success());
            body_string(response).await;
            // Both companies consume it. Ownership cannot be inferred from a
            // digest that an ordinary upload created before either company.
            for company in [&owner, &other] {
                let response = app.clone().oneshot(HttpRequest::get(&path)
                    .header("x-api-key", "secret").header("x-art-company-owner", company)
                    .body(Body::empty()).unwrap()).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(body_string(response).await.as_bytes(), data);
            }
            let response = app.clone().oneshot(HttpRequest::post(format!("/companies/{owner}/erasure"))
                .header("x-api-key", "secret").header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({"confirm_owner":owner}).to_string())).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            for method in ["GET", "HEAD"] {
                for (company, allowed) in [(&owner, false), (&other, true)] {
                    let response = app.clone().oneshot(HttpRequest::builder().method(method).uri(&path)
                        .header("x-api-key", "secret").header("x-art-company-owner", company)
                        .body(Body::empty()).unwrap()).await.unwrap();
                    assert_eq!(response.status().is_success(), allowed, "{method}, ordinary={ordinary_upload}");
                    if allowed && method == "GET" { assert_eq!(body_string(response).await.as_bytes(), data); }
                }
            }
        }
    }

    #[test]
    fn health_identifies_the_selected_release() {
        let response = health_response(Some("retained-release-a".into()));
        assert_eq!(response.headers()["x-heyo-revision"], "retained-release-a");
        assert!(!health_response(None).headers().contains_key("x-heyo-revision"));
    }

    #[tokio::test]
    async fn healthz_is_open_even_with_a_key_set() {
        // app-lb's health probe carries no credentials. A readiness check that
        // needs a secret fails the day the secret rotates.
        let d = tmpdir();
        let (app, _) = app(&d, Some("secret"), false);
        let r = app
            .oneshot(HttpRequest::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_string(r).await, "ok\n");
    }

    #[tokio::test]
    async fn everything_else_needs_the_key() {
        let d = tmpdir();
        let (app, _) = app(&d, Some("secret"), false);
        let r = app
            .clone()
            .oneshot(HttpRequest::get("/tags").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers().get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");

        // Both accepted spellings work.
        for req in [
            HttpRequest::get("/tags")
                .header("authorization", "Bearer secret")
                .body(Body::empty())
                .unwrap(),
            HttpRequest::get("/tags")
                .header("x-api-key", "secret")
                .body(Body::empty())
                .unwrap(),
        ] {
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
    }

    /// `Accept: application/vnd.art.sparse.v1` gets the allocated extents,
    /// which decode to the very bytes the digest names; without it the plain
    /// body is unchanged. Both say `Vary: Accept`, and their ETags differ.
    #[tokio::test]
    async fn a_blob_is_sent_without_its_holes_to_a_client_that_asks() {
        use sha2::Digest as _;
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let mut data = vec![0u8; 8 << 20];
        data[..4096].fill(7);
        data[(6 << 20)..(6 << 20) + 8192].fill(9);
        let info = store
            .insert_async(std::io::Cursor::new(data.clone()), crate::Shape::SQUASH)
            .await
            .unwrap();
        let get = |accept: Option<&str>| {
            let mut req = HttpRequest::get(format!("/blobs/{}", info.digest.as_str()));
            if let Some(a) = accept {
                req = req.header(header::ACCEPT, a);
            }
            app.clone().oneshot(req.body(Body::empty()).unwrap())
        };

        let sparse = get(Some("application/octet-stream;q=0.5, application/vnd.art.sparse.v1")).await.unwrap();
        assert_eq!(sparse.status(), StatusCode::OK);
        assert_eq!(sparse.headers()[header::CONTENT_TYPE], SPARSE_MEDIA_TYPE);
        assert_eq!(sparse.headers()[header::VARY], "accept");
        let etag = sparse.headers()[header::ETAG].to_str().unwrap().to_string();
        assert!(etag.ends_with(".asp\""), "{etag}");
        let body = to_bytes(sparse.into_body(), usize::MAX).await.unwrap();
        if info.allocated < info.size {
            assert!((body.len() as u64) < info.size, "{} bytes for an {} byte blob", body.len(), info.size);
        }
        let out = tempfile::tempfile_in(d.path()).unwrap();
        let mut hasher = sha2::Sha256::new();
        let (size, _) = crate::asp::decode_into(&body[..], std::os::fd::AsRawFd::as_raw_fd(&out), |b| hasher.update(b)).unwrap();
        assert_eq!(size, data.len() as u64);
        assert_eq!(format!("{:x}", hasher.finalize()), info.digest.as_str());

        let plain = get(None).await.unwrap();
        assert_eq!(plain.headers()[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(plain.headers()[header::VARY], "accept");
        assert_ne!(plain.headers()[header::ETAG].to_str().unwrap(), etag);
        assert_eq!(to_bytes(plain.into_body(), usize::MAX).await.unwrap(), data);
    }

    /// The whole meaning of `PUT /public/{ref}`: an anonymous download of that
    /// one blob works, and nothing else about the store opens with it.
    #[tokio::test]
    async fn a_public_blob_downloads_anonymously_and_exempts_nothing_else() {
        let d = tmpdir();
        let (app, store) = app(&d, Some("secret"), false);
        let data = b"shareable bytes".to_vec();
        let info = store.insert_bytes(data.clone()).await.unwrap();
        let digest = info.digest.as_str().to_string();

        // Before: anonymous download is refused.
        let r = app
            .clone()
            .oneshot(
                HttpRequest::get(format!("/blobs/{digest}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // Marking public needs the key…
        let r = app
            .clone()
            .oneshot(
                HttpRequest::put(format!("/public/{digest}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "anonymous PUT /public must fail"
        );
        let r = app
            .clone()
            .oneshot(
                HttpRequest::put(format!("/public/{digest}"))
                    .header("authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = body_string(r).await;
        assert!(body.contains(&format!("/blobs/{digest}")), "{body}");

        // …and after it, anonymous GET and HEAD answer.
        for method in ["GET", "HEAD"] {
            let r = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .method(method)
                        .uri(format!("/blobs/{digest}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{method}");
        }
        let r = app
            .clone()
            .oneshot(
                HttpRequest::get(format!("/blobs/{digest}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let got = to_bytes(r.into_body(), usize::MAX).await.unwrap();
        assert_eq!(got.as_ref(), data.as_slice());

        // Download-only: the same digest's mutating route, another blob's GET,
        // the listings, and a *presented* wrong key all still refuse.
        let other = store.insert_bytes(b"private".to_vec()).await.unwrap();
        for req in [
            HttpRequest::put(format!("/blobs/{digest}"))
                .body(Body::from(data.clone()))
                .unwrap(),
            HttpRequest::get(format!("/blobs/{}", other.digest))
                .body(Body::empty())
                .unwrap(),
            HttpRequest::get("/blobs").body(Body::empty()).unwrap(),
            HttpRequest::get(format!("/blobs/{digest}"))
                .header("authorization", "Bearer wrong")
                .body(Body::empty())
                .unwrap(),
        ] {
            let (parts, _) = app.clone().oneshot(req).await.unwrap().into_parts();
            assert_eq!(parts.status, StatusCode::UNAUTHORIZED);
        }

        // GET /public reflects the state; DELETE closes it again.
        let r = app
            .clone()
            .oneshot(
                HttpRequest::get(format!("/public/{digest}"))
                    .header("authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(body_string(r).await.contains("\"public\":true"));
        let r = app
            .clone()
            .oneshot(
                HttpRequest::delete(format!("/public/{digest}"))
                    .header("authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let r = app
            .oneshot(
                HttpRequest::get(format!("/blobs/{digest}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "private again");
    }

    /// A gate in front of the store takes `Authorization`, so a client that
    /// must pass both sends the gate's token there and the store's key in
    /// `x-api-key`. The store answers to the key.
    #[tokio::test]
    async fn x_api_key_wins_over_a_bearer_meant_for_the_gate() {
        let d = tmpdir();
        let (app, _) = app(&d, Some("secret"), false);
        let both = |key: &str| {
            HttpRequest::get("/tags")
                .header("authorization", "Bearer applb_gate_token")
                .header("x-api-key", key)
                .body(Body::empty())
                .unwrap()
        };
        let r = app.clone().oneshot(both("secret")).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        // A wrong key is still wrong, whatever rides beside it.
        let r = app.clone().oneshot(both("wrong")).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_wrong_key_is_rejected() {
        let d = tmpdir();
        let (app, _) = app(&d, Some("secret"), false);
        for bad in ["Bearer wrong", "Bearer secretx", "Bearer ", "secret"] {
            let r = app
                .clone()
                .oneshot(
                    HttpRequest::get("/tags")
                        .header("authorization", bad)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "accepted {bad:?}");
        }
    }

    #[tokio::test]
    async fn blob_upload_download_round_trip() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let data = vec![7u8; 100_000];
        let digest = {
            use sha2::Digest as _;
            let mut h = sha2::Sha256::new();
            h.update(&data);
            hex::encode(h.finalize())
        };

        let r = app
            .clone()
            .oneshot(
                HttpRequest::put(format!("/blobs/{digest}"))
                    .body(Body::from(data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);

        // A second upload of the same bytes deduplicates.
        let r = app
            .clone()
            .oneshot(
                HttpRequest::put(format!("/blobs/{digest}"))
                    .body(Body::from(data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(store.list_blobs().await.unwrap().len(), 1);

        let r = app
            .clone()
            .oneshot(
                HttpRequest::head(format!("/blobs/{digest}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers().get(header::CONTENT_LENGTH).unwrap(), "100000");

        let r = app
            .oneshot(
                HttpRequest::get(format!("/blobs/{digest}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let got = to_bytes(r.into_body(), usize::MAX).await.unwrap();
        assert_eq!(got.as_ref(), data.as_slice());
    }

    #[tokio::test]
    async fn uploading_the_wrong_bytes_is_a_conflict() {
        let d = tmpdir();
        let (app, _) = app(&d, None, false);
        let wrong = hex::encode([0u8; 32]);
        let r = app
            .oneshot(
                HttpRequest::put(format!("/blobs/{wrong}"))
                    .body(Body::from("not what the name says"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CONFLICT);
        assert!(body_string(r).await.contains("digest_mismatch"));
    }

    #[tokio::test]
    async fn a_missing_blob_is_404_and_a_bad_digest_is_400() {
        let d = tmpdir();
        let (app, _) = app(&d, None, false);
        let absent = hex::encode([9u8; 32]);
        let r = app
            .clone()
            .oneshot(
                HttpRequest::get(format!("/blobs/{absent}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        let r = app
            .oneshot(
                HttpRequest::get("/blobs/not-a-digest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn tags_round_trip_and_delete() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let info = store.insert_bytes(b"tagged".to_vec()).await.unwrap();

        let r = app
            .clone()
            .oneshot(
                HttpRequest::put("/tags/debian")
                    .body(Body::from(info.digest.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);

        let r = app
            .clone()
            .oneshot(HttpRequest::get("/tags").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(body_string(r).await.contains("debian"));

        let r = app
            .clone()
            .oneshot(
                HttpRequest::delete("/tags/debian")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);

        let r = app
            .oneshot(
                HttpRequest::delete("/tags/debian")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn one_tag_can_be_read_without_listing_them_all() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let info = store.insert_bytes(b"tagged".to_vec()).await.unwrap();
        store
            .set_tag(&TagName::parse("web").unwrap(), &info.digest)
            .await
            .unwrap();

        let r = app
            .clone()
            .oneshot(HttpRequest::get("/tags/web").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
        assert_eq!(v["tag"], "web");
        assert_eq!(v["digest"], info.digest.as_str());

        let r = app
            .clone()
            .oneshot(
                HttpRequest::get("/tags/absent")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // A name the store would never write is a bad request, not a 404.
        let r = app
            .oneshot(
                HttpRequest::get("/tags/.hidden")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_dockerfile_manifest_round_trips_over_http() {
        // The push path heyctl uses: PUT the blobs, PUT the manifest, move a
        // tag onto it, and read the whole thing back by tag.
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let recipe = store
            .insert_bytes(b"FROM debian\nRUN true\n".to_vec())
            .await
            .unwrap();
        let m = crate::dockerfile::manifest_for(
            &recipe,
            None,
            &crate::dockerfile::Options {
                image_name: Some("web".into()),
                size_mb: Some(2048),
                source: None,
            },
        );

        let r = app
            .clone()
            .oneshot(
                HttpRequest::put("/manifests")
                    .header("content-type", "application/json")
                    .body(Body::from(m.to_canonical_json()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
        let digest =
            serde_json::from_str::<serde_json::Value>(&body_string(r).await).unwrap()["digest"]
                .as_str()
                .unwrap()
                .to_string();

        app.clone()
            .oneshot(
                HttpRequest::put("/tags/web-recipe")
                    .body(Body::from(digest))
                    .unwrap(),
            )
            .await
            .unwrap();

        let r = app
            .oneshot(
                HttpRequest::get("/manifests/web-recipe")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let back: Manifest = serde_json::from_str(&body_string(r).await).unwrap();
        assert!(crate::dockerfile::is_dockerfile(&back));
        assert_eq!(
            crate::dockerfile::dockerfile_entry(&back).unwrap().digest,
            recipe.digest
        );
        assert_eq!(crate::dockerfile::size_mb(&back), Some(2048));
    }

    #[tokio::test]
    async fn manifest_round_trips_and_resolves_by_tag() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let blob = store.insert_bytes(b"member".to_vec()).await.unwrap();
        let m = Manifest::new(crate::manifest::KIND_GENERIC).with_entry(
            "rootfs.ext4",
            blob.digest.clone(),
            blob.size,
        );

        let r = app
            .clone()
            .oneshot(
                HttpRequest::put("/manifests")
                    .header("content-type", "application/json")
                    .body(Body::from(m.to_canonical_json()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
        let digest =
            serde_json::from_str::<serde_json::Value>(&body_string(r).await).unwrap()["digest"]
                .as_str()
                .unwrap()
                .to_string();

        app.clone()
            .oneshot(
                HttpRequest::put("/tags/img")
                    .body(Body::from(digest.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();

        for reference in [digest.as_str(), "img"] {
            let r = app
                .clone()
                .oneshot(
                    HttpRequest::get(format!("/manifests/{reference}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "failed for {reference}");
            assert!(body_string(r).await.contains("rootfs.ext4"));
        }
    }

    #[tokio::test]
    async fn read_only_mode_rejects_writes_but_serves_reads() {
        let d = tmpdir();
        let (app, store) = app(&d, None, true);
        let info = store.insert_bytes(b"served".to_vec()).await.unwrap();

        let r = app
            .clone()
            .oneshot(
                HttpRequest::put(format!("/blobs/{}", info.digest))
                    .body(Body::from("served"))
                    .unwrap(),
            )
            .await
            .unwrap();
        // Forbidden, not Unauthorized — no key would make this work.
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(body_string(r).await.contains("read_only"));

        let r = app
            .oneshot(
                HttpRequest::get(format!("/blobs/{}", info.digest))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    /// The API router and the dashboard router are separate, with separate
    /// credentials. These tests pin that separation, because the failure mode of
    /// getting it wrong is silent: a dashboard reachable with the machine key,
    /// or a store listing readable with none.
    fn dashboard_app(d: &tempfile::TempDir, password: Option<&str>) -> Router {
        let store = store_at(d);
        let web = password.map(|p| crate::web::WebState {
            store,
            auth: Some(Arc::new(crate::admin::AdminAuth::new(
                "admin".into(),
                p.into(),
            ))),
            gate: false,
            ui: Default::default(),
        });
        web_router(web)
    }

    /// The third state: mounted, no gate. Only reachable from an explicit
    /// `ART_DASHBOARD_OPEN`, which [`crate::config::DashboardAccess::resolve`]
    /// is what enforces.
    fn open_dashboard_app(d: &tempfile::TempDir) -> Router {
        web_router(Some(crate::web::WebState {
            store: store_at(d),
            auth: None,
            gate: false,
            ui: Default::default(),
        }))
    }

    fn store_at(d: &tempfile::TempDir) -> Store {
        Store::open(&Config {
            root: d.path().join("store"),
            min_free_bytes: 0,
            gc_min_age: Duration::ZERO,
            heyvm_images_dir: d.path().join("images"),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn dashboard_is_not_mounted_without_a_password() {
        // Off, not open.
        let d = tmpdir();
        let app = dashboard_app(&d, None);
        for path in ["/", "/dashboard", "/login", "/dashboard/blobs"] {
            let r = app
                .clone()
                .oneshot(HttpRequest::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} was served");
        }
    }

    #[tokio::test]
    async fn an_open_dashboard_serves_every_page_without_credentials() {
        // The private-network deployment: the gate is off because the operator
        // said so, not because a variable went missing.
        let d = tmpdir();
        let app = open_dashboard_app(&d);
        for path in ["/dashboard", "/dashboard/blobs", "/dashboard/manifests"] {
            let r = app
                .clone()
                .oneshot(HttpRequest::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{path}");
        }
    }

    #[tokio::test]
    async fn an_open_dashboard_has_no_login_and_no_sign_out() {
        // A login form that accepts anything, or a sign-out button that ends no
        // session, would both be theatre. Neither is offered.
        let d = tmpdir();
        let app = open_dashboard_app(&d);
        let r = app
            .clone()
            .oneshot(HttpRequest::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(r.headers().get(header::LOCATION).unwrap(), "/dashboard");

        let r = app
            .oneshot(HttpRequest::get("/dashboard").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let html = body_string(r).await;
        assert!(
            !html.contains("sign out"),
            "sign-out button on open dashboard"
        );
        assert!(!html.contains("/logout"), "logout form on open dashboard");
    }

    #[tokio::test]
    async fn every_listener_with_a_page_serves_the_shared_stylesheet() {
        // hub.heyo.work runs the hub with no dashboard, and shipped its pages
        // pointing at a /__ui/heyo.css nothing served.
        let d = tmpdir();
        let store = store_at(&d);
        let state = || ServeState::new(Registry::local(store.clone()), None, false);
        let hub = |host: Option<&str>| {
            Some(crate::hub::HubState {
                registry: Registry::local(store.clone()),
                host: host.map(str::to_string),
                ui: Default::default(),
            })
        };
        let web = || {
            Some(crate::web::WebState {
                store: store.clone(),
                auth: None,
                gate: false,
                ui: Default::default(),
            })
        };
        for (what, app) in [
            ("hub alone", listener_app(state(), None, hub(None))),
            (
                "hub on its host",
                listener_app(state(), None, hub(Some("hub.example"))),
            ),
            (
                "hub and dashboard",
                listener_app(state(), web(), hub(Some("hub.example"))),
            ),
            ("dashboard alone", listener_app(state(), web(), None)),
        ] {
            let r = app
                .oneshot(
                    HttpRequest::get("/__ui/heyo.css")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{what}");
        }
    }

    #[tokio::test]
    async fn an_open_dashboard_does_not_open_the_api() {
        // The two gates stay independent in both directions, and the merge is
        // where that could quietly stop being true: `serve` hands both routers
        // to one listener, so this composes them the same way.
        let d = tmpdir();
        let store = store_at(&d);
        let api = router(ServeState::new(
            Registry::local(store.clone()),
            Some("secret".to_string()),
            false,
        ));
        let merged = api.merge(web_router(Some(crate::web::WebState {
            store,
            auth: None,
            gate: false,
            ui: Default::default(),
        })));

        let r = merged
            .clone()
            .oneshot(HttpRequest::get("/tags").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "/tags went open");

        let r = merged
            .oneshot(HttpRequest::get("/dashboard").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "/dashboard should be open");
    }

    #[tokio::test]
    async fn dashboard_redirects_to_login_when_unauthenticated() {
        let d = tmpdir();
        let app = dashboard_app(&d, Some("pw"));
        for path in ["/dashboard", "/dashboard/blobs", "/dashboard/manifests"] {
            let r = app
                .clone()
                .oneshot(HttpRequest::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(r.headers().get(header::LOCATION).unwrap(), "/login");
        }
    }

    #[tokio::test]
    async fn the_machine_api_key_does_not_open_the_dashboard() {
        // The two identities are separate on purpose. A bearer token that works
        // on /blobs must not work on /dashboard.
        let d = tmpdir();
        let app = dashboard_app(&d, Some("pw"));
        let r = app
            .oneshot(
                HttpRequest::get("/dashboard")
                    .header("authorization", "Bearer pw")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn login_sets_a_hardened_cookie_that_opens_the_dashboard() {
        let d = tmpdir();
        let app = dashboard_app(&d, Some("pw"));

        let r = app
            .clone()
            .oneshot(
                HttpRequest::post("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("user=admin&password=pw"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let cookie = r
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
        // The password must never be what the cookie carries.
        assert!(!cookie.contains("pw;"), "{cookie}");

        let value = cookie.split(';').next().unwrap().to_string();
        let r = app
            .oneshot(
                HttpRequest::get("/dashboard")
                    .header(header::COOKIE, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let html = body_string(r).await;
        assert!(html.contains("effective capacity"));
        // The VM has no route to a CDN, so a remote asset would simply not load.
        assert!(!html.contains("http://"), "dashboard must not link out");
        assert!(!html.contains("https://"), "dashboard must not link out");
        // **The dashboard must not *need* JS.** It no longer has none: the
        // shared theme toggle is a script. What matters is that it is the only
        // one, that it is `defer`red, and that nothing on the page depends on
        // it — the theme itself is stamped on `<html>` server-side, every link
        // is an anchor and every action is a form. With scripting off, the page
        // renders in the right palette and everything works except the toggle.
        assert_eq!(
            html.matches("<script").count(),
            1,
            "one script, the theme toggle"
        );
        assert!(
            html.contains(r#"<script defer src="/__ui/theme.js">"#),
            "{html}"
        );
        assert!(
            html.contains("data-theme="),
            "the theme is server-rendered, not scripted"
        );
    }

    #[tokio::test]
    async fn a_wrong_password_does_not_set_a_cookie() {
        let d = tmpdir();
        let app = dashboard_app(&d, Some("pw"));
        let r = app
            .oneshot(
                HttpRequest::post("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("user=admin&password=wrong"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(r.headers().get(header::SET_COOKIE).is_none());
    }

    #[tokio::test]
    async fn basic_auth_works_for_scripted_checks() {
        let d = tmpdir();
        let app = dashboard_app(&d, Some("pw"));
        let header_value = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("admin:pw")
        );
        let r = app
            .oneshot(
                HttpRequest::get("/dashboard")
                    .header("authorization", header_value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn usage_reports_logical_and_physical() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        store.insert_bytes(vec![0u8; 4096]).await.unwrap();
        let r = app
            .oneshot(HttpRequest::get("/usage").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
        assert_eq!(v["blobs"], 1);
        assert!(v["fsTotal"].as_u64().unwrap() > 0);
    }

    // -- labels and listings -----------------------------------------------

    /// The endpoint the store never had: "what is in here". A client could
    /// previously only ask about a digest it already knew.
    #[tokio::test]
    async fn the_listings_answer_what_is_in_the_store() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let blob = store.insert_bytes(b"rootfs".to_vec()).await.unwrap();
        let m = crate::Manifest::new(crate::KIND_GENERIC).with_entry(
            "rootfs.ext4",
            blob.digest.clone(),
            blob.size,
        );
        let md = store.put_manifest(&m).await.unwrap();
        store
            .set_tag(&TagName::parse("web-v2").unwrap(), &md)
            .await
            .unwrap();
        store
            .set_label(
                &blob.digest,
                &crate::Label::new(
                    Some("the web rootfs".into()),
                    Some("debian + hermes".into()),
                )
                .unwrap(),
            )
            .await
            .unwrap();

        let r = app
            .clone()
            .oneshot(
                HttpRequest::get("/blobs")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let rows: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
        assert_eq!(rows[0]["digest"], blob.digest.as_str());
        assert_eq!(rows[0]["name"], "the web rootfs");
        assert_eq!(rows[0]["description"], "debian + hermes");
        assert_eq!(rows[0]["size"], 6);
        assert_eq!(rows[0]["tags"], serde_json::json!([]));

        let r = app
            .clone()
            .oneshot(
                HttpRequest::get("/manifests")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let rows: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
        assert_eq!(rows[0]["digest"], md.as_str());
        assert_eq!(rows[0]["kind"], crate::KIND_GENERIC);
        assert_eq!(rows[0]["entries"], 1);
        // The tag that resolves to it, which is what a person types.
        assert_eq!(rows[0]["tags"], serde_json::json!(["web-v2"]));
        assert_eq!(rows[0]["name"], serde_json::Value::Null);
    }

    /// `PUT /manifests` still works after the route learned to answer `GET`.
    #[tokio::test]
    async fn the_manifests_route_still_accepts_a_put() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let blob = store.insert_bytes(b"x".to_vec()).await.unwrap();
        let m = crate::Manifest::new(crate::KIND_GENERIC).with_entry(
            "x",
            blob.digest.clone(),
            blob.size,
        );

        let r = app
            .oneshot(
                HttpRequest::put("/manifests")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(serde_json::to_vec(&m).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.status());
    }

    #[tokio::test]
    async fn a_label_round_trips_over_http_and_is_addressable_by_tag() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let blob = store.insert_bytes(b"rootfs".to_vec()).await.unwrap();
        store
            .set_tag(&TagName::parse("web-v2").unwrap(), &blob.digest)
            .await
            .unwrap();

        // Unlabelled: a 200 with nulls, not a 404. The digest exists; the label
        // is what does not, and a client rendering a row should not have to
        // special-case an error to learn that.
        let r = app
            .clone()
            .oneshot(
                HttpRequest::get(format!("/labels/{}", blob.digest))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
        assert_eq!(body["name"], serde_json::Value::Null);

        // Written by tag — a person naming something has the tag, not the hash.
        let r = app
            .clone()
            .oneshot(
                HttpRequest::put("/labels/web-v2")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"name":"the web rootfs","description":"debian + hermes"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let stored = store.get_label(&blob.digest).await.unwrap().unwrap();
        assert_eq!(stored.name.as_deref(), Some("the web rootfs"));

        let r = app
            .clone()
            .oneshot(
                HttpRequest::delete("/labels/web-v2")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(store.get_label(&blob.digest).await.unwrap(), None);
    }

    /// A label on a digest the store does not hold would be metadata about
    /// nothing, sitting there until a sweep noticed.
    #[tokio::test]
    async fn labelling_something_the_store_does_not_have_is_refused() {
        let d = tmpdir();
        let (app, _store) = app(&d, None, false);
        let absent = "0".repeat(64);

        let r = app
            .oneshot(
                HttpRequest::put(format!("/labels/{absent}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"name":"nothing"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_unusable_label_is_refused_with_a_reason() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let blob = store.insert_bytes(b"x".to_vec()).await.unwrap();

        for body in [
            r#"{}"#.to_string(),
            format!(
                r#"{{"name":"{}"}}"#,
                "x".repeat(crate::labels::MAX_NAME + 1)
            ),
            r#"{"name":"two\nlines"}"#.to_string(),
        ] {
            let r = app
                .clone()
                .oneshot(
                    HttpRequest::put(format!("/labels/{}", blob.digest))
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{body} was accepted");
            assert!(body_string(r).await.contains("invalid_label"));
        }
    }

    /// Labels are writes, so a read-only daemon refuses them — and still serves
    /// the reads, which is the whole point of the mode.
    #[tokio::test]
    async fn a_read_only_daemon_serves_labels_but_will_not_set_them() {
        let d = tmpdir();
        let (app, store) = app(&d, None, true);
        let blob = store.insert_bytes(b"x".to_vec()).await.unwrap();
        store
            .set_label(
                &blob.digest,
                &crate::Label::new(Some("x".into()), None).unwrap(),
            )
            .await
            .unwrap();

        let r = app
            .clone()
            .oneshot(
                HttpRequest::get(format!("/labels/{}", blob.digest))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        for req in [
            HttpRequest::put(format!("/labels/{}", blob.digest))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(r#"{"name":"y"}"#))
                .unwrap(),
            HttpRequest::delete(format!("/labels/{}", blob.digest))
                .body(axum::body::Body::empty())
                .unwrap(),
        ] {
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
        }
    }

    async fn status_of(app: &Router, req: HttpRequest<Body>) -> (StatusCode, String) {
        let r = app.clone().oneshot(req).await.unwrap();
        let s = r.status();
        (s, body_string(r).await)
    }

    fn anon_get(path: &str) -> HttpRequest<Body> {
        HttpRequest::get(path).body(Body::empty()).unwrap()
    }

    /// The hub's contract: a public repository is pullable end to end with no
    /// credential — tag, manifest, every blob — and nothing private opens.
    #[tokio::test]
    async fn a_public_repository_pulls_anonymously_and_nothing_else_does() {
        let d = tmpdir();
        let (_, store) = app(&d, Some("secret"), false);
        let reg = Registry::local(store.clone());
        let app = router(ServeState::new(reg.clone(), Some("secret".into()), false));

        let blob = store
            .insert_bytes(b"pg rootfs".to_vec())
            .await
            .unwrap()
            .digest;
        let m = Manifest::new(crate::KIND_ROOTFS).with_entry("rootfs.ext4", blob.clone(), 9);
        let md = store.put_manifest(&m).await.unwrap();
        let other = store
            .insert_bytes(b"private".to_vec())
            .await
            .unwrap()
            .digest;
        reg.set_tag(&TagName::parse("heyo/postgres:16").unwrap(), &md, None)
            .await
            .unwrap();
        reg.set_tag(&TagName::parse("acme/app:1").unwrap(), &other, None)
            .await
            .unwrap();

        // Before publication: everything is closed.
        assert_eq!(
            status_of(&app, anon_get("/tags/heyo/postgres:16")).await.0,
            StatusCode::UNAUTHORIZED
        );

        let put = HttpRequest::put("/repos/heyo/postgres")
            .header("x-api-key", "secret")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"public":true,"description":"PostgreSQL"}"#))
            .unwrap();
        assert_eq!(status_of(&app, put).await.0, StatusCode::OK);

        for path in [
            "/tags/heyo/postgres:16".to_string(),
            "/tags/heyo%2Fpostgres%3A16".to_string(),
            "/manifests/heyo/postgres:16".to_string(),
            format!("/manifests/{md}"),
            format!("/blobs/{blob}"),
            "/repos/heyo/postgres".to_string(),
        ] {
            let (s, body) = status_of(&app, anon_get(&path)).await;
            assert_eq!(s, StatusCode::OK, "{path}: {body}");
        }
        let (_, body) = status_of(&app, anon_get(&format!("/blobs/{blob}"))).await;
        assert_eq!(body, "pg rootfs");

        // The listing shows only the public repository to a stranger…
        let (s, body) = status_of(&app, anon_get("/repos")).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            body.contains("heyo/postgres") && !body.contains("acme/app"),
            "{body}"
        );
        // …and everything to the key holder.
        let (_, body) = status_of(
            &app,
            HttpRequest::get("/repos")
                .header("x-api-key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert!(body.contains("acme/app"), "{body}");

        // Private things, listings, and every write stay closed.
        for path in [
            "/tags/acme/app:1".to_string(),
            "/repos/acme/app".to_string(),
            format!("/blobs/{other}"),
            "/tags".to_string(),
            "/blobs".to_string(),
        ] {
            assert_eq!(
                status_of(&app, anon_get(&path)).await.0,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
        // An absent tag in a public repository is simply absent.
        assert_eq!(
            status_of(&app, anon_get("/tags/heyo/postgres:17")).await.0,
            StatusCode::NOT_FOUND
        );
        let write = HttpRequest::put("/tags/heyo/postgres:16")
            .body(Body::from(other.as_str().to_string()))
            .unwrap();
        assert_eq!(status_of(&app, write).await.0, StatusCode::UNAUTHORIZED);
        let unpublish = HttpRequest::delete("/repos/heyo/postgres")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status_of(&app, unpublish).await.0, StatusCode::UNAUTHORIZED);
        // A wrong key is still wrong, even for something public.
        let wrong = HttpRequest::get("/tags/heyo/postgres:16")
            .header("x-api-key", "stale")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status_of(&app, wrong).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn namespaced_tags_round_trip_raw_or_encoded_and_flat_tags_are_unchanged() {
        let d = tmpdir();
        let (app, store) = app(&d, None, false);
        let blob = store.insert_bytes(b"x".to_vec()).await.unwrap().digest;
        for (put, get) in [
            ("/tags/heyo%2Fweb%3Av1", "/tags/heyo/web:v1"),
            ("/tags/heyo/web:v2", "/tags/heyo%2Fweb%3Av2"),
            ("/tags/debian", "/tags/debian"),
        ] {
            let r = HttpRequest::put(put)
                .body(Body::from(blob.as_str().to_string()))
                .unwrap();
            assert_eq!(status_of(&app, r).await.0, StatusCode::NO_CONTENT, "{put}");
            let (s, body) = status_of(&app, anon_get(get)).await;
            assert_eq!(s, StatusCode::OK, "{get}");
            assert!(body.contains(blob.as_str()));
        }
        let (_, body) = status_of(&app, anon_get("/tags")).await;
        assert!(
            body.contains("\"heyo/web:v1\"") && body.contains("\"debian\""),
            "{body}"
        );
        // Traversal through the wildcard is refused at the parser.
        let r = HttpRequest::put("/tags/..%2F..%2Fetc")
            .body(Body::from(blob.as_str().to_string()))
            .unwrap();
        assert_eq!(status_of(&app, r).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            status_of(&app, anon_get("/repos/heyo/web")).await.0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn remote_writes_are_durable_before_success() {
        let d = tmpdir();
        let (_, store) = app(&d, None, false);
        let remote = crate::remote::Remote::fs(d.path().join("bucket")).unwrap();
        let reg = Registry::new(store, Some(remote.clone()), Default::default());
        let app = router(ServeState::new(reg, None, false));

        let data = b"durable".to_vec();
        let digest = {
            use sha2::Digest as _;
            hex::encode(sha2::Sha256::digest(&data))
        };
        let r = HttpRequest::put(format!("/blobs/{digest}"))
            .body(Body::from(data))
            .unwrap();
        assert_eq!(status_of(&app, r).await.0, StatusCode::CREATED);
        let d2 = Digest::parse(&digest).unwrap();
        assert!(
            remote
                .head(&crate::remote::keys::blob(&d2))
                .await
                .unwrap()
                .is_some()
        );

        // A tag naming something the remote lacks is a conflict, not a 500.
        let missing = "0".repeat(64);
        let r = HttpRequest::put("/tags/x")
            .body(Body::from(missing))
            .unwrap();
        assert_eq!(status_of(&app, r).await.0, StatusCode::CONFLICT);

        // A compare-and-swap that loses is a 412.
        let r = HttpRequest::put("/tags/x")
            .body(Body::from(digest.clone()))
            .unwrap();
        let resp = app.clone().oneshot(r).await.unwrap();
        assert!(resp.headers().get(header::ETAG).is_some());
        let r = HttpRequest::put("/tags/x")
            .header("if-match", "\"stale\"")
            .body(Body::from(digest))
            .unwrap();
        assert_eq!(status_of(&app, r).await.0, StatusCode::PRECONDITION_FAILED);
    }
}
