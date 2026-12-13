//! The obs plugin: a namespace's own view of app-obs.
//!
//! app-obs is one collector per region, run by the operator and reachable
//! with one service token that sees every deployment. This plugin is what
//! turns that into something a tenant can use. The operator enables it with
//! app-obs's URL and a reference to its token; each namespace then *installs*
//! it, which does two things:
//!
//! - app-obs starts collecting that namespace's deployments. It reads the
//!   install list from `GET /api/plugins/obs/installs` on every poll, so an
//!   install takes effect within one tick and an uninstall stops collection
//!   the same way.
//! - The namespace gets `/namespaces/<ns>/plugins/obs/…`: the app-obs
//!   dashboard and its JSON API, narrowed to that namespace. Every request is
//!   rewritten onto app-obs's `/ns/<ns>/…` routes and sent with the service
//!   token; the caller's own credential never leaves app-lb. The namespace
//!   comes from the gate's [`NamespaceScope`], which the admin gate has
//!   already measured against the caller's reach, never from the path the
//!   caller wrote.
//!
//! `…/obs/ui` is the dashboard, served at a path with no trailing slash so
//! the page's relative `api/…` URLs resolve beside it whichever prefix it is
//! served under.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::ns_proxy::{NsProxy, Upstream, check_url};
use super::{Plugin, PluginMeta};
use crate::secrets::{SecretRef, SecretStore};

const DEFAULT_POLL_SECS: u64 = 30;

// ---- configuration --------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObsConfig {
    /// app-obs's API listener, e.g. `http://127.0.0.1:9600`.
    pub url: String,
    /// app-obs's `APP_OBS_API_TOKEN`, as a reference into the secret store:
    /// `{"secret": "app-obs", "key": "api_token"}`. Omit only when app-obs
    /// runs without one, which leaves its fleet-wide routes open to anyone
    /// who can reach it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token: Option<SecretRef>,
    #[serde(default = "default_poll_secs")]
    pub poll_secs: u64,
    /// Install into every namespace automatically: each new one when it is
    /// created or first gets a deployment, and every existing one when the
    /// plugin is switched on. A namespace that uninstalls is left alone.
    #[serde(default = "default_auto_install")]
    pub auto_install: bool,
    /// Serve the plugin on every fleet host, each from its own app-obs at
    /// `url` (loopback, so a different collector on each), instead of
    /// forwarding every request to the plugin's home host. For per-host
    /// collectors (`APP_OBS_SCOPE=host`), each of which answers for the
    /// whole fleet; switch it on only once every host runs one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub every_host: bool,
}

fn default_poll_secs() -> u64 {
    DEFAULT_POLL_SECS
}

fn default_auto_install() -> bool {
    true
}

fn parse_config(config: &Value) -> Result<ObsConfig, String> {
    let cfg: ObsConfig = serde_json::from_value(config.clone()).map_err(|e| e.to_string())?;
    check_url(&cfg.url)?;
    if !(5..=3600).contains(&cfg.poll_secs) {
        return Err("poll_secs must be between 5 and 3600".into());
    }
    if let Some(r) = &cfg.api_token {
        r.validate().map_err(|e| format!("api_token: {e}"))?;
    }
    if cfg.every_host && !is_loopback(&cfg.url) {
        return Err("every_host needs url on loopback (e.g. http://127.0.0.1:9600), so each host reaches its own app-obs".into());
    }
    Ok(cfg)
}

/// Whether `url` names this host itself: a loopback address or `localhost`.
fn is_loopback(url: &str) -> bool {
    match url::Url::parse(url)
        .ok()
        .and_then(|u| u.host().map(|h| h.to_owned()))
    {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

// ---- the plugin -----------------------------------------------------------

pub struct ObsPlugin {
    proxy: Arc<NsProxy>,
}

impl ObsPlugin {
    pub fn new(secrets: Arc<SecretStore>) -> Arc<Self> {
        Arc::new(Self {
            // app-obs has one page and records no actors.
            proxy: NsProxy::new("app-obs", "obs", secrets, false, false),
        })
    }
}

#[async_trait]
impl Plugin for ObsPlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "obs",
            name: "Observability",
            description: "Logs, metrics and alerts for every app in a namespace, from app-obs. \
                 The operator points it at app-obs; each namespace installs it to start \
                 collection and to read its own telemetry with a namespace token.",
            config_schema: json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": {"type": "string", "description": "app-obs's API listener, e.g. http://127.0.0.1:9600"},
                    "api_token": {
                        "type": "object",
                        "description": "A secret reference to APP_OBS_API_TOKEN: {\"secret\": \"app-obs\", \"key\": \"api_token\"}.",
                        "required": ["secret"],
                        "properties": {"secret": {"type": "string"}, "key": {"type": "string"}}
                    },
                    "poll_secs": {"type": "integer", "minimum": 5, "maximum": 3600, "default": DEFAULT_POLL_SECS},
                    "auto_install": {"type": "boolean", "default": true, "description": "Install into every namespace automatically (new ones as they appear, existing ones when switched on); a namespace that uninstalls is left alone."},
                    "every_host": {"type": "boolean", "default": false, "description": "Serve the plugin on every fleet host from its own app-obs at url (a loopback address), instead of forwarding to the plugin's home host. For per-host app-obs collectors (APP_OBS_SCOPE=host); switch on only once every host runs one."}
                }
            }),
        }
    }

    fn validate(&self, config: &Value) -> Result<(), String> {
        parse_config(config).map(|_| ())
    }

    async fn apply(&self, config: Option<Value>) -> Result<(), String> {
        let Some(config) = config else {
            return self.proxy.configure(None, Duration::ZERO).await;
        };
        let cfg = parse_config(&config)?;
        let every = Duration::from_secs(cfg.poll_secs);
        self.proxy
            .configure(
                Some(Upstream {
                    url: cfg.url,
                    api_token: cfg.api_token,
                }),
                every,
            )
            .await
    }

    async fn status(&self) -> Value {
        let Some(up) = self.proxy.upstream() else {
            return json!({});
        };
        let health = self.proxy.health();
        json!({
            "url": up.url,
            "authenticated": up.api_token.is_some(),
            "up": health.up,
            "error": health.error,
            "polled_at": health.polled_at,
        })
    }

    /// Every fleet member runs its own app-obs at the configured `url`, which
    /// is a loopback address and so names each member's own. This reads it
    /// whether or not the plugin runs here.
    async fn shard_get(&self, config: &Value, path_and_query: &str) -> Option<Response> {
        let up = match parse_config(config) {
            Ok(cfg) => Upstream {
                url: cfg.url,
                api_token: cfg.api_token,
            },
            Err(e) => {
                return Some(crate::plugins::ns_proxy::fail(
                    axum::http::StatusCode::CONFLICT,
                    format!("the obs plugin's configuration is invalid: {e}"),
                ));
            }
        };
        Some(self.proxy.operator_get_from(&up, path_and_query).await)
    }

    fn dashboard_path(&self) -> Option<&'static str> {
        Some("ui")
    }

    fn per_namespace(&self) -> bool {
        true
    }

    fn auto_install(&self, config: &Value) -> bool {
        parse_config(config).is_ok_and(|c| c.auto_install)
    }

    fn every_host(&self, config: &Value) -> bool {
        parse_config(config).is_ok_and(|c| c.every_host)
    }

    fn validate_install(&self, _namespace: &str, config: &Value) -> Result<(), String> {
        match config {
            Value::Null => Ok(()),
            Value::Object(m) if m.is_empty() => Ok(()),
            _ => Err("the obs plugin takes no per-namespace configuration yet; send {}".into()),
        }
    }

    fn namespace_routes(self: Arc<Self>) -> Router {
        Router::new().fallback(proxy).with_state(self)
    }

    /// The fleet-wide security record, for the operator: every finding every
    /// app-lb host shipped, unattributed ones included. A namespace reads its
    /// own through `/namespaces/<ns>/plugins/obs/api/security/…` instead.
    fn view_routes(self: Arc<Self>) -> Router {
        Router::new()
            .route("/security/events", axum::routing::get(security_events))
            .route("/security/summary", axum::routing::get(security_summary))
            .with_state(self)
    }
}

async fn security_events(
    axum::extract::State(p): axum::extract::State<Arc<ObsPlugin>>,
    uri: axum::http::Uri,
) -> Response {
    p.proxy
        .operator_get(&with_query("/api/security/events", &uri))
        .await
}

async fn security_summary(
    axum::extract::State(p): axum::extract::State<Arc<ObsPlugin>>,
    uri: axum::http::Uri,
) -> Response {
    p.proxy
        .operator_get(&with_query("/api/security/summary", &uri))
        .await
}

/// The fixed upstream path plus the caller's query string, which app-obs
/// parses as typed parameters and nothing else.
fn with_query(path: &str, uri: &axum::http::Uri) -> String {
    match uri.query() {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    }
}

async fn proxy(
    axum::extract::State(p): axum::extract::State<Arc<ObsPlugin>>,
    req: Request,
) -> Response {
    p.proxy.forward(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::ns_proxy::upstream_path;
    use crate::plugins::{PluginHost, PluginStore};
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    fn secrets_with(token: &str) -> Arc<SecretStore> {
        let dir =
            std::env::temp_dir().join(format!("app-lb-obs-{}-{}", std::process::id(), token.len()));
        let store = Arc::new(SecretStore::new(dir.join("secrets.json"), None));
        store.put(crate::secrets::SecretSpec {
            id: "app-obs".into(),
            namespace: crate::config::DEFAULT_NAMESPACE.into(),
            description: None,
            data: [("api_token".to_string(), token.to_string())].into(),
            updated_at: 0,
        });
        store
    }

    /// An app-obs-shaped server: `/healthz` open, everything else behind the
    /// bearer, echoing the path and query it was asked for.
    async fn fake_obs(token: &str) -> String {
        let expected = format!("Bearer {token}");
        let app = Router::new().fallback(move |req: Request| {
            let expected = expected.clone();
            async move {
                if req.uri().path() == "/healthz" {
                    return "ok".into_response();
                }
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != expected {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let method = req.method().to_string();
                let path = req.uri().path().to_string();
                let query = req.uri().query().unwrap_or("").to_string();
                let body = axum::body::to_bytes(req.into_body(), 1 << 20)
                    .await
                    .unwrap();
                axum::Json(json!({"method": method, "path": path, "query": query,
                    "body": String::from_utf8_lossy(&body)}))
                .into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("app-lb-obs-host-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn dispatch(
        host: &PluginHost,
        ns: &str,
        method: &str,
        uri: &str,
        body: &str,
    ) -> (StatusCode, Value) {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = host.dispatch_namespace("obs", ns, req).await;
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn configured(url: &str) -> Value {
        json!({"url": url, "api_token": {"secret": "app-obs", "key": "api_token"}})
    }

    #[test]
    fn every_host_needs_a_loopback_url() {
        let plugin = ObsPlugin::new(secrets_with("t"));
        for ok in [
            "http://127.0.0.1:9600",
            "http://localhost:9600",
            "http://[::1]:9600",
        ] {
            assert!(
                plugin
                    .validate(&json!({"url": ok, "every_host": true}))
                    .is_ok(),
                "{ok}"
            );
        }
        let e = plugin
            .validate(&json!({"url": "http://10.0.0.5:9600", "every_host": true}))
            .unwrap_err();
        assert!(e.contains("loopback"), "{e}");
        assert!(
            plugin
                .validate(&json!({"url": "http://10.0.0.5:9600"}))
                .is_ok(),
            "fine when homed"
        );
    }

    /// Homed on us5 by default; with `every_host`, us4 serves it too, from
    /// its own app-obs, and nothing is forwarded. Automatic installs stay
    /// us5's.
    #[tokio::test]
    async fn every_host_serves_the_plugin_on_every_member() {
        let url = fake_obs("obs-svc-e").await;
        let dir = TempDir::new("every");
        let us5 = PluginHost::new(
            vec![ObsPlugin::new(secrets_with("obs-svc-e"))],
            PluginStore::new(&dir.0),
        )
        .with_host(Some("us5".into()));
        let us4 = PluginHost::new(
            vec![ObsPlugin::new(secrets_with("obs-svc-e"))],
            PluginStore::new(&dir.0),
        )
        .with_host(Some("us4".into()));
        us5.set("obs", true, Some(configured(&url))).await.unwrap();
        us5.install("obs", "team-a", json!({}), None).await.unwrap();
        us4.reconcile().await;

        // Homed: us4 forwards to us5 and answers nothing itself.
        assert_eq!(us4.home_of("obs").as_deref(), Some("us5"));
        assert!(!us4.is_enabled("obs"));
        let (code, body) = dispatch(&us4, "team-a", "GET", "/api/fleet", "").await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert_eq!(body["code"], "plugin_elsewhere");

        // Every host: us4 answers from its own app-obs, and there is no home
        // to forward to.
        let mut every = configured(&url);
        every["every_host"] = json!(true);
        us5.set("obs", true, Some(every)).await.unwrap();
        us4.reconcile().await;
        assert_eq!(us4.home_of("obs"), None);
        assert!(us4.is_enabled("obs"));
        let (code, body) = dispatch(&us4, "team-a", "GET", "/api/fleet?window=1h", "").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["path"], "/ns/team-a/api/fleet");
        assert!(us5.is_enabled("obs"), "and us5 still does");

        // Automatic installs stay the home host's.
        assert!(us4.auto_install("team-b", None).await.is_empty());
        assert_eq!(us5.auto_install("team-b", None).await, ["obs"]);

        // Switched back off from us4: us4 stops serving it at once.
        us4.set("obs", true, Some(configured(&url))).await.unwrap();
        assert!(!us4.is_enabled("obs"));
        assert_eq!(us4.home_of("obs").as_deref(), Some("us5"));
        us5.reconcile().await;
        assert!(us5.is_enabled("obs"), "the home host keeps it");
    }

    #[test]
    fn a_config_is_checked_before_it_is_stored() {
        assert!(parse_config(&configured("http://127.0.0.1:9600")).is_ok());
        for bad in [
            json!({}),
            json!({"url": "ftp://x"}),
            json!({"url": "http://x", "poll_secs": 1}),
            json!({"url": "http://x", "token": "inline"}),
        ] {
            assert!(parse_config(&bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn paths_cannot_climb_out_of_the_namespace() {
        assert_eq!(
            upstream_path("a", "/api/fleet", false).as_deref(),
            Some("/ns/a/api/fleet")
        );
        assert_eq!(upstream_path("a", "/ui", false).as_deref(), Some("/ns/a/"));
        for bad in [
            "/api/../../api/fleet",
            "/api/%2e%2e/%2E%2E/api/fleet",
            "/api/.%2e/x",
            "/api/./x",
            "/api\\..\\x",
            "/stats",
            "/healthz",
        ] {
            assert_eq!(upstream_path("a", bad, false), None, "forwarded {bad}");
        }
    }

    #[tokio::test]
    async fn the_operator_reads_the_fleet_security_record_with_the_service_token() {
        let url = fake_obs("obs-svc-sec").await;
        let dir = TempDir::new("security");
        let plugin = ObsPlugin::new(secrets_with("obs-svc-sec"));
        let host = Arc::new(PluginHost::new(vec![plugin], PluginStore::new(&dir.0)));
        host.set("obs", true, Some(configured(&url))).await.unwrap();
        let (view, _) = host.routers();
        for (path, upstream) in [
            (
                "/api/plugins/obs/security/events?after=0&severity=high",
                "/api/security/events",
            ),
            ("/api/plugins/obs/security/summary", "/api/security/summary"),
        ] {
            let req = axum::http::Request::builder()
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap();
            // axum's router is always ready, so `call` needs no `poll_ready`.
            let resp = tower_service::Service::call(&mut view.clone(), req)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                body["path"], upstream,
                "the path is the plugin's, not the caller's"
            );
            assert_eq!(body["method"], "GET");
            if path.contains('?') {
                assert_eq!(body["query"], "after=0&severity=high");
            }
        }
    }

    #[tokio::test]
    async fn a_namespace_reads_through_the_service_token_only_once_installed() {
        let url = fake_obs("obs-svc-1").await;
        let dir = TempDir::new("flow");
        let plugin = ObsPlugin::new(secrets_with("obs-svc-1"));
        let host = PluginHost::new(vec![plugin.clone()], PluginStore::new(&dir.0));

        // Disabled on the fleet: neither installable nor readable.
        let e = host
            .install("obs", "team-a", json!({}), None)
            .await
            .unwrap_err();
        assert!(matches!(e, crate::plugins::SetError::Disabled(_)));
        let (code, body) = dispatch(&host, "team-a", "GET", "/api/fleet", "").await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert_eq!(body["code"], "plugin_disabled");

        host.set("obs", true, Some(configured(&url))).await.unwrap();
        let (code, body) = dispatch(&host, "team-a", "GET", "/api/fleet", "").await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert_eq!(body["code"], "plugin_not_installed");

        let view = host
            .install("obs", "team-a", json!({}), Some("token:abc".into()))
            .await
            .unwrap();
        assert!(view.installed);
        assert_eq!(view.installed_by.as_deref(), Some("token:abc"));
        assert!(
            host.install("obs", "team-a", json!({"x": 1}), None)
                .await
                .is_err()
        );

        let (code, body) = dispatch(
            &host,
            "team-a",
            "GET",
            "/api/deployments/web/logs?level=error",
            "",
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["path"], "/ns/team-a/api/deployments/web/logs");
        assert_eq!(body["query"], "level=error");

        let (code, body) = dispatch(
            &host,
            "team-a",
            "POST",
            "/api/alerts",
            r#"{"deployment":"web"}"#,
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["method"], "POST");
        assert_eq!(body["path"], "/ns/team-a/api/alerts");
        assert_eq!(body["body"], r#"{"deployment":"web"}"#);

        // Another namespace has not installed it.
        let (code, _) = dispatch(&host, "team-b", "GET", "/api/fleet", "").await;
        assert_eq!(code, StatusCode::CONFLICT);

        let installs = host.installs("obs").unwrap();
        assert!(installs.enabled);
        assert_eq!(installs.namespaces, vec!["team-a".to_string()]);

        // Disabling pauses installs without forgetting them.
        host.set("obs", false, None).await.unwrap();
        assert_eq!(
            host.installs("obs").unwrap().namespaces,
            vec!["team-a".to_string()]
        );
        host.set("obs", true, None).await.unwrap();

        host.uninstall("obs", "team-a").await.unwrap();
        let (code, _) = dispatch(&host, "team-a", "GET", "/api/fleet", "").await;
        assert_eq!(code, StatusCode::CONFLICT);
        plugin.apply(None).await.unwrap();
    }

    /// With `auto_install` (the default), every namespace gets the plugin
    /// unless it declined it; an explicit install undoes the opt-out.
    #[tokio::test]
    async fn auto_install_reaches_every_namespace_except_one_that_declined() {
        let url = fake_obs("obs-auto").await;
        let dir = TempDir::new("auto");
        let plugin = ObsPlugin::new(secrets_with("obs-auto"));
        let host = PluginHost::new(vec![plugin.clone()], PluginStore::new(&dir.0));

        // Disabled: nothing is installed automatically.
        assert!(host.auto_install("team-a", None).await.is_empty());

        host.set("obs", true, Some(configured(&url))).await.unwrap();
        assert_eq!(
            host.auto_install("team-a", Some("auto".into())).await,
            vec!["obs"]
        );
        assert!(host.is_installed("obs", "team-a"));
        assert!(
            host.auto_install("team-a", None).await.is_empty(),
            "idempotent"
        );

        host.uninstall("obs", "team-a").await.unwrap();
        assert!(
            host.auto_install("team-a", None).await.is_empty(),
            "an opt-out sticks"
        );
        assert!(!host.is_installed("obs", "team-a"));
        // Disabling and re-enabling keeps the opt-out too.
        host.set("obs", false, None).await.unwrap();
        host.set("obs", true, None).await.unwrap();
        assert!(host.auto_install("team-a", None).await.is_empty());
        host.install("obs", "team-a", json!({}), None)
            .await
            .unwrap();
        host.uninstall("obs", "team-a").await.unwrap();
        host.install("obs", "team-a", json!({}), None)
            .await
            .unwrap();
        assert!(
            host.store().get("obs").unwrap().declined.is_empty(),
            "installing clears it"
        );

        // Opted out at the fleet level.
        let mut off = configured(&url);
        off["auto_install"] = json!(false);
        host.set("obs", true, Some(off)).await.unwrap();
        assert!(host.auto_install("team-b", None).await.is_empty());
        plugin.apply(None).await.unwrap();
    }

    #[tokio::test]
    async fn a_wrong_stored_token_is_a_bad_gateway_not_the_callers_401() {
        let url = fake_obs("obs-right").await;
        let dir = TempDir::new("wrong");
        let plugin = ObsPlugin::new(secrets_with("obs-wrong-token"));
        let host = PluginHost::new(vec![plugin.clone()], PluginStore::new(&dir.0));
        host.set("obs", true, Some(configured(&url))).await.unwrap();
        host.install("obs", "a", json!({}), None).await.unwrap();
        let (code, _) = dispatch(&host, "a", "GET", "/api/fleet", "").await;
        assert_eq!(code, StatusCode::BAD_GATEWAY);
        plugin.apply(None).await.unwrap();
    }
}
