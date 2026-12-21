//! A Heyo bearer on the release API, vouched for by the Heyo auth service.
//!
//! The release console in app-lb's admin dashboard forwards the signed-in
//! person's Heyo token to CI. app-lb's route gate in front of CI cannot verify
//! that token: Heyo access tokens are HMAC-signed with the key that also mints
//! them, so a gate that checked them locally would hold the power to forge any
//! identity. Instead CI does what app-lb's own admin listener does — it asks
//! `GET <auth>/api/auth/scopes` who the bearer is and what it may reach — and
//! admits only `fleet:admin`, the platform-administrator scope.
//!
//! The person then goes through the same `CI_ADMIN_EMAILS` role check as a
//! Google sign-in, under the subject `heyo:<userId>`, so the actor recorded on a
//! promotion is the real person, and the operator's admin list stays the one
//! authority over who may release.
//!
//! Answers are cached by the SHA-256 of the bearer: a hit for at most a minute
//! (never past the token's own expiry), a refusal for five seconds, so a page
//! that polls costs one upstream call a minute and a bad token cannot turn CI
//! into an amplifier against the auth service.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::identity::Identity;

const HIT_TTL: Duration = Duration::from_secs(60);
const MISS_TTL: Duration = Duration::from_secs(5);
const MAX_ENTRIES: usize = 1024;

/// app-lb's own tokens. Never sent to the auth service: they mean nothing
/// there, and forwarding them would hand a local credential to a third party.
pub const APP_LB_TOKEN_PREFIX: &str = "applb_";

/// Normalise `CI_HEYO_AUTH_URL` to a bare origin. `https://` only — the bearer
/// is sent there — except a loopback `http://` for a service on this host.
pub fn origin(raw: &str) -> Result<String, &'static str> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| "not a URL")?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
        return Err("must be https:// (or http:// on loopback): the bearer is sent there");
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err("must be an origin without credentials, path or query");
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Who a bearer turned out to be.
#[derive(Debug, Clone)]
pub struct Verified {
    pub identity: Identity,
    /// `fleet:admin` was granted: a platform administrator.
    pub fleet_admin: bool,
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    success: bool,
    data: Option<Scopes>,
}

#[derive(Deserialize)]
struct Scopes {
    subject: Subject,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(rename = "expiresIn", default)]
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct Subject {
    #[serde(rename = "userId")]
    user_id: String,
    #[serde(default)]
    email: Option<String>,
}

pub struct HeyoAuth {
    base_url: String,
    http: reqwest::Client,
    cache: Mutex<HashMap<[u8; 32], (Option<Arc<Verified>>, Instant)>>,
}

impl HeyoAuth {
    pub fn new(base_url: String) -> Self {
        Self {
            base_url,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest client"),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The person behind `bearer`, or `None` when the auth service does not
    /// vouch for it (or cannot be reached: an outage refuses, never admits).
    pub async fn resolve(&self, bearer: &str) -> Option<Arc<Verified>> {
        if bearer.starts_with(APP_LB_TOKEN_PREFIX) {
            return None;
        }
        let key: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
        let now = Instant::now();
        if let Some((answer, until)) = self.lock().get(&key).cloned() {
            if until > now {
                return answer;
            }
        }
        let (answer, ttl) = match self.fetch(bearer).await {
            Some((verified, ttl)) => (Some(Arc::new(verified)), ttl),
            None => (None, MISS_TTL),
        };
        let mut cache = self.lock();
        if cache.len() >= MAX_ENTRIES {
            cache.retain(|_, (_, until)| *until > now);
        }
        cache.insert(key, (answer.clone(), now + ttl));
        answer
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], (Option<Arc<Verified>>, Instant)>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn fetch(&self, bearer: &str) -> Option<(Verified, Duration)> {
        let url = format!("{}/api/auth/scopes", self.base_url);
        let response = match self.http.get(&url).bearer_auth(bearer).send().await {
            Ok(r) => r,
            Err(error) => {
                tracing::warn!(%url, %error, "Heyo auth unreachable; refusing the bearer");
                return None;
            }
        };
        if !response.status().is_success() {
            tracing::debug!(status = %response.status(), "Heyo auth refused the bearer");
            return None;
        }
        let envelope: Envelope = match response.json().await {
            Ok(e) => e,
            Err(error) => {
                tracing::warn!(%error, "Heyo auth returned an unparseable scopes response");
                return None;
            }
        };
        let data = envelope.data.filter(|_| envelope.success)?;
        // An identity needs both halves; see `Identity::from_headers`.
        let email = data
            .subject
            .email
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty())?;
        let user_id = data.subject.user_id.trim().to_string();
        if user_id.is_empty() {
            return None;
        }
        let fleet_admin = data.scopes.iter().any(|s| s == "fleet:admin");
        let ttl = data
            .expires_in
            .map(Duration::from_secs)
            .map_or(HIT_TTL, |e| e.min(HIT_TTL));
        Some((
            Verified {
                identity: Identity {
                    subject: format!("heyo:{user_id}"),
                    email,
                    name: None,
                },
                fleet_admin,
            },
            ttl,
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::{Json, Router, http::HeaderMap, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn the_auth_url_must_be_a_secure_origin() {
        assert_eq!(
            origin("https://auth.heyo.computer/").unwrap(),
            "https://auth.heyo.computer"
        );
        assert_eq!(
            origin("http://127.0.0.1:3001").unwrap(),
            "http://127.0.0.1:3001"
        );
        for bad in [
            "http://auth.heyo.computer",
            "https://auth.heyo.computer/api",
            "https://user:pw@auth.heyo.computer",
            "https://auth.heyo.computer/?x=1",
            "auth.heyo.computer",
        ] {
            assert!(origin(bad).is_err(), "{bad}");
        }
    }

    /// A stand-in auth service: `admin-token` is a platform admin,
    /// `other-admin` a platform admin CI's admin list does not name,
    /// `user-token` a customer, `no-email` lacks an address; anything else 401.
    pub(crate) async fn auth_service() -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let app = Router::new().route(
            "/api/auth/scopes",
            get(move |headers: HeaderMap| {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let bearer = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let body = match bearer.as_str() {
                        "Bearer admin-token" => serde_json::json!({"success":true,"data":{
                            "subject":{"userId":"u-1","email":"ops@heyo.computer"},
                            "scopes":["fleet:admin"],"expiresIn":3600}}),
                        "Bearer other-admin" => serde_json::json!({"success":true,"data":{
                            "subject":{"userId":"u-4","email":"someone@heyo.computer"},
                            "scopes":["fleet:admin"],"expiresIn":3600}}),
                        "Bearer user-token" => serde_json::json!({"success":true,"data":{
                            "subject":{"userId":"u-2","email":"customer@example.com"},
                            "scopes":["namespace:acme:admin"],"expiresIn":3600}}),
                        "Bearer no-email" => serde_json::json!({"success":true,"data":{
                            "subject":{"userId":"u-3"},"scopes":["fleet:admin"]}}),
                        _ => {
                            return (
                                axum::http::StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({"success":false})),
                            );
                        }
                    };
                    (axum::http::StatusCode::OK, Json(body))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), calls)
    }

    #[tokio::test]
    async fn a_platform_admin_bearer_resolves_to_a_heyo_identity() {
        let (url, _) = auth_service().await;
        let auth = HeyoAuth::new(url);
        let who = auth.resolve("admin-token").await.expect("vouched for");
        assert!(who.fleet_admin);
        assert_eq!(who.identity.subject, "heyo:u-1");
        assert_eq!(who.identity.email, "ops@heyo.computer");
        let customer = auth.resolve("user-token").await.expect("vouched for");
        assert!(
            !customer.fleet_admin,
            "a namespace grant is not platform admin"
        );
    }

    #[tokio::test]
    async fn refused_unknown_and_addressless_bearers_resolve_to_nobody() {
        let (url, _) = auth_service().await;
        let auth = HeyoAuth::new(url);
        assert!(auth.resolve("forged").await.is_none());
        assert!(auth.resolve("no-email").await.is_none());
    }

    #[tokio::test]
    async fn app_lb_tokens_are_never_sent_to_the_auth_service() {
        let (url, calls) = auth_service().await;
        let auth = HeyoAuth::new(url);
        assert!(auth.resolve("applb_secret").await.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn answers_are_cached_so_polling_costs_one_call() {
        let (url, calls) = auth_service().await;
        let auth = HeyoAuth::new(url);
        for _ in 0..3 {
            assert!(auth.resolve("admin-token").await.is_some());
            assert!(auth.resolve("forged").await.is_none());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_unreachable_auth_service_refuses() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        assert!(HeyoAuth::new(url).resolve("admin-token").await.is_none());
    }
}
