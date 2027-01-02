//! Bounded, optional tracing. Only W3C context crosses durable/transport boundaries;
//! customer payloads and existing diagnostic logs never enter the exporter.
use opentelemetry::{
    Context, KeyValue, global,
    propagation::{Extractor, TextMapPropagator},
    trace::{FutureExt, SpanKind, Status, TraceContextExt, Tracer},
};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{
    Resource,
    propagation::TraceContextPropagator,
    trace::{BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracerProvider},
};
use std::{collections::HashMap, future::Future, time::Duration};
use tracing::Instrument as _;

pub async fn init() -> anyhow::Result<Option<SdkTracerProvider>> {
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        .ok()
        .or_else(|| {
            std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .ok()
                .map(|base| format!("{}/v1/traces", base.trim_end_matches('/')))
        });
    let Some(endpoint) = endpoint else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || {
        let pem = |name: &str| -> anyhow::Result<Option<Vec<u8>>> {
            if let Ok(value) = std::env::var(format!("{name}_PEM")) {
                return Ok(Some(value.into_bytes()));
            }
            Ok(std::env::var(name).ok().map(std::fs::read).transpose()?)
        };
        let ca = pem("OTEL_EXPORTER_OTLP_CERTIFICATE")?;
        let cert = pem("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE")?;
        let key = pem("OTEL_EXPORTER_OTLP_CLIENT_KEY")?;
        anyhow::ensure!(
            cert.is_some() == key.is_some(),
            "OTLP client certificate and key must be supplied together"
        );
        anyhow::ensure!(
            !(ca.is_some() || cert.is_some()) || endpoint.starts_with("https://"),
            "OTLP credentials require HTTPS"
        );
        let ratio: f64 = std::env::var("OTEL_TRACES_SAMPLER_ARG")
            .unwrap_or_else(|_| "0.1".into())
            .parse()?;
        anyhow::ensure!(
            ratio.is_finite() && (0.0..=1.0).contains(&ratio),
            "invalid OTLP sampling ratio"
        );
        let mut client = reqwest::blocking::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3));
        if let Some(ca) = ca {
            client = client.add_root_certificate(reqwest::Certificate::from_pem(&ca)?);
        }
        if let (Some(mut cert), Some(key)) = (cert, key) {
            cert.push(b'\n');
            cert.extend(key);
            client = client.identity(reqwest::Identity::from_pem(&cert)?);
        }
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_http_client(client.build()?)
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_secs(3))
            .build()?;
        let processor = BatchSpanProcessor::builder(exporter)
            .with_batch_config(
                BatchConfigBuilder::default()
                    .with_max_queue_size(2048)
                    .with_max_export_batch_size(256)
                    .build(),
            )
            .build();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            // Do not let an untrusted sampled header override the local budget.
            .with_sampler(Sampler::TraceIdRatioBased(ratio))
            .with_resource(
                Resource::builder()
                    .with_service_name("ci")
                    .with_attributes([KeyValue::new(
                        "service.version",
                        env!("CARGO_PKG_VERSION"),
                    )])
                    .build(),
            )
            .build();
        global::set_tracer_provider(provider.clone());
        Ok(Some(provider))
    })
    .await?
}

/// A validated carrier, deliberately excluding baggage. Tracestate is bounded
/// before SDK parsing and never used as a span attribute or business identifier.
pub fn extract(carrier: &impl Extractor) -> Context {
    let mut headers = HashMap::new();
    if let Some(value) = carrier.get("traceparent").filter(|v| v.len() <= 256) {
        headers.insert("traceparent".into(), value.to_owned());
    }
    if let Some(value) = carrier.get("tracestate").filter(|v| v.len() <= 512) {
        headers.insert("tracestate".into(), value.to_owned());
    }
    TraceContextPropagator::new().extract_with_context(&Context::new(), &headers)
}

pub fn carrier(context: &Context) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    TraceContextPropagator::new().inject_context(context, &mut headers);
    headers.retain(|_, value| !value.is_empty());
    headers
}

pub fn current_carrier() -> serde_json::Value {
    serde_json::to_value(carrier(&Context::current())).unwrap_or_default()
}

pub(crate) fn from_json(value: serde_json::Value) -> Context {
    let headers: HashMap<String, String> = serde_json::from_value(value).unwrap_or_default();
    extract(&headers)
}

/// The database, not a redelivered broker envelope, is the context authority.
pub async fn run_context(store: &crate::store::Store, run: &str) -> Context {
    let value: Result<serde_json::Value, _> =
        sqlx::query_scalar("SELECT trace_context FROM ci_run WHERE id=$1")
            .bind(run)
            .fetch_one(store.pool())
            .await;
    from_json(value.unwrap_or_default())
}

pub async fn job_context(store: &crate::store::Store, job: &str) -> Context {
    let value: Result<serde_json::Value, _> = sqlx::query_scalar(
        "SELECT CASE WHEN j.trace_context='{}'::jsonb THEN r.trace_context ELSE j.trace_context END FROM ci_job j JOIN ci_run r ON r.id=j.run_id WHERE j.id=$1",
    ).bind(job).fetch_one(store.pool()).await;
    from_json(value.unwrap_or_default())
}

pub struct Span {
    pub context: Context,
    name: &'static str,
}

impl Span {
    pub fn new(name: &'static str, kind: SpanKind, parent: &Context) -> Self {
        let span = global::tracer("ci")
            .span_builder(name)
            .with_kind(kind)
            .start_with_context(&global::tracer("ci"), parent);
        Self {
            context: parent.with_span(span),
            name,
        }
    }

    pub fn attribute(&self, key: &'static str, value: impl Into<opentelemetry::Value>) {
        self.context.span().set_attribute(KeyValue::new(key, value));
    }

    pub fn failed(&self) {
        self.context
            .span()
            .set_status(Status::error("operation failed"));
    }

    pub fn logging_span(&self) -> tracing::Span {
        let span = self.context.span();
        tracing::info_span!("ci.operation", operation = self.name,
            trace_id = %span.span_context().trace_id(), span_id = %span.span_context().span_id())
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        let span = self.context.span();
        tracing::info!(trace_id = %span.span_context().trace_id(),
            span_id = %span.span_context().span_id(), operation = self.name, "CI trace span ended");
        span.end();
    }
}

pub async fn operation<T, E>(
    name: &'static str,
    kind: SpanKind,
    parent: Context,
    future: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let span = Span::new(name, kind, &parent);
    let result = future
        .with_context(span.context.clone())
        .instrument(span.logging_span())
        .await;
    if result.is_err() {
        span.failed();
    }
    result
}

pub async fn request(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    struct Headers<'a>(&'a axum::http::HeaderMap);
    impl Extractor for Headers<'_> {
        fn get(&self, key: &str) -> Option<&str> {
            self.0.get(key)?.to_str().ok()
        }
        fn keys(&self) -> Vec<&str> {
            vec!["traceparent", "tracestate"]
        }
    }
    let parent = extract(&Headers(req.headers()));
    let span = Span::new("ci.http.request", SpanKind::Server, &parent);
    // Matched templates only; never export URI/query, credentials or bodies.
    if let Some(route) = req.extensions().get::<axum::extract::MatchedPath>() {
        span.attribute("http.route", route.as_str().to_owned());
    }
    let response = next
        .run(req)
        .with_context(span.context.clone())
        .instrument(span.logging_span())
        .await;
    span.attribute(
        "http.response.status_code",
        i64::from(response.status().as_u16()),
    );
    if response.status().is_server_error() {
        span.failed();
    }
    response
}

/// The pinned SDK exposes per-request headers on send_stream (both TCP/UDS).
/// Keep its authentication and status handling; do not open a second transport.
pub async fn daemon_request<T: serde::de::DeserializeOwned>(
    client: &heyo_sdk::HeyoClient,
    method: reqwest::Method,
    path: &str,
    body: Option<&(impl serde::Serialize + ?Sized)>,
) -> Result<T, heyo_sdk::HeyoError> {
    let error = |message: &str| heyo_sdk::HeyoError::Api {
        status: 0,
        message: message.into(),
        body: None,
    };
    let bytes = body
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|_| error("invalid request JSON"))?
        .unwrap_or_default();
    let stream = Box::pin(futures::stream::once(async move { Ok(bytes.into()) }));
    let response = client
        .send_stream(
            method,
            path,
            "application/json",
            carrier(&Context::current()).into_iter().collect(),
            stream,
            Duration::from_secs(30),
        )
        .await?;
    let bytes = response
        .bytes()
        .await
        .map_err(|_| error("network error reading daemon response body"))?;
    serde_json::from_slice(if bytes.is_empty() { b"null" } else { &bytes })
        .map_err(|_| error("invalid JSON response"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use opentelemetry_sdk::{
        error::OTelSdkResult,
        trace::{SpanData, SpanExporter},
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug, Default)]
    pub(crate) struct Exported(pub Arc<Mutex<Vec<SpanData>>>);
    impl SpanExporter for Exported {
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            self.0.lock().unwrap().extend(batch);
            Ok(())
        }
    }

    pub(crate) async fn capture() -> (
        tokio::sync::MutexGuard<'static, ()>,
        Exported,
        SdkTracerProvider,
    ) {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let guard = LOCK.lock().await;
        let exported = Exported::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exported.clone())
            .build();
        global::set_tracer_provider(provider.clone());
        (guard, exported, provider)
    }

    pub(crate) fn parent(trace: &str) -> Context {
        from_json(
            serde_json::json!({"traceparent": format!("00-{trace}-1122334455667788-01"),
            "tracestate": "heyo=stage", "baggage": "token=secret-baggage"}),
        )
    }

    #[test]
    fn malformed_and_oversized_context_is_not_propagated() {
        for value in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({"traceparent": "invalid"}),
            serde_json::json!({"traceparent": "x".repeat(257)}),
            serde_json::json!({"traceparent": "00-00000000000000000000000000000000-1122334455667788-01"}),
        ] {
            assert!(carrier(&from_json(value)).is_empty());
        }
        let context = parent("1234567890abcdef1234567890abcdef");
        let headers = carrier(&context);
        assert_eq!(headers.len(), 2);
        assert_eq!(headers["tracestate"], "heyo=stage");
        let oversized = from_json(
            serde_json::json!({"traceparent": headers["traceparent"], "tracestate": "x".repeat(513)}),
        );
        let bounded = carrier(&oversized);
        assert_eq!(bounded["traceparent"], headers["traceparent"]);
        assert!(!bounded.contains_key("tracestate"));
    }

    #[tokio::test]
    async fn http_and_pinned_sdk_exec_propagate_context_without_exporting_payloads() {
        use axum::{
            Json, Router,
            http::{HeaderMap, Request, StatusCode},
            routing::{get, post},
        };
        use tower::ServiceExt as _;
        let (_guard, exported, provider) = capture().await;
        let received = Arc::new(Mutex::new(Vec::new()));
        let headers = received.clone();
        let daemon = Router::new().route("/sandboxes/{id}/exec-operations", post(move |h: HeaderMap, Json(body): Json<serde_json::Value>| {
            let headers = headers.clone();
            async move {
                assert_eq!(body["command"], "secret-command");
                headers.lock().unwrap().push(h);
                Json(serde_json::json!({"status":"completed", "result":{"output":"secret-stdout", "exit_code":0}}))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, daemon).await.unwrap() });
        let app = Router::new()
            .route(
                "/submit/{id}",
                get(move || {
                    let address = address.clone();
                    async move {
                        tokio::task::yield_now().await;
                        let vm = crate::vm::Vms::new()
                            .open(
                                heyo_sdk::HeyoClientOptions {
                                    base_url: Some(address),
                                    api_key: Some("secret-token".into()),
                                    timeout: None,
                                },
                                "secret-sandbox".into(),
                            )
                            .await
                            .unwrap();
                        let output = vm
                            .exec(
                                "operation",
                                "secret-command",
                                &HashMap::from([("TOKEN".into(), "secret-env".into())]),
                                Duration::from_secs(5),
                            )
                            .await
                            .unwrap();
                        assert_eq!(output.output, "secret-stdout");
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .layer(axum::middleware::from_fn(request));
        let trace = "1234567890abcdef1234567890abcdef";
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/submit/secret-id?token=secret-query")
                    .header("traceparent", format!("00-{trace}-1122334455667788-01"))
                    .header("tracestate", "heyo=stage")
                    .header("baggage", "token=secret-baggage")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let _: Result<(), &str> = operation(
            "ci.test.failure",
            SpanKind::Internal,
            parent(trace),
            async { Err("secret-error https://secret-url/") },
        )
        .await;
        provider.force_flush().unwrap();
        let spans = exported.0.lock().unwrap();
        let http = spans.iter().find(|s| s.name == "ci.http.request").unwrap();
        let exec = spans.iter().find(|s| s.name == "ci.vm.exec").unwrap();
        assert_eq!(http.span_context.trace_id().to_string(), trace);
        assert_eq!(http.parent_span_id.to_string(), "1122334455667788");
        assert_eq!(exec.parent_span_id, http.span_context.span_id());
        assert_eq!(exec.span_kind, SpanKind::Client);
        let received = received.lock().unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0]["authorization"], "Bearer secret-token");
        assert_eq!(
            received[0]["traceparent"],
            format!("00-{trace}-{}-01", exec.span_context.span_id())
        );
        assert_eq!(received[0]["tracestate"], "heyo=stage");
        assert!(!received[0].contains_key("baggage"));
        let failure = spans.iter().find(|s| s.name == "ci.test.failure").unwrap();
        assert!(matches!(failure.status, Status::Error { .. }));
        assert!(!format!("{spans:?}").contains("secret-"));
        drop(spans);
        server.abort();
        provider.shutdown().unwrap();
    }
}
