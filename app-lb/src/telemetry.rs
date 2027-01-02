//! Optional, bounded tracing independent of the existing logging subscriber.
//! Context is correlation only: never routing, namespace or authorization authority.
use opentelemetry::{global, propagation::{Extractor, Injector, TextMapPropagator}, trace::{SpanKind, Status, TraceContextExt, Tracer}, Context, KeyValue};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{propagation::TraceContextPropagator, trace::{BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracerProvider}, Resource};
use std::time::{Duration, Instant};

/// Called from the synchronous entry point, after TLS setup. Neither entry
/// point enables daemonization. Shutdown happens after Pingora drains requests.
pub fn init() -> Option<SdkTracerProvider> {
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").ok().or_else(|| {
        std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok()
            .map(|base| format!("{}/v1/traces", base.trim_end_matches('/')))
    })?;
    match configure(endpoint) {
        Ok(provider) => {
            global::set_tracer_provider(provider.clone());
            Some(provider)
        }
        Err(_) => {
            // Exporter errors can contain endpoints or certificate details.
            tracing::warn!("OTLP tracing configuration invalid; tracing disabled");
            None
        }
    }
}

fn configure(endpoint: String) -> Result<SdkTracerProvider, Box<dyn std::error::Error>> {
    let pem = |name: &str| -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
        if let Ok(value) = std::env::var(format!("{name}_PEM")) {
            return Ok(Some(value.into_bytes()));
        }
        Ok(std::env::var(name).ok().map(std::fs::read).transpose()?)
    };
    let ca = pem("OTEL_EXPORTER_OTLP_CERTIFICATE")?;
    let cert = pem("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE")?;
    let key = pem("OTEL_EXPORTER_OTLP_CLIENT_KEY")?;
    let url = url::Url::parse(&endpoint)?;
    if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty()
        || url.password().is_some() || url.query().is_some() || url.fragment().is_some()
        || cert.is_some() != key.is_some()
        || ((ca.is_some() || cert.is_some()) && url.scheme() != "https") {
        return Err("invalid OTLP transport settings".into());
    }
    let ratio: f64 = std::env::var("OTEL_TRACES_SAMPLER_ARG")
        .unwrap_or_else(|_| "0.1".into()).parse()?;
    if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
        return Err("invalid sampling ratio".into());
    }
    let mut client = reqwest::blocking::Client::builder().use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(3));
    if let Some(ca) = ca { client = client.add_root_certificate(reqwest::Certificate::from_pem(&ca)?); }
    if let (Some(mut cert), Some(key)) = (cert, key) {
        cert.push(b'\n');
        cert.extend(key);
        client = client.identity(reqwest::Identity::from_pem(&cert)?);
    }
    let exporter = opentelemetry_otlp::SpanExporter::builder().with_http()
        .with_http_client(client.build()?).with_endpoint(endpoint)
        .with_timeout(Duration::from_secs(3)).build()?;
    let processor = BatchSpanProcessor::builder(exporter).with_batch_config(
        BatchConfigBuilder::default().with_max_queue_size(2048)
            .with_max_export_batch_size(256).build(),
    ).build();
    Ok(SdkTracerProvider::builder().with_span_processor(processor)
        .with_sampler(Sampler::TraceIdRatioBased(ratio))
        .with_resource(Resource::builder().with_service_name("app-lb").with_attributes([
            KeyValue::new("service.version", option_env!("HEYO_BUILD_GIT_SHA").unwrap_or("development")),
            KeyValue::new("deployment.environment.name", std::env::var("APP_LB_ENVIRONMENT").unwrap_or_else(|_| "development".into())),
            KeyValue::new("service.instance.id", format!("{}:{}", std::env::var("HOSTNAME").unwrap_or_else(|_| "app-lb".into()), std::process::id())),
        ]).build()).build())
}

pub fn shutdown(provider: Option<SdkTracerProvider>) {
    if let Some(provider) = provider {
        if provider.shutdown().is_err() { tracing::warn!("OTLP shutdown did not complete"); }
    }
}

struct Headers<'a>(&'a http::HeaderMap);
impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        let limit = match key { "traceparent" => 128, "tracestate" => 512, _ => return None };
        self.0.get(key)?.to_str().ok().filter(|value| value.len() <= limit)
    }
    fn keys(&self) -> Vec<&str> { vec!["traceparent", "tracestate"] }
}
pub fn extract(headers: &http::HeaderMap) -> Context {
    TraceContextPropagator::new().extract_with_context(&Context::new(), &Headers(headers))
}
pub fn inject(context: &Context) -> http::HeaderMap {
    struct Carrier(http::HeaderMap);
    impl Injector for Carrier {
        fn set(&mut self, key: &str, value: String) {
            // An absent/invalid vendor state becomes an empty SDK value;
            // W3C tracestate requires a list member, so omit that header.
            if value.is_empty() { return; }
            if let (Ok(key), Ok(value)) = (http::HeaderName::from_bytes(key.as_bytes()), value.parse()) {
                self.0.insert(key, value);
            }
        }
    }
    let mut carrier = Carrier(http::HeaderMap::new());
    TraceContextPropagator::new().inject_context(context, &mut carrier);
    carrier.0
}

/// An explicit owner, never a thread-local guard held across await. Dropping a
/// cancelled request ends its spans even if Pingora cannot call logging.
pub struct Span {
    pub context: Context,
    started: Instant,
    ended: bool,
    server: bool,
}
impl Span {
    pub fn new(name: &'static str, kind: SpanKind, parent: &Context) -> Self {
        let server = kind == SpanKind::Server;
        let tracer = global::tracer("app-lb");
        let span = tracer.span_builder(name).with_kind(kind).start_with_context(&tracer, parent);
        Self { context: parent.with_span(span), started: Instant::now(), ended: false, server }
    }
    pub fn server(headers: &http::HeaderMap) -> Self {
        Self::new("proxy request", SpanKind::Server, &extract(headers))
    }
    pub fn finish(&mut self, status: Option<u16>, error: Option<&'static str>) {
        if self.ended { return; }
        self.ended = true;
        let span = self.context.span();
        if let Some(status) = status { span.set_attribute(KeyValue::new("http.response.status_code", i64::from(status))); }
        let error = error.or_else(|| status.filter(|s| *s >= 500).map(|_| "server error"));
        if let Some(error) = error { span.set_status(Status::error(error)); }
        if self.server {
            tracing::info!(trace_id = %span.span_context().trace_id(), span_id = %span.span_context().span_id(),
                status, error, duration_ms = self.started.elapsed().as_millis() as u64, "Proxy request completed");
        }
        span.end();
    }
}
impl Drop for Span {
    fn drop(&mut self) { self.finish(None, Some("cancelled")); }
}

#[derive(Default)]
pub struct RequestTrace {
    pub server: Option<Span>,
    pub attempt: Option<Span>,
}
impl RequestTrace {
    pub fn start_attempt(&mut self) {
        if let Some(mut previous) = self.attempt.take() { previous.finish(None, Some("retry")); }
        if let Some(server) = &self.server {
            self.attempt = Some(Span::new("upstream attempt", SpanKind::Client, &server.context));
        }
    }
    pub fn finish(&mut self, status: Option<u16>, error: Option<&'static str>) {
        if let Some(mut attempt) = self.attempt.take() { attempt.finish(status, error); }
        if let Some(mut server) = self.server.take() { server.finish(status, error); }
    }
}
impl Drop for RequestTrace {
    fn drop(&mut self) { self.finish(None, Some("cancelled")); }
}

/// Keep streaming responses open in the trace until EOF, error or downstream
/// cancellation. Delegate frames and size hints unchanged, including trailers.
pub fn response_body(response: axum::response::Response, mut trace: RequestTrace) -> axum::response::Response {
    use http_body::Body as _;
    let (parts, body) = response.into_parts();
    let status = parts.status.as_u16();
    if body.is_end_stream() { trace.finish(Some(status), None); }
    http::Response::from_parts(parts, axum::body::Body::new(TracedBody { body, trace, status }))
}

struct TracedBody {
    body: axum::body::Body,
    trace: RequestTrace,
    status: u16,
}
impl http_body::Body for TracedBody {
    type Data = bytes::Bytes;
    type Error = axum::Error;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>)
        -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let result = std::pin::Pin::new(&mut self.body).poll_frame(cx);
        let status = self.status;
        match &result {
            std::task::Poll::Ready(Some(Err(_))) => self.trace.finish(Some(status), Some("body error")),
            std::task::Poll::Ready(None) => self.trace.finish(Some(status), None),
            std::task::Poll::Ready(Some(Ok(_))) if self.body.is_end_stream() => self.trace.finish(Some(status), None),
            _ => {}
        }
        result
    }
    fn is_end_stream(&self) -> bool { self.body.is_end_stream() }
    fn size_hint(&self) -> http_body::SizeHint { self.body.size_hint() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_sdk::{error::OTelSdkResult, trace::{SpanData, SpanExporter}};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug, Default)]
    struct Exported(Arc<Mutex<Vec<SpanData>>>);
    impl SpanExporter for Exported {
        async fn export(&self, spans: Vec<SpanData>) -> OTelSdkResult {
            self.0.lock().unwrap().extend(spans);
            Ok(())
        }
    }

    fn headers() -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        h.insert("traceparent", "00-1234567890abcdef1234567890abcdef-1122334455667788-01".parse().unwrap());
        h.insert("tracestate", "heyo=test".parse().unwrap());
        h.insert("baggage", "secret=never-export-this".parse().unwrap());
        h.insert("authorization", "Bearer never-export-this".parse().unwrap());
        h
    }

    #[test]
    fn w3c_validation_and_no_baggage() {
        let mut h = headers();
        let output = inject(&extract(&h));
        assert_eq!(output["traceparent"], h["traceparent"]);
        assert_eq!(output["tracestate"], "heyo=test");
        assert_eq!(output.len(), 2);
        h.insert("tracestate", format!("a={}", "x".repeat(511)).parse().unwrap());
        let bounded = inject(&extract(&h));
        assert_eq!(bounded["traceparent"], h["traceparent"]);
        assert!(!bounded.contains_key("tracestate"));
        for invalid in ["garbage", "00-00000000000000000000000000000000-1122334455667788-01", "00-1234567890abcdef1234567890abcdef-0000000000000000-01"] {
            h.insert("traceparent", invalid.parse().unwrap());
            assert!(!extract(&h).span().span_context().is_valid());
        }
    }

    #[test]
    fn lifecycle_and_plugin_propagation() {
        // Isolate the process-global provider from parallel proxy/RPC tests.
        const CHILD: &str = "APP_LB_TELEMETRY_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "telemetry::tests::lifecycle_and_plugin_propagation", "--nocapture"])
                .env(CHILD, "1").output().unwrap();
            assert!(result.status.success(), "{}\n{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
            return;
        }
        let exported = Exported::default();
        let provider = SdkTracerProvider::builder().with_simple_exporter(exported.clone())
            .with_sampler(Sampler::AlwaysOn).build();
        global::set_tracer_provider(provider.clone());
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let mut trace = RequestTrace::default();
            trace.server = Some(Span::server(&headers()));
            let server_id = trace.server.as_ref().unwrap().context.span().span_context().span_id();
            trace.start_attempt();
            let first_id = trace.attempt.as_ref().unwrap().context.span().span_context().span_id();
            trace.start_attempt();
            let second_id = trace.attempt.as_ref().unwrap().context.span().span_context().span_id();
            assert_ne!(first_id, second_id);
            tokio::task::yield_now().await;
            assert!(inject(&trace.attempt.as_ref().unwrap().context)["traceparent"].to_str().unwrap().contains(&second_id.to_string()));
            trace.finish(Some(200), None);
            trace.finish(Some(500), Some("must not overwrite completion"));
            let spans = exported.0.lock().unwrap();
            assert_eq!(spans.len(), 3);
            assert_eq!(spans.iter().filter(|s| s.span_kind == SpanKind::Server).count(), 1);
            assert!(spans.iter().filter(|s| s.span_kind == SpanKind::Client).all(|s| s.parent_span_id == server_id));
            assert!(matches!(spans.iter().find(|s| s.span_context.span_id() == first_id).unwrap().status, Status::Error { .. }));
            assert!(matches!(spans.iter().find(|s| s.span_context.span_id() == server_id).unwrap().status, Status::Unset));
            drop(spans);

            let mut cancelled = RequestTrace::default();
            cancelled.server = Some(Span::server(&headers()));
            cancelled.start_attempt();
            let before = exported.0.lock().unwrap().len();
            let body = axum::body::Body::from_stream(futures::stream::pending::<Result<bytes::Bytes, std::io::Error>>());
            let response = response_body(http::Response::new(body), cancelled);
            assert_eq!(exported.0.lock().unwrap().len(), before, "stream must stay open");
            drop(response);
            assert_eq!(exported.0.lock().unwrap().len(), before + 2, "drop ends both spans");

            let mut success = RequestTrace::default();
            success.server = Some(Span::server(&headers()));
            let response = response_body(http::Response::new(axum::body::Body::from("body")), success);
            use http_body::Body as _;
            assert_eq!(response.body().size_hint().exact(), Some(4));
            assert_eq!(axum::body::to_bytes(response.into_body(), 100).await.unwrap(), "body");

            let mut failed = RequestTrace::default();
            failed.server = Some(Span::server(&headers()));
            let body = axum::body::Body::from_stream(futures::stream::once(async {
                Err::<bytes::Bytes, _>(std::io::Error::other("never-export-this"))
            }));
            assert!(axum::body::to_bytes(response_body(http::Response::new(body), failed).into_body(), 100).await.is_err());

            // Exercise the real plugin builder/send path, not just the carrier.
            let received = Arc::new(Mutex::new(Vec::new()));
            let captured = received.clone();
            let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
                let captured = captured.clone();
                async move {
                    if request.uri().path() != "/healthz" { captured.lock().unwrap().push(request.headers().clone()); }
                    "ok"
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let dir = tempfile::tempdir().unwrap();
            let secrets = Arc::new(crate::secrets::SecretStore::new(dir.path().join("secrets.json"), None));
            let proxy = crate::plugins::ns_proxy::NsProxy::new("test", "test", secrets, false, false);
            proxy.configure(Some(crate::plugins::ns_proxy::Upstream { url, api_token: None, deployment: None }), Duration::from_secs(3600)).await.unwrap();
            let mut request = http::Request::builder().uri("/api/private-id?token=never-export-this")
                .body(axum::body::Body::empty()).unwrap();
            *request.headers_mut() = headers();
            request.extensions_mut().insert(crate::plugins::NamespaceScope("private-namespace".into()));
            let response = proxy.forward(request).await;
            assert_eq!(response.status(), 200);
            assert_eq!(axum::body::to_bytes(response.into_body(), 100).await.unwrap(), "ok");
            let captured = received.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert!(!captured[0].contains_key("baggage"));
            assert!(!captured[0].contains_key("authorization"));
            let sent = extract(&captured[0]);
            assert_eq!(sent.span().span_context().trace_id().to_string(), "1234567890abcdef1234567890abcdef");
            let id = sent.span().span_context().span_id();
            assert!(exported.0.lock().unwrap().iter().any(|s| s.span_kind == SpanKind::Client && s.span_context.span_id() == id));
            drop(captured);
            proxy.configure(None, Duration::ZERO).await.unwrap();
            server.abort();
        });
        provider.force_flush().unwrap();
        let recorded = format!("{:?}", exported.0.lock().unwrap());
        for private in ["never-export-this", "private-id", "private-namespace", "authorization", "http://"] {
            assert!(!recorded.contains(private), "exported {private}");
        }
        provider.shutdown().unwrap();
    }
}
