//! `POST /ingest` — batched log records over HTTP.
//!
//! The wire format is deliberately forgiving about timestamps and about where
//! `deployment` is stated, because the senders are heterogeneous: a Rust
//! shipper, a shell one-liner piping through `curl`, and application code that
//! just wants to emit a line. Being strict here would mostly produce silently
//! unshipped logs.

use super::{Admission, Sink, token_matches};
use crate::store::schema::{LogRecord, Record, SecurityRecord, severity_rank};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone)]
pub struct IngestState {
    sink: Sink,
    token: Option<Arc<String>>,
    scoped: Arc<Vec<DeploymentToken>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentToken {
    token: String,
    namespace: String,
    deployment: String,
}

impl IngestState {
    pub fn new(sink: Sink, config: &crate::config::Config) -> Self {
        let scoped: Vec<DeploymentToken> = std::env::var_os("APP_OBS_DEPLOYMENT_TOKENS_FILE")
            .map(|path| {
                let bytes = std::fs::read(path).expect("cannot read deployment credentials");
                serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("invalid deployment credentials"))
            }).unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        if let Some(api) = config.api_token.as_deref() {
            seen.insert(api);
        }
        if let Some(platform) = config.ingest_token.as_deref() {
            assert!(!platform.trim().is_empty() && seen.insert(platform), "invalid platform ingest credential");
        }
        for key in &scoped {
            assert!(!key.token.trim().is_empty() && seen.insert(&key.token)
                && crate::namespaces::is_valid_namespace(&key.namespace)
                && !crate::namespaces::is_platform_id(&key.deployment)
                && crate::store::partition::check_deployment(&key.deployment).is_ok(),
                "invalid or duplicate deployment credential");
        }
        Self { sink, token: config.ingest_token.clone().map(Arc::new), scoped: Arc::new(scoped) }
    }
}

/// One batch. `deployment`, `backend`, and `host` at the top level apply to
/// every record that doesn't state its own, so the common case — one VM
/// shipping its own lines — doesn't repeat them per record.
#[derive(Debug, Deserialize)]
pub struct Batch {
    #[serde(default)]
    pub deployment: Option<String>,
    /// Which instance produced this — a sandbox id for a VM deployment, a
    /// `host:port` for a static upstream. `sandbox_id` is accepted as an alias,
    /// because a guest naturally knows itself by that name.
    #[serde(default, alias = "sandbox_id")]
    pub backend: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    pub records: Vec<IncomingRecord>,
}

#[derive(Debug, Deserialize)]
pub struct IncomingRecord {
    #[serde(flatten)]
    pub correlation: crate::store::schema::Correlation,
    /// Epoch milliseconds, or RFC 3339. Absent means "now" — a shipper that
    /// doesn't know the time is better than a dropped line.
    #[serde(default)]
    pub ts: Option<serde_json::Value>,
    #[serde(default)]
    pub deployment: Option<String>,
    /// Which instance produced this — a sandbox id for a VM deployment, a
    /// `host:port` for a static upstream. `sandbox_id` is accepted as an alias,
    /// because a guest naturally knows itself by that name.
    #[serde(default, alias = "sandbox_id")]
    pub backend: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    pub message: String,
    /// Arbitrary structured payload, stored as a JSON string.
    #[serde(default)]
    pub fields: Option<serde_json::Value>,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    pub accepted: usize,
    /// Queue was full. The sender may retry, but should not assume it will help.
    pub dropped: usize,
    /// All terminal refusals, including filtered rows for older shippers.
    pub rejected: usize,
    /// Subset of rejected excluded by the fleet namespace install gate.
    pub filtered: usize,
}

pub fn router(state: IngestState) -> Router {
    Router::new()
        .route("/ingest", post(ingest))
        .with_state(state)
}

async fn ingest(
    State(state): State<IngestState>,
    headers: HeaderMap,
    Json(batch): Json<Batch>,
) -> impl IntoResponse {
    let mut receipts = Vec::new();
    let response = admit(&state, headers, batch, &mut receipts);
    // A closed receipt means a write failed or the drain exited. A timeout
    // is ambiguous: never claim success, even if a later sync succeeds.
    let synced = async {
        for receipt in receipts {
            receipt.await?;
        }
        Ok::<_, tokio::sync::oneshot::error::RecvError>(())
    };
    if !matches!(tokio::time::timeout(std::time::Duration::from_secs(10), synced).await, Ok(Ok(()))) {
        return (StatusCode::SERVICE_UNAVAILABLE, "ingest durability not confirmed\n").into_response();
    }
    response
}

fn admit(state: &IngestState, headers: HeaderMap, batch: Batch,
    receipts: &mut Vec<tokio::sync::oneshot::Receiver<()>>) -> axum::response::Response {
    let presented = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let scope = if state.token.as_ref().is_some_and(|t| token_matches(t, presented)) {
        None // trusted fleet shipper, e.g. app-lb
    } else if let Some(key) = state.scoped.iter().find(|key| token_matches(&key.token, presented)) {
        if batch.deployment.as_ref().is_some_and(|id| id != &key.deployment)
            || batch.records.iter().any(|r| r.deployment.as_ref().is_some_and(|id| id != &key.deployment)
                || r.source.as_deref() == Some(SECURITY_SOURCE))
        {
            return (StatusCode::FORBIDDEN, "record outside deployment scope\n").into_response();
        }
        Some(key)
    } else {
        return (StatusCode::UNAUTHORIZED, "invalid ingest token\n").into_response();
    };

    let now = Utc::now().timestamp_millis();
    let mut response = IngestResponse {
        accepted: 0,
        dropped: 0,
        rejected: 0,
        filtered: 0,
    };

    let mut submit = |record| {
        let (ack, receipt) = tokio::sync::oneshot::channel();
        let result = state.sink.submit(record, scope.map(|k| k.namespace.as_str()), Some(ack));
        if matches!(result, Admission::Accepted) { receipts.push(receipt); }
        result
    };
    for mut incoming in batch.records {
        let Some(deployment) = incoming
            .deployment
            .take()
            .or_else(|| batch.deployment.clone())
            .or_else(|| scope.map(|key| key.deployment.clone()))
        else {
            response.rejected += 1;
            continue;
        };

        let ts_millis = parse_ts(incoming.ts.as_ref()).unwrap_or(now);
        if crate::store::partition::check_deployment(&deployment).is_err()
            || chrono::DateTime::from_timestamp_millis(ts_millis).is_none() {
            response.rejected += 1;
            continue;
        }
        let host = if scope.is_none() { incoming.host.take().or_else(|| batch.host.clone()) } else { None };
        incoming.message = super::redact_message(incoming.message);
        if let Some(fields) = &mut incoming.fields {
            super::redact(fields);
        }

        // app-lb's findings go to their own table. The first snapshot of each
        // is also written as a log line below, as it always was, so a
        // deployment's log view still shows who probed it; the later
        // snapshots — the same finding with a higher count — only update the
        // security table, where readers collapse them.
        let security = incoming.source.as_deref() == Some(SECURITY_SOURCE);
        if security {
            let finding = security_record(&incoming, &deployment, ts_millis, now, host.clone());
            let first_snapshot = finding.seq <= 1;
            if !matches!(submit(Record::Security(finding)), Admission::Accepted) {
                response.dropped += 1;
                continue;
            }
            if !first_snapshot {
                response.accepted += 1;
                continue;
            }
        }

        let record = Record::Log(LogRecord {
            level_resolved: true,
            target: None,
            correlation: incoming.correlation.resolve(incoming.fields.as_ref()),
            ts_millis,
            deployment,
            backend: if scope.is_none() { incoming.backend.or_else(|| batch.backend.clone()) } else { None },
            source: incoming.source.unwrap_or_else(|| "stdout".into()),
            level: incoming.level,
            message: incoming.message,
            // Serialised here rather than stored as a nested Arrow type: one
            // application emitting unusual keys must not widen the schema for
            // every other deployment sharing the table.
            fields: incoming.fields.as_ref().map(|f| f.to_string()),
            host,
            namespace: None,
        });

        match submit(record) {
            Admission::Accepted => response.accepted += 1,
            // The finding already has a receipt. A gated or overloaded
            // secondary log copy must not invite a retry of the finding.
            _ if security => response.accepted += 1,
            Admission::Dropped => response.dropped += 1,
            Admission::Filtered => {
                response.filtered += 1;
                response.rejected += 1;
            }
            Admission::Rejected => response.rejected += 1,
        }
    }

    if response.dropped > 0 {
        tracing::warn!(
            dropped = response.dropped,
            "ingest queue full; records dropped rather than blocking the sender",
        );
    }

    let status = if response.dropped > 0 && response.accepted == 0 {
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::ACCEPTED
    };
    (status, Json(response)).into_response()
}

/// The `source` app-lb ships its security findings under.
pub const SECURITY_SOURCE: &str = "security";

/// Read one of app-lb's findings out of a log-shaped record.
///
/// app-lb puts the finding in `fields`: `event_id`, `seq`, `rule`, `severity`,
/// `count`, `first_ts`, `client`, `path`, `technique`, `bot`, and the ECS
/// event flattened beside them. An app-lb from before findings had ids sends
/// no `event_id` and no `seq`; each of its records was a new finding, so it
/// gets an id of its own and `seq` 1.
fn security_record(
    incoming: &IncomingRecord,
    deployment: &str,
    ts_millis: i64,
    now: i64,
    host: Option<String>,
) -> SecurityRecord {
    // The keys that describe the finding rather than the event; what is left
    // is the ECS event, stored as it came.
    const OWN: &[&str] = &[
        "event_id",
        "seq",
        "rule",
        "severity",
        "count",
        "first_ts",
        "client",
        "path",
        "technique",
        "bot",
        "attributed",
    ];
    let empty = serde_json::Map::new();
    let fields = incoming
        .fields
        .as_ref()
        .and_then(|f| f.as_object())
        .unwrap_or(&empty);
    let str_of = |k: &str| fields.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let bot = fields.get("bot").and_then(|b| b.as_object());
    let bot_str = |k: &str| {
        bot.and_then(|b| b.get(k))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };

    let severity = str_of("severity")
        .filter(|s| severity_rank(s).is_some())
        .unwrap_or_else(|| "medium".to_string())
        .to_ascii_lowercase();
    let rule = str_of("rule").unwrap_or_else(|| "unknown".to_string());
    let client = str_of("client");
    let event_id = str_of("event_id").unwrap_or_else(|| {
        legacy_event_id(&[
            host.as_deref().unwrap_or(""),
            &rule,
            client.as_deref().unwrap_or(""),
            deployment,
            &ts_millis.to_string(),
        ])
    });
    let ecs: serde_json::Map<String, serde_json::Value> = fields
        .iter()
        .filter(|(k, _)| !OWN.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    SecurityRecord {
        ts_millis,
        ingested_ms: now,
        first_ms: fields
            .get("first_ts")
            .and_then(|v| v.as_i64())
            .unwrap_or(ts_millis),
        event_id,
        seq: fields.get("seq").and_then(|v| v.as_u64()).unwrap_or(1),
        deployment: deployment.to_string(),
        severity_rank: severity_rank(&severity).unwrap_or(2),
        severity,
        rule,
        title: incoming.message.clone(),
        count: fields.get("count").and_then(|v| v.as_u64()).unwrap_or(1),
        client,
        path: str_of("path"),
        technique: str_of("technique"),
        bot_agent: bot_str("agent"),
        bot_class: bot_str("class"),
        bot_verification: bot_str("verification"),
        host,
        fields: (!ecs.is_empty()).then(|| serde_json::Value::Object(ecs).to_string()),
        namespace: None,
    }
}

/// A stable id for a finding from an app-lb that sent none: FNV-1a over the
/// parts, which only has to tell this sender's findings apart.
fn legacy_event_id(parts: &[&str]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in part.bytes().chain(std::iter::once(0)) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("legacy-{hash:016x}")
}

/// Accept epoch millis (number or numeric string) or RFC 3339.
///
/// Seconds-vs-milliseconds is guessed by magnitude: anything below ~2001 in
/// milliseconds is far likelier to be a seconds value from a shell script than
/// a genuine 1970s timestamp.
fn parse_ts(value: Option<&serde_json::Value>) -> Option<i64> {
    const SECONDS_CUTOFF: i64 = 100_000_000_000;

    match value? {
        serde_json::Value::Number(n) => {
            let raw = n.as_i64()?;
            // `unsigned_abs`, not `abs`: negating `i64::MIN` overflows, and
            // this value comes straight off the wire.
            Some(if raw.unsigned_abs() < SECONDS_CUTOFF as u64 {
                raw.checked_mul(1000)?
            } else {
                raw
            })
        }
        serde_json::Value::String(s) => {
            if let Ok(raw) = s.parse::<i64>() {
                return Some(if raw.abs() < SECONDS_CUTOFF {
                    raw.checked_mul(1000)?
                } else {
                    raw
                });
            }
            chrono::DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.timestamp_millis())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn platform(sink: Sink) -> IngestState {
        IngestState { sink, token: Some(Arc::new("platform".into())), scoped: Arc::default() }
    }

    fn auth() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer platform".parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn http_waits_for_sync_and_refuses_unconfirmed_writes() {
        use crate::store::writer::{Journal, Writer};
        let dir = std::env::temp_dir().join(format!("obs-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let (sink, mut rx) = Sink::bounded(1, 8192);
        let request = || ingest(State(platform(sink.clone())), auth(), Json(serde_json::from_value(json!({
            "deployment":"web", "records":[{"message":"hello", "fields":{"token":"never-on-disk"}}]
        })).unwrap()));
        for reserve in [u64::MAX, 0] {
            let mut journal = Journal::open(Writer::new(&dir, 10, std::time::Duration::from_secs(60))
                .with_stats(sink.stats()), 8192, reserve, 30).unwrap();
            let pending = request();
            tokio::pin!(pending);
            tokio::select! {
                biased;
                _ = &mut pending => panic!("HTTP returned before journal sync"),
                _ = std::future::ready(()) => (),
            }
            assert_eq!(request().await.into_response().status(), StatusCode::TOO_MANY_REQUESTS);
            let row = rx.recv().await.unwrap();
            assert!(!String::from_utf8_lossy(&row.payload).contains("never-on-disk"));
            assert_eq!(journal.commit(&mut vec![row]).is_ok(), reserve == 0);
            let expected = if reserve == 0 { StatusCode::ACCEPTED } else { StatusCode::SERVICE_UNAVAILABLE };
            assert_eq!(pending.await.into_response().status(), expected);
        }
        assert_eq!(sink.durability()["synced"], 1);
        assert_eq!(sink.durability()["disk_pressure"], 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn deployment_tokens_follow_ownership_and_cannot_emit_platform_findings() {
        let directory = Arc::new(crate::namespaces::Directory::new(false));
        directory.set_namespaces([("web".into(), "shop".into())].into());
        let (sink, mut rx) = Sink::new(8);
        let state = IngestState {
            sink: sink.with_directory(directory.clone()), token: None,
            scoped: Arc::new(vec![DeploymentToken {
                token: "scoped".into(), namespace: "shop".into(), deployment: "web".into(),
            }]),
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer scoped".parse().unwrap());
        let batch = |rows| Json(serde_json::from_value(json!({"records":rows})).unwrap());
        let good = json!({"message":"ok", "host":"forged", "trace_id":42, "fields":{
            "nested":[{"Authorization":"private"}], "request_id":"req"}});
        let no_auth = ingest(State(state.clone()), HeaderMap::new(), batch(json!([good]))).await.into_response();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
        for bad in [json!({"message":"x", "deployment":"other"}), json!({"message":"x", "source":"security"})] {
            let r = ingest(State(state.clone()), headers.clone(), batch(json!([good, bad]))).await.into_response();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
        }
        assert!(rx.try_recv().is_err());
        admit(&state, headers.clone(), batch(json!([good])).0, &mut vec![]);
        let Record::Log(r) = rx.try_recv().unwrap() else { panic!() };
        assert_eq!(r.namespace.as_deref(), Some("shop"));
        assert_eq!(r.deployment, "web");
        assert!(r.host.is_none() && r.correlation.trace_id.is_none());
        assert_eq!(r.correlation.request_id.as_deref(), Some("req"));
        assert!(!r.fields.unwrap().contains("private"));
        directory.set_namespaces([("web".into(), "new-owner".into())].into());
        ingest(State(state), headers, batch(json!([good]))).await;
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn timestamps_are_accepted_in_the_shapes_senders_actually_emit() {
        // Epoch millis, the canonical form.
        assert_eq!(parse_ts(Some(&json!(1_785_260_096_000i64))), Some(1_785_260_096_000));
        // Epoch seconds, what `date +%s` gives a shell shipper.
        assert_eq!(parse_ts(Some(&json!(1_785_260_096i64))), Some(1_785_260_096_000));
        // Numeric string, what a JSON encoder without 64-bit ints produces.
        assert_eq!(parse_ts(Some(&json!("1785260096000"))), Some(1_785_260_096_000));
        // RFC 3339, what structured loggers emit.
        assert_eq!(
            parse_ts(Some(&json!("2026-07-28T17:34:56Z"))),
            Some(1_785_260_096_000),
        );
    }

    #[test]
    fn an_unusable_timestamp_falls_back_rather_than_failing() {
        // The caller substitutes "now"; losing precise ordering beats losing
        // the line.
        assert_eq!(parse_ts(None), None);
        assert_eq!(parse_ts(Some(&json!("not a time"))), None);
        assert_eq!(parse_ts(Some(&json!({}))), None);
        assert_eq!(parse_ts(Some(&json!(null))), None);
    }

    #[test]
    fn extreme_values_do_not_panic() {
        // `i64::MIN` is the interesting one: `abs()` on it overflows, and this
        // value arrives straight off the wire from an untrusted sender. It is
        // past the seconds cutoff, so it passes through unscaled and gets
        // rejected later by `PartitionKey`, which is where that judgement
        // belongs.
        assert_eq!(parse_ts(Some(&json!(i64::MIN))), Some(i64::MIN));
        assert_eq!(parse_ts(Some(&json!(i64::MAX))), Some(i64::MAX));

        // Large negative seconds still scale correctly rather than wrapping.
        assert_eq!(
            parse_ts(Some(&json!(-99_999_999_999i64))),
            Some(-99_999_999_999_000),
        );
    }

    #[tokio::test]
    async fn fleet_receipt_distinguishes_namespace_filtering_from_invalid_records() {
        let directory = Arc::new(crate::namespaces::Directory::new(true));
        directory.set_namespaces([("web".into(), "shop".into())].into());
        directory.set_gate(crate::namespaces::Gate::Installed(Default::default()));
        let (sink, _rx) = Sink::new(8);
        let state = platform(sink.with_directory(directory));
        let batch = serde_json::from_value(json!({"records": [
            {"deployment":"web", "message":"excluded"},
            {"deployment":"bad/id", "message":"invalid"},
            {"message":"missing"}
        ]})).unwrap();
        let response = ingest(State(state.clone()), auth(), Json(batch)).await.into_response();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({"accepted":0, "dropped":0, "rejected":3, "filtered":1}));
        assert_eq!(state.sink.gated(), 1);
    }

    #[tokio::test]
    async fn records_without_a_deployment_are_rejected_not_queued() {
        let (sink, _rx) = Sink::new(10);
        let state = platform(sink.clone());

        let batch = Batch {
            deployment: None,
            backend: None,
            host: None,
            records: vec![IncomingRecord {
                correlation: Default::default(),
                ts: None,
                deployment: None,
                backend: None,
                source: None,
                level: None,
                message: "orphan".into(),
                fields: None,
                host: None,
            }],
        };

        let response = ingest(State(state), auth(), Json(batch))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(sink.accepted(), 0, "nothing unattributable reaches the queue");
    }

    #[tokio::test]
    async fn the_batch_supplies_defaults_for_its_records() {
        let (sink, mut rx) = Sink::new(10);
        let state = platform(sink.clone());

        let batch = Batch {
            deployment: Some("demo".into()),
            backend: Some("sb-abc".into()),
            host: Some("us2".into()),
            records: vec![
                IncomingRecord {
                    correlation: Default::default(),
                    ts: Some(json!(1_785_260_096_000i64)),
                    deployment: None,
                    backend: None,
                    source: None,
                    level: Some("info".into()),
                    message: "inherits".into(),
                    fields: None,
                    host: None,
                },
                IncomingRecord {
                    correlation: Default::default(),
                    ts: None,
                    // A record may override the batch — one shipper can carry
                    // lines for several deployments.
                    deployment: Some("other".into()),
                    backend: None,
                    source: Some("stderr".into()),
                    level: None,
                    message: "overrides".into(),
                    fields: None,
                    host: None,
                },
            ],
        };

        admit(&state, auth(), batch, &mut vec![]);
        assert_eq!(sink.accepted(), 2);

        let Record::Log(first) = rx.recv().await.unwrap() else {
            panic!("expected a log record");
        };
        assert_eq!(first.deployment, "demo");
        assert_eq!(first.backend.as_deref(), Some("sb-abc"));
        assert_eq!(first.host.as_deref(), Some("us2"));
        assert_eq!(first.source, "stdout", "defaulted");

        let Record::Log(second) = rx.recv().await.unwrap() else {
            panic!("expected a log record");
        };
        assert_eq!(second.deployment, "other");
        assert_eq!(second.source, "stderr");
        assert_eq!(second.backend.as_deref(), Some("sb-abc"), "still inherits");
    }

    #[tokio::test]
    async fn a_bad_token_is_rejected_before_anything_is_queued() {
        let (sink, _rx) = Sink::new(10);
        let state = platform(sink.clone());

        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer wrong".parse().unwrap());

        let batch = Batch {
            deployment: Some("demo".into()),
            backend: None,
            host: None,
            records: vec![IncomingRecord {
                correlation: Default::default(),
                ts: None,
                deployment: None,
                backend: None,
                source: None,
                level: None,
                message: "should not land".into(),
                fields: None,
                host: None,
            }],
        };

        let response = ingest(State(state), headers, Json(batch))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(sink.accepted(), 0);
    }

    #[tokio::test]
    async fn findings_go_to_the_security_table_and_only_the_first_to_logs() {
        let (sink, mut rx) = Sink::new(10);
        let state = platform(sink.clone());
        let finding = |seq: u64, count: u64| -> IncomingRecord {
            serde_json::from_value(json!({
                "ts": 1_785_260_096_000i64 + seq as i64,
                "source": "security",
                "level": "warn",
                "message": "secret-file probe from 203.0.113.9",
                "fields": {
                    "event_id": "0123456789abcdef", "seq": seq, "rule": "web.secret-probe",
                    "severity": "medium", "count": count, "first_ts": 1_785_260_096_000i64,
                    "client": "203.0.113.9", "path": "/.env", "technique": "T1083",
                    "bot": {"agent": "GPTBot", "class": "ai-crawler", "verification": "spoofed"},
                    "source.ip": "203.0.113.9", "url.path": "/.env"
                }
            }))
            .unwrap()
        };
        let (small, mut limited) = Sink::new(1);
        let single = Batch {
            deployment: Some("web".into()), backend: None, host: None,
            records: vec![finding(1, 1)],
        };
        let response = admit(&platform(small), auth(), single, &mut vec![]);
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert!(matches!(limited.try_recv(), Ok(Record::Security(_))));

        let batch = Batch {
            deployment: Some("web".into()),
            backend: None,
            host: Some("us5".into()),
            records: vec![finding(1, 1), finding(2, 7)],
        };
        let response = admit(&state, auth(), batch, &mut vec![]);
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        let counts: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(counts["accepted"], 2, "one per incoming record: {counts}");

        let mut got = Vec::new();
        while let Ok(r) = rx.try_recv() {
            got.push(r);
        }
        assert_eq!(got.len(), 3, "two snapshots plus one log line");
        let Record::Security(first) = &got[0] else {
            panic!("expected a finding first")
        };
        assert_eq!(first.event_id, "0123456789abcdef");
        assert_eq!(first.seq, 1);
        assert_eq!(first.severity_rank, 2);
        assert_eq!(first.bot_class.as_deref(), Some("ai-crawler"));
        assert_eq!(first.host.as_deref(), Some("us5"));
        let ecs: serde_json::Value = serde_json::from_str(first.fields.as_ref().unwrap()).unwrap();
        assert_eq!(
            ecs,
            json!({"source.ip": "203.0.113.9", "url.path": "/.env"})
        );
        assert!(matches!(&got[1], Record::Log(l) if l.source == "security"));
        let Record::Security(second) = &got[2] else {
            panic!("the update is a finding only")
        };
        assert_eq!((second.seq, second.count), (2, 7));
    }

    #[test]
    fn a_finding_from_an_old_app_lb_still_gets_a_stable_id() {
        let incoming: IncomingRecord = serde_json::from_value(json!({
            "source": "security", "message": "brute force",
            "fields": {"rule": "auth.brute-force", "severity": "high", "count": 9,
                       "client": "198.51.100.4"}
        }))
        .unwrap();
        let a = security_record(&incoming, "_lb", 5, 6, Some("us4".into()));
        let b = security_record(&incoming, "_lb", 5, 99, Some("us4".into()));
        assert!(a.event_id.starts_with("legacy-"));
        assert_eq!(a.event_id, b.event_id, "same finding, same id");
        assert_eq!((a.seq, a.count, a.severity_rank), (1, 9, 3));
        assert_eq!(a.first_ms, 5);
    }

    #[test]
    fn sandbox_id_is_accepted_as_an_alias_for_backend() {
        // Stored as `backend` because a static deployment's is a `host:port`,
        // but a guest knows itself as a sandbox and should be able to say so.
        let batch: Batch = serde_json::from_value(json!({
            "deployment": "demo",
            "sandbox_id": "sb-abc",
            "records": [{"message": "hi", "sandbox_id": "sb-xyz"}]
        }))
        .unwrap();
        assert_eq!(batch.backend.as_deref(), Some("sb-abc"));
        assert_eq!(batch.records[0].backend.as_deref(), Some("sb-xyz"));

        // And the canonical name works too.
        let canonical: Batch = serde_json::from_value(json!({
            "deployment": "demo",
            "backend": "127.0.0.1:8080",
            "records": [{"message": "hi"}]
        }))
        .unwrap();
        assert_eq!(canonical.backend.as_deref(), Some("127.0.0.1:8080"));
    }

    #[tokio::test]
    async fn structured_fields_are_stored_as_json() {
        let (sink, mut rx) = Sink::new(10);
        let state = platform(sink.clone());

        let batch = Batch {
            deployment: Some("demo".into()),
            backend: None,
            host: None,
            records: vec![IncomingRecord {
                correlation: Default::default(),
                ts: None,
                deployment: None,
                backend: None,
                source: None,
                level: None,
                message: "structured".into(),
                fields: Some(json!({"request_id": "abc", "ms": 12})),
                host: None,
            }],
        };

        admit(&state, auth(), batch, &mut vec![]);
        let Record::Log(record) = rx.recv().await.unwrap() else {
            panic!("expected a log record");
        };
        assert_eq!(record.correlation.request_id.as_deref(), Some("abc"));
        let fields = record.fields.expect("fields preserved");
        let parsed: serde_json::Value = serde_json::from_str(&fields).unwrap();
        assert_eq!(parsed["request_id"], "abc");
        assert_eq!(parsed["ms"], 12);
    }
}
