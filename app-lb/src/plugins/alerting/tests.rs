//! The plugin end to end: a registry with real deployments, a local webhook
//! receiver, and the namespace surface through the plugin host.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use serde_json::{Value, json};

use super::delivery::{Backoff, DeliveryStatus};
use super::*;
use crate::config::DeploymentSpec;
use crate::plugins::ns_proxy::NamespaceActor;
use crate::plugins::{PluginHost, PluginStore};
use crate::secrets::SecretSpec;

struct Fixture {
    _dir: tempfile::TempDir,
    registry: Arc<Registry>,
    secrets: Arc<SecretStore>,
    plugin: Arc<AlertingPlugin>,
    host: PluginHost,
    state_dir: std::path::PathBuf,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(Registry::new(dir.path().join("state.json")));
    let secrets = Arc::new(SecretStore::new(dir.path().join("secrets.json"), None));
    let state_dir = dir.path().join("plugins").join("state");
    let plugin = AlertingPlugin::new(registry.clone(), secrets.clone(), &state_dir);
    plugin.deliverer.set_backoff(Backoff {
        base: Duration::from_millis(10),
        cap: Duration::from_millis(40),
    });
    let host = PluginHost::new(vec![plugin.clone()], PluginStore::new(dir.path().join("plugins")));
    // Long ticks: the tests drive evaluation themselves.
    host.set(
        PLUGIN_ID,
        true,
        Some(json!({"allow_insecure": true, "allow_private": true, "tick_secs": 3600})),
    )
    .await
    .unwrap();
    Fixture {
        _dir: dir,
        registry,
        secrets,
        plugin,
        host,
        state_dir,
    }
}

fn static_deployment(id: &str, ns: &str, upstream: &str) -> DeploymentSpec {
    serde_json::from_value(json!({
        "id": id, "namespace": ns,
        "routes": [{"host": format!("{id}.{ns}.example")}],
        "upstreams": [upstream],
    }))
    .unwrap()
}

/// A webhook receiver that answers with the queued statuses, then 200.
#[derive(Clone, Default)]
struct Receiver {
    seen: Arc<Mutex<Vec<(HeaderMap, Value)>>>,
    raw: Arc<Mutex<Vec<Vec<u8>>>>,
    statuses: Arc<Mutex<Vec<u16>>>,
}

async fn receiver(statuses: Vec<u16>) -> (Receiver, String) {
    let r = Receiver {
        statuses: Arc::new(Mutex::new(statuses)),
        ..Default::default()
    };
    let state = r.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let state = state.clone();
            async move {
                let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                state.seen.lock().unwrap().push((headers, v));
                state.raw.lock().unwrap().push(body.to_vec());
                let mut s = state.statuses.lock().unwrap();
                let code = if s.is_empty() { 200 } else { s.remove(0) };
                StatusCode::from_u16(code).unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (r, format!("http://{addr}/hook"))
}

/// A plain HTTP upstream answering every request with `status`.
async fn upstream(status: u16) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n").as_bytes())
                    .await;
            });
        }
    });
    addr.to_string()
}

async fn wait_for(mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting");
}

fn req(method: &str, uri: &str, body: Value, principal: Option<&str>) -> Request<Body> {
    let mut r = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(if body.is_null() { Body::empty() } else { Body::from(body.to_string()) })
        .unwrap();
    r.extensions_mut().insert(NamespaceActor {
        principal: principal.map(str::to_string),
        email: None,
        admin: true,
    });
    r
}

async fn call(f: &Fixture, ns: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let resp = f
        .host
        .dispatch_namespace(PLUGIN_ID, ns, req(method, uri, body, Some("user:alice")))
        .await;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn monitor_rule(receiver: &str) -> Value {
    json!({"name":"High errors", "service":"web", "environment":"prod", "enabled":true,
        "severity":"critical", "sustain_minutes":1, "repeat_minutes":1, "receiver":receiver,
        "query":{"metric":"errors", "threshold":42}})
}

#[tokio::test]
async fn monitor_dashboard_only_survives_restart_and_fences_edits() {
    use crate::fleet_store::FileCollection;
    let f = fixture().await;
    let open = || monitor::Monitor::new(
        Arc::new(FileCollection::new(f.state_dir.join("monitor"), ".json", FileOptions::SYNCED)),
        f.secrets.clone(),
    );
    let m = open();
    let create = |rule| json!({"action":"create", "namespace":"a", "rule":rule});
    assert_eq!(m.handle(&f.host, create(monitor_rule("ops"))).unwrap_err().0, StatusCode::BAD_REQUEST);
    for (key, value) in [("severity", json!("info")), ("sustain_minutes", json!(1441)),
        ("repeat_minutes", json!(0)), ("repeat_minutes", json!(10081)), ("receiver", json!(["ops"]))] {
        let mut bad = monitor_rule("");
        bad[key] = value;
        assert_eq!(m.handle(&f.host, create(bad)).unwrap_err().0, StatusCode::BAD_REQUEST);
    }
    let mut rule = monitor_rule("");
    let row = m.handle(&f.host, create(rule.clone())).unwrap();
    let (id, rev) = (&row["id"], &row["revision"]);
    assert_eq!(m.handle(&f.host, json!({"action":"all"})).unwrap(), json!({
        "rules":[{"id":id, "revision":rev, "namespace":"a", "rule":rule}]
    }));
    let tick = |minute: u64, unknown: bool| json!({"action":"evaluate", "namespace":"a", "id":id,
        "revision":rev, "minute":minute*60_000, "summary":"too many errors", "unknown":unknown});
    let list = json!({"action":"list", "namespace":"a"});
    assert_eq!(m.handle(&f.host, list.clone()).unwrap()["rules"][0]["unknown"], true);
    m.handle(&f.host, tick(1, false)).unwrap();
    m.handle(&f.host, tick(2, true)).unwrap();
    drop(m);
    let m = open();
    let unknown = m.handle(&f.host, list.clone()).unwrap();
    assert!(unknown["rules"][0]["incident"].is_null());
    assert_eq!(unknown["rules"][0]["unknown"], true);
    m.handle(&f.host, tick(3, false)).unwrap();
    drop(m);
    let m = open();
    let call = |req| m.handle(&f.host, req).unwrap();
    let pending = call(list.clone());
    assert_eq!(pending["rules"][0]["rule"], rule);
    assert_eq!(pending["rules"][0]["unknown"], false);
    assert_eq!(pending["rules"][0]["incident"]["status"], "pending");
    call(tick(4, false));
    call(tick(5, true));
    assert_eq!(call(tick(4, false))["applied"], false);
    let firing = call(list.clone());
    assert_eq!(firing["rules"][0]["unknown"], true);
    assert_eq!(firing["rules"][0]["incident"]["status"], "firing");
    let mut ack = json!({"namespace":"a", "action":"ack", "id":id, "revision":rev, "fingerprint":"wrong"});
    assert_eq!(m.handle(&f.host, ack.clone()).unwrap_err().0, StatusCode::CONFLICT);
    ack["fingerprint"] = firing["rules"][0]["incident"]["fingerprint"].clone();
    call(ack);
    call(tick(6, false));
    assert_eq!(call(list.clone())["rules"][0]["incident"]["last_notified_at"], 240);
    rule["enabled"] = json!(false);
    let disabled = call(json!({"action":"update", "namespace":"a", "id":id, "revision":rev, "rule":rule}));
    assert!(disabled["incident"].is_null());
    assert_eq!(disabled["history"][0]["status"], "resolved");
    assert_eq!(call(json!({"action":"all"}))["rules"], json!([]));
    assert_eq!(m.handle(&f.host, tick(7, false)).unwrap_err().0, StatusCode::CONFLICT);
    let mut delete = json!({"action":"delete", "namespace":"b", "id":id, "revision":disabled["revision"]});
    assert_eq!(m.handle(&f.host, delete.clone()).unwrap_err().0, StatusCode::NOT_FOUND);
    delete["namespace"] = json!("a");
    call(delete);
    assert_eq!(call(list)["rules"], json!([]));
}

#[tokio::test]
async fn monitor_notifies_only_its_installed_receiver_once_across_evaluators() {
    use crate::fleet_store::FileCollection;
    let f = fixture().await;
    let (rx, url) = receiver(vec![]).await;
    f.secrets.put(SecretSpec {
        id: "hook".into(), namespace: "a".into(), description: None,
        data: [("key".into(), "signing-key".into())].into(), updated_at: 0,
    });
    f.host.install(PLUGIN_ID, "a", json!({"receivers":[{"id":"ops", "url":url, "format":"slack",
        "secret":{"secret":"hook", "key":"key"}}]}), None).await.unwrap();
    let store = Arc::new(FileCollection::new(f.state_dir.join("monitor"), ".json", FileOptions::SYNCED));
    let a = monitor::Monitor::new(store.clone(), f.secrets.clone());
    let b = monitor::Monitor::new(store.clone(), f.secrets.clone());
    let mut rule = monitor_rule("ops");
    rule["sustain_minutes"] = json!(0);
    let create = |ns: &str| json!({"action":"create", "namespace":ns, "rule":rule});
    assert_eq!(a.handle(&f.host, create("b")).unwrap_err().0, StatusCode::BAD_REQUEST);
    let row = a.handle(&f.host, create("a")).unwrap();
    let (id, rev) = (&row["id"], &row["revision"]);
    let silence = |until: u64| json!({"action":"silence", "namespace":"a", "id":id, "revision":rev, "until":until});
    let tick = |minute: u64| json!({"action":"evaluate", "namespace":"a", "id":id,
        "revision":rev, "minute":minute*60_000, "summary":"too many errors", "unknown":false});
    a.handle(&f.host, silence(now_secs()+3600)).unwrap();
    a.handle(&f.host, tick(1)).unwrap();
    assert_eq!(b.handle(&f.host, silence(0)).unwrap()["incident"]["notified"], false);
    // Simulate the writer disappearing after the incident reached disk but
    // before dispatch. A second evaluator sees both the minute and the job.
    store.fail_after_rename.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(a.handle(&f.host, tick(2)).unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
    drop(a);
    assert!(rx.seen.lock().unwrap().is_empty());
    assert_eq!(b.handle(&f.host, tick(2)).unwrap()["applied"], false);
    b.handle(&f.host, json!({"action":"all"})).unwrap();
    let c = monitor::Monitor::new(store.clone(), f.secrets.clone());
    c.handle(&f.host, json!({"action":"all"})).unwrap();
    let mut recover = tick(3);
    recover["summary"] = Value::Null;
    b.handle(&f.host, recover).unwrap();
    wait_for(|| rx.seen.lock().unwrap().len() >= 2).await;
    let seen = rx.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0["x-heyo-event"], "alert.firing");
    assert!(seen[0].0.contains_key("x-heyo-signature"));
    assert!(seen[0].1["text"].as_str().unwrap().contains("High errors"));
    assert_eq!(seen[1].0["x-heyo-event"], "alert.resolved");
}

#[tokio::test]
async fn a_down_deployment_fires_a_signed_webhook_and_resolves() {
    let f = fixture().await;
    let (rx, url) = receiver(vec![]).await;
    f.secrets.put(SecretSpec {
        id: "hook".into(),
        namespace: "team-a".into(),
        description: None,
        data: [("key".to_string(), "s3cret".to_string())].into(),
        updated_at: 0,
    });
    let d = f.registry.upsert(static_deployment("web", "team-a", "127.0.0.1:9"));
    // The same id cannot exist twice, so another namespace's down deployment
    // is a different id — and must never be seen by team-a's `*` rule.
    let other = f.registry.upsert(static_deployment("api", "team-b", "127.0.0.1:9"));
    other.backends()[0].set_healthy(false);
    f.host
        .install(
            PLUGIN_ID,
            "team-a",
            json!({
                "receivers": [{"id": "ops", "url": url, "secret": {"secret": "hook", "key": "key", "namespace": "team-b"}}],
                "rules": [{"id": "down", "deployment": "*", "condition": {"type": "no_healthy_replicas"},
                           "severity": "critical", "receivers": ["ops"]}],
            }),
            Some("user:alice".into()),
        )
        .await
        .unwrap();

    let now = now_secs();
    f.plugin.tick_at(now).await;
    let (_, v) = call(&f, "team-a", "GET", "/api/alerts", Value::Null).await;
    assert_eq!(v["active"], json!([]), "web is healthy: {v}");

    d.backends()[0].set_healthy(false);
    f.plugin.tick_at(now + 15).await;
    wait_for(|| rx.seen.lock().unwrap().len() == 1).await;
    let (headers, body) = rx.seen.lock().unwrap()[0].clone();
    assert_eq!(headers["x-heyo-event"], "alert.firing");
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(body["version"], 1);
    assert_eq!(body["namespace"], "team-a");
    assert_eq!(body["status"], "firing");
    assert_eq!(body["alert"]["deployment"], "web", "only team-a's deployment");
    assert_eq!(body["alert"]["severity"], "critical");
    assert_eq!(headers["x-heyo-delivery"], body["delivery_id"].as_str().unwrap());
    // Signed with team-a's secret, whatever namespace the reference named.
    let sig = headers["x-heyo-signature"].to_str().unwrap();
    let (t, _) = sig.split_once(',').unwrap();
    let t: u64 = t.strip_prefix("t=").unwrap().parse().unwrap();
    let raw = rx.raw.lock().unwrap()[0].clone();
    assert_eq!(sig, delivery::signature(b"s3cret", t, &raw).unwrap());

    let (status, v) = call(&f, "team-a", "GET", "/api/alerts", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["active"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["active"][0]["status"], "firing");
    let fp = v["active"][0]["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(fp, engine::fingerprint("team-a", "down", "web"));

    // Another namespace sees nothing of it and cannot ack it.
    f.host.install(PLUGIN_ID, "team-b", json!({}), None).await.unwrap();
    let (_, v) = call(&f, "team-b", "GET", "/api/alerts", Value::Null).await;
    assert_eq!(v["active"], json!([]));
    let (status, _) = call(&f, "team-b", "POST", &format!("/api/alerts/{fp}/ack"), Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, v) = call(&f, "team-a", "POST", &format!("/api/alerts/{fp}/ack"), json!({"comment": "on it"})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["acked_by"], "user:alice");

    d.backends()[0].set_healthy(true);
    f.plugin.tick_at(now + 30).await;
    wait_for(|| rx.seen.lock().unwrap().len() == 2).await;
    let (headers, body) = rx.seen.lock().unwrap()[1].clone();
    assert_eq!(headers["x-heyo-event"], "alert.resolved");
    assert_eq!(body["status"], "resolved");
    assert_eq!(body["alert"]["resolved_at"], now + 30);
    let (_, v) = call(&f, "team-a", "GET", "/api/alerts", Value::Null).await;
    assert_eq!(v["active"], json!([]));
    assert_eq!(v["resolved"][0]["fingerprint"], fp.as_str());
    assert!(v["resolved"][0].get("acked_by").is_none(), "an ack clears on resolve");

    let (_, v) = call(&f, "team-a", "GET", "/api/deliveries", Value::Null).await;
    let list = v["deliveries"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|d| d["status"] == "delivered" && d["attempts"] == 1), "{v}");
    let (_, v) = call(&f, "team-b", "GET", "/api/deliveries", Value::Null).await;
    assert_eq!(v["deliveries"], json!([]));
}

#[tokio::test]
async fn deliveries_retry_with_backoff_and_give_up_after_five_attempts() {
    let f = fixture().await;
    let (rx, url) = receiver(vec![500, 503]).await;
    f.host
        .install(PLUGIN_ID, "team-a", json!({"receivers": [{"id": "ops", "url": url}]}), None)
        .await
        .unwrap();
    let (status, v) = call(&f, "team-a", "POST", "/api/receivers/ops/test", Value::Null).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{v}");
    let id = v["delivery_id"].as_str().unwrap().to_string();
    wait_for(|| {
        f.plugin.deliverer.log("team-a").first().is_some_and(|d| d.status == DeliveryStatus::Delivered)
    })
    .await;
    let log = f.plugin.deliverer.log("team-a");
    assert_eq!(log[0].delivery_id, id);
    assert_eq!(log[0].attempts, 3);
    assert_eq!(log[0].response_status, Some(200));
    let seen = rx.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|(h, _)| h["x-heyo-event"] == "alert.test" && h.get("x-heyo-signature").is_none()));
    assert!(seen.iter().all(|(h, _)| h["x-heyo-delivery"] == id.as_str()), "one id across retries");

    // A receiver that never succeeds is given up on.
    *rx.statuses.lock().unwrap() = vec![500; 10];
    call(&f, "team-a", "POST", "/api/receivers/ops/test", Value::Null).await;
    wait_for(|| f.plugin.deliverer.log("team-a").first().is_some_and(|d| d.status == DeliveryStatus::Failed)).await;
    assert_eq!(f.plugin.deliverer.log("team-a")[0].attempts, delivery::ATTEMPTS);
    assert_eq!(rx.seen.lock().unwrap().len(), 3 + 5);

    let (status, _) = call(&f, "team-a", "POST", "/api/receivers/nope/test", Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_private_receiver_is_refused_at_send_without_the_override() {
    let f = fixture().await;
    let (rx, url) = receiver(vec![]).await;
    f.host
        .install(PLUGIN_ID, "team-a", json!({"receivers": [{"id": "ops", "url": url}]}), None)
        .await
        .unwrap();
    // The operator tightens the policy after the install was accepted.
    f.plugin.deliverer.set_policy(crate::net_guard::Policy::default());
    call(&f, "team-a", "POST", "/api/receivers/ops/test", Value::Null).await;
    wait_for(|| f.plugin.deliverer.log("team-a").first().is_some_and(|d| d.status == DeliveryStatus::Failed)).await;
    let rec = &f.plugin.deliverer.log("team-a")[0];
    assert!(rec.last_error.as_deref().unwrap().contains("https"), "{rec:?}");
    assert!(rx.seen.lock().unwrap().is_empty(), "nothing was sent");
}

#[tokio::test]
async fn checks_probe_only_the_namespaces_own_replicas() {
    let f = fixture().await;
    let good = upstream(200).await;
    let bad = upstream(503).await;
    f.registry.upsert(static_deployment("web", "team-a", &good));
    f.registry.upsert(static_deployment("flaky", "team-a", &bad));
    f.registry.upsert(static_deployment("theirs", "team-b", &good));
    f.host
        .install(
            PLUGIN_ID,
            "team-a",
            json!({
                "checks": [
                    {"id": "web", "deployment": "web", "path": "/healthz"},
                    {"id": "flaky", "deployment": "flaky", "path": "/"},
                    {"id": "teapot", "deployment": "web", "path": "/", "expect_status": 418},
                    {"id": "theirs", "deployment": "theirs", "path": "/"}
                ],
                "rules": [{"id": "flaky", "deployment": "*", "condition": {"type": "check_failing", "check": "flaky"}}],
            }),
            None,
        )
        .await
        .unwrap();
    let now = now_secs();
    f.plugin.tick_at(now).await;
    let (status, v) = call(&f, "team-a", "GET", "/api/checks", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let by_id = |id: &str| {
        v["checks"].as_array().unwrap().iter().find(|c| c["id"] == id).unwrap()["result"].clone()
    };
    assert_eq!(by_id("web")["ok"], true, "{v}");
    assert_eq!(by_id("web")["passing"], 1);
    assert_eq!(by_id("flaky")["ok"], false);
    assert!(by_id("flaky")["last_error"].as_str().unwrap().contains("503"));
    assert_eq!(by_id("teapot")["ok"], false, "200 is not the expected 418");
    let theirs = by_id("theirs");
    assert_eq!(theirs["ok"], false);
    assert_eq!(theirs["total"], 0, "another namespace's deployment is never probed");
    assert!(theirs["last_error"].as_str().unwrap().contains("no deployment named"));

    let (_, v) = call(&f, "team-a", "GET", "/api/alerts", Value::Null).await;
    assert_eq!(v["active"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["active"][0]["deployment"], "flaky");
    assert_eq!(v["active"][0]["condition"], "check_failing");

    // Not due again until its interval has passed: the result keeps its time.
    f.plugin.tick_at(now + 15).await;
    let (_, v) = call(&f, "team-a", "GET", "/api/checks", Value::Null).await;
    let web = v["checks"].as_array().unwrap().iter().find(|c| c["id"] == "web").unwrap().clone();
    assert_eq!(web["result"]["checked_at"], now);
    f.plugin.tick_at(now + 30).await;
    let (_, v) = call(&f, "team-a", "GET", "/api/checks", Value::Null).await;
    let web = v["checks"].as_array().unwrap().iter().find(|c| c["id"] == "web").unwrap().clone();
    assert_eq!(web["result"]["checked_at"], now + 30);
}

#[tokio::test]
async fn silences_are_namespaced_validated_and_survive_a_restart() {
    let f = fixture().await;
    f.host.install(PLUGIN_ID, "team-a", json!({}), None).await.unwrap();
    f.host.install(PLUGIN_ID, "team-b", json!({}), None).await.unwrap();
    let until = now_secs() + 3600;
    let (status, v) = call(
        &f,
        "team-a",
        "POST",
        "/api/silences",
        json!({"matchers": {"deployment": "web", "severity": "critical"}, "until": until, "comment": "deploy"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(v["created_by"], "user:alice");
    let id = v["id"].as_str().unwrap().to_string();

    let rfc = chrono::DateTime::from_timestamp((now_secs() + 60) as i64, 0).unwrap().to_rfc3339();
    let (status, v) = call(&f, "team-a", "POST", "/api/silences", json!({"until": rfc})).await;
    assert_eq!(status, StatusCode::CREATED, "rfc3339 until: {v}");
    for bad in [
        json!({"until": 1}),
        json!({"until": "yesterday"}),
        json!({"until": until, "matchers": {"nope": 1}}),
        json!({"until": until, "extra": true}),
        json!({"until": now_secs() + 365 * 86_400}),
    ] {
        let (status, v) = call(&f, "team-a", "POST", "/api/silences", bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let huge = json!({"until": until, "comment": "x".repeat(20_000)});
    let (status, _) = call(&f, "team-a", "POST", "/api/silences", huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let (_, v) = call(&f, "team-b", "GET", "/api/silences", Value::Null).await;
    assert_eq!(v["silences"], json!([]));
    let (status, _) = call(&f, "team-b", "DELETE", &format!("/api/silences/{id}"), Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "another namespace cannot remove it");

    // A new process reads the same file.
    let again = AlertingPlugin::new(f.registry.clone(), f.secrets.clone(), &f.state_dir);
    let restored = again.store.namespaces.lock().unwrap()["team-a"].silences.clone();
    assert_eq!(restored.len(), 2);
    assert!(restored.iter().any(|s| s.id == id && s.comment == "deploy"));

    let (status, _) = call(&f, "team-a", "DELETE", &format!("/api/silences/{id}"), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (_, v) = call(&f, "team-a", "GET", "/api/silences", Value::Null).await;
    assert_eq!(v["silences"].as_array().unwrap().len(), 1);

    // Uninstalling forgets the namespace's state.
    f.host.uninstall(PLUGIN_ID, "team-a").await.unwrap();
    assert!(!f.plugin.store.namespaces.lock().unwrap().contains_key("team-a"));
}

#[tokio::test]
async fn an_unreadable_state_file_refuses_changes_and_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(state_dir.join("alerting.json"), b"{ not json").unwrap();
    let registry = Arc::new(Registry::new(dir.path().join("state.json")));
    let secrets = Arc::new(SecretStore::new(dir.path().join("secrets.json"), None));
    let plugin = AlertingPlugin::new(registry, secrets, &state_dir);
    let host = PluginHost::new(vec![plugin.clone()], PluginStore::new(dir.path().join("plugins")));
    host.set(PLUGIN_ID, true, Some(json!({"tick_secs": 3600}))).await.unwrap();
    host.install(PLUGIN_ID, "team-a", json!({}), None).await.unwrap();
    let resp = host
        .dispatch_namespace(
            PLUGIN_ID,
            "team-a",
            req("POST", "/api/silences", json!({"until": now_secs() + 60}), None),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    plugin.tick_at(now_secs()).await;
    assert_eq!(std::fs::read(state_dir.join("alerting.json")).unwrap(), b"{ not json");
    assert!(plugin.status().await["state_error"].is_string());
}

#[tokio::test]
async fn the_page_and_the_install_gate() {
    let f = fixture().await;
    let resp = f
        .host
        .dispatch_namespace(PLUGIN_ID, "team-a", req("GET", "/ui", Value::Null, None))
        .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT, "not installed");
    let e = f
        .host
        .install(PLUGIN_ID, "team-a", json!({"receivers": [{"id": "x", "url": "ftp://x"}]}), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("scheme"), "{e}");
    f.host.install(PLUGIN_ID, "team-a", json!({}), None).await.unwrap();
    let resp = f
        .host
        .dispatch_namespace(PLUGIN_ID, "team-a", req("GET", "/ui", Value::Null, None))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let html = String::from_utf8_lossy(&html);
    assert!(html.contains(r#"<meta name="plugin-namespace" content="team-a">"#));
    assert!(!html.contains("{{"), "an unfilled placeholder shipped");
    assert!(!html.contains("<script src=\"http"), "self-contained");
    let (status, v) = call(&f, "team-a", "GET", "/api/status", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["namespace"], "team-a");
    let (status, _) = call(&f, "team-a", "GET", "/api/nope", Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(f.plugin.meta().id, "alerting");
    assert!(!f.plugin.auto_install(&json!({})));
}

/// The namespace surface's answers, recorded for the clients' wire contract
/// tests (`testdata/wire/alerting-*.json`). Volatile values — ids, ports,
/// wall-clock times — are pinned after the fact.
#[tokio::test]
async fn wire_fixtures_are_recorded() {
    let f = fixture().await;
    let (rx, url) = receiver(vec![]).await;
    let web = f.registry.upsert(static_deployment("web", "team-a", "127.0.0.1:9"));
    let api = f.registry.upsert(static_deployment("api", "team-a", "127.0.0.1:9"));
    web.backends()[0].set_healthy(false);
    api.backends()[0].set_healthy(false);
    f.host
        .install(
            PLUGIN_ID,
            "team-a",
            json!({
                "receivers": [{"id": "ops", "url": url, "secret": {"secret": "hook", "key": "key"}}],
                "rules": [{"id": "down", "deployment": "*", "condition": {"type": "no_healthy_replicas"},
                           "severity": "critical", "receivers": ["ops"]},
                          {"id": "home", "deployment": "web", "condition": {"type": "check_failing", "check": "home"},
                           "for_secs": 60}],
                "checks": [{"id": "home", "deployment": "web", "path": "/healthz", "expect_status": 200}],
            }),
            None,
        )
        .await
        .unwrap();
    f.secrets.put(SecretSpec {
        id: "hook".into(),
        namespace: "team-a".into(),
        description: None,
        data: [("key".to_string(), "k".to_string())].into(),
        updated_at: 0,
    });
    let t0 = 1_760_000_000;
    f.plugin.tick_at(t0).await;
    api.backends()[0].set_healthy(true);
    f.plugin.tick_at(t0 + 15).await;
    // The receiver records a webhook when it arrives, but the deliverer
    // marks it delivered only after the response comes back. Wait for both,
    // or a loaded runner reads the record in between as still `queued`.
    for _ in 0..300 {
        let settled = f.plugin.deliverer.log("team-a").iter()
            .all(|d| !matches!(d.status, DeliveryStatus::Queued | DeliveryStatus::Retrying));
        if rx.seen.lock().unwrap().len() >= 3 && settled { break; }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rx.seen.lock().unwrap().len(), 3, "{:#?}", f.plugin.deliverer.log("team-a"));
    let web_fp = engine::fingerprint("team-a", "down", "web");
    let (status, _) = call(&f, "team-a", "POST", &format!("/api/alerts/{web_fp}/ack"), json!({"comment": "on it"})).await;
    assert_eq!(status, StatusCode::OK);
    let (status, mut silence) = call(
        &f,
        "team-a",
        "POST",
        "/api/silences",
        json!({"matchers": {"deployment": "web", "severity": "critical"}, "until": now_secs() + 86_400, "comment": "deploy"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    silence["id"] = json!("sil_0123456789abcdef");
    silence["created_at"] = json!(t0 + 20);
    silence["until"] = json!(t0 + 86_400);
    crate::admin::wire_golden::golden("alerting-silence", &silence);

    let (_, mut alerts) = call(&f, "team-a", "GET", "/api/alerts", Value::Null).await;
    for a in alerts["active"].as_array_mut().unwrap() {
        if a.get("acked_at").is_some() {
            a["acked_at"] = json!(t0 + 18);
        }
    }
    assert_eq!(alerts["active"].as_array().unwrap().len(), 2, "{alerts}");
    assert_eq!(alerts["resolved"].as_array().unwrap().len(), 1, "{alerts}");
    crate::admin::wire_golden::golden("alerting-alerts", &alerts);

    let (_, checks) = call(&f, "team-a", "GET", "/api/checks", Value::Null).await;
    crate::admin::wire_golden::golden("alerting-checks", &checks);

    let (_, mut status) = call(&f, "team-a", "GET", "/api/status", Value::Null).await;
    status["receivers"][0]["endpoint"] = json!("https://hooks.example.com");
    crate::admin::wire_golden::golden("alerting-status", &status);

    let (_, mut deliveries) = call(&f, "team-a", "GET", "/api/deliveries", Value::Null).await;
    let list = deliveries["deliveries"].as_array_mut().unwrap();
    list.retain(|d| d["event"] == "alert.resolved");
    for d in list.iter_mut() {
        d["delivery_id"] = json!("dlv_0123456789abcdef01234567");
        d["created_at"] = json!(t0 + 15);
        d["updated_at"] = json!(t0 + 15);
    }
    crate::admin::wire_golden::golden("alerting-deliveries", &deliveries);

    let (status, mut test) = call(&f, "team-a", "POST", "/api/receivers/ops/test", Value::Null).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    test["delivery_id"] = json!("dlv_0123456789abcdef01234567");
    crate::admin::wire_golden::golden("alerting-test-delivery", &test);
}

#[tokio::test]
async fn a_paused_rollout_fires_rollout_stalled_and_resolves_when_it_moves_on() {
    use crate::deployment::{DeploymentState, RolloutPhase, RolloutProgress};
    let f = fixture().await;
    let (rx, url) = receiver(vec![]).await;
    let d = f.registry.upsert(static_deployment("web", "team-a", "127.0.0.1:9"));
    f.host
        .install(
            PLUGIN_ID,
            "team-a",
            json!({
                "receivers": [{"id": "ops", "url": url}],
                "rules": [{"id": "stuck", "deployment": "web", "condition": {"type": "rollout_stalled"},
                           "severity": "warning", "receivers": ["ops"]}],
            }),
            Some("user:alice".into()),
        )
        .await
        .unwrap();
    let set_phase = |phase: RolloutPhase| {
        let mut progress =
            RolloutProgress::new("rev-2".into(), crate::config::RolloutStrategy::Rolling, 0);
        progress.phase = phase;
        let mut state: DeploymentState = (*d.state()).clone();
        state.rollout_progress = Some(progress);
        d.set_state(state);
    };

    let now = now_secs();
    set_phase(RolloutPhase::Progressing);
    f.plugin.tick_at(now).await;
    let (_, v) = call(&f, "team-a", "GET", "/api/alerts", Value::Null).await;
    assert_eq!(v["active"], json!([]), "a progressing rollout is not stalled: {v}");

    set_phase(RolloutPhase::Paused { reason: "new replicas never became healthy".into() });
    f.plugin.tick_at(now + 15).await;
    wait_for(|| rx.seen.lock().unwrap().len() == 1).await;
    let (headers, body) = rx.seen.lock().unwrap()[0].clone();
    assert_eq!(headers["x-heyo-event"], "alert.firing");
    assert_eq!(body["alert"]["rule"], "stuck");
    assert_eq!(body["alert"]["deployment"], "web");

    set_phase(RolloutPhase::Complete);
    f.plugin.tick_at(now + 30).await;
    wait_for(|| rx.seen.lock().unwrap().len() == 2).await;
    assert_eq!(rx.seen.lock().unwrap()[1].0["x-heyo-event"], "alert.resolved");
}

#[tokio::test]
async fn operator_alerts_cover_all_hosts_without_namespace_installs() {
    use super::operator::{SchedulingAlerts, PLUGIN_ID as OPS};
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(SecretStore::new(dir.path().join("secrets.json"), None));
    for (ns, key) in [("operators", "operator-key"), ("thecompanytool", "customer-key")] {
        secrets.put(SecretSpec { id: "hook".into(), namespace: ns.into(), description: None,
            data: [("key".into(), key.into())].into(), updated_at: 0 });
    }
    let (rx, url) = receiver(vec![]).await;
    let cfg = json!({"secret_namespace": "operators", "pending_secs": 30, "repeat_secs": 60,
        "allow_insecure": true, "allow_private": true,
        "receivers": [{"id": "ops", "url": url,
            "secret": {"secret": "hook", "key": "key", "namespace": "thecompanytool"}}]});
    let now = now_secs();
    let mut fingerprints = std::collections::BTreeSet::new();
    for (index, host_name) in ["us1", "us4", "us5"].into_iter().enumerate() {
        let state = dir.path().join(host_name);
        let registry = Arc::new(Registry::new(state.join("registry.json")));
        let spec = |id: &str, ns: &str, min: u32, max: u32| serde_json::from_value(json!({
            "id": id, "namespace": ns, "routes": [], "vm": {"driver": "firecracker", "port": 8080},
            "scaling": {"min_replicas": min, "max_replicas": max, "warm_pool": 0,
                "scale_to_zero_after_secs": 0}
        })).unwrap();
        let waiting = registry.upsert(spec("waiting", "thecompanytool", 0, 2));
        let minimum = registry.upsert(spec("minimum", "default", 1, 2));
        registry.upsert(spec("idle", "other-customer", 0, 2));
        let paused = registry.upsert(spec("paused", "other-customer", 0, 0));
        let _paused_waiter = paused.track_waiter();
        registry.upsert(static_deployment("static", "other-customer", "127.0.0.1:9"));
        let metrics = Arc::new(Metrics::new());
        let p = SchedulingAlerts::new(registry.clone(), secrets.clone(), &state, host_name.into());
        p.attach(metrics.clone());
        // All three hosts load the same plugin record, whose home remains US1.
        let store = PluginStore::new(dir.path().join("plugins"));
        store.load();
        let host = PluginHost::new(vec![p.clone()], store).with_host(Some(host_name.into()));
        if index == 0 { host.set(OPS, true, Some(cfg.clone())).await.unwrap(); }
        else { assert!(host.start_enabled().await.is_empty()); }
        assert!(host.is_enabled(OPS));
        assert!(host.namespace_plugin(OPS, "thecompanytool").is_none());
        assert!(host.install(OPS, "thecompanytool", cfg.clone(), None).await.is_err());
        let response = host.dispatch_namespace(OPS, "thecompanytool", req("GET", "/api/alerts", Value::Null, None)).await;
        assert_ne!(response.status(), StatusCode::OK);

        let waiter = waiting.track_waiter();
        waiting.set_image_wait(Some("image pull queued".into()));
        p.tick_at(now).await;
        p.tick_at(now + 29).await;
        assert_eq!(p.status().await["deliveries"]["queued"], 0);
        assert_eq!(p.status().await["deliveries"]["delivered"], 0);
        p.tick_at(now + 30).await;
        wait_for(|| rx.seen.lock().unwrap().len() == index * 6 + 2).await;
        let seen = rx.seen.lock().unwrap().clone();
        for (headers, body) in &seen[index * 6..] {
            assert_eq!(body["alert"]["labels"]["host"], host_name);
            assert_eq!(body["alert"]["labels"]["scope"], "operator");
            assert_eq!(body["alert"]["labels"]["namespace"], body["namespace"]);
            assert_eq!(body["alert"]["rule"], "scheduling_pending");
            assert!(matches!(body["namespace"].as_str(), Some("default" | "thecompanytool")));
            assert!(fingerprints.insert(body["alert"]["fingerprint"].as_str().unwrap().to_string()));
            let sig = headers["x-heyo-signature"].to_str().unwrap();
            let t = sig.split(',').next().unwrap().strip_prefix("t=").unwrap().parse().unwrap();
            let raw = serde_json::to_vec(body).unwrap();
            assert_eq!(sig, delivery::signature(b"operator-key", t, &raw).unwrap());
        }
        assert_eq!(metrics.deployment_snapshot("waiting").autoscale.create_failures, 0);
        p.tick_at(now + 45).await;
        // Reload durable alert state with the same host identity. No new firing.
        p.apply(None).await.unwrap();
        let restored = SchedulingAlerts::new(registry.clone(), secrets.clone(), &state, host_name.into());
        restored.attach(metrics);
        restored.apply(Some(cfg.clone())).await.unwrap();
        restored.tick_at(now + 59).await;
        assert_eq!(restored.status().await["deliveries"]["queued"], 0);
        assert_eq!(restored.status().await["deliveries"]["delivered"], 0);
        restored.tick_at(now + 90).await;
        wait_for(|| rx.seen.lock().unwrap().len() == index * 6 + 4).await;
        drop(waiter);
        registry.remove(&minimum.spec.id);
        restored.tick_at(now + 105).await;
        wait_for(|| rx.seen.lock().unwrap().len() == index * 6 + 6).await;
        assert!(rx.seen.lock().unwrap()[index * 6 + 4..].iter().all(|(_, b)| b["status"] == "resolved"));
        restored.apply(None).await.unwrap();
    }
    assert_eq!(fingerprints.len(), 6, "host identity separates the same deployment on three hosts");
}

#[tokio::test]
async fn operator_failures_fire_on_first_sample_and_resolve_after_the_window() {
    use super::operator::SchedulingAlerts;
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(Registry::new(dir.path().join("registry.json")));
    let secrets = Arc::new(SecretStore::new(dir.path().join("secrets.json"), None));
    secrets.put(SecretSpec { id: "hook".into(), namespace: "operators".into(), description: None,
        data: [("key".into(), "key".into())].into(), updated_at: 0 });
    let (rx, url) = receiver(vec![]).await;
    let p = SchedulingAlerts::new(registry.clone(), secrets.clone(), dir.path(), "us4".into());
    let metrics = Arc::new(Metrics::new());
    p.attach(metrics.clone());
    let cfg = json!({"secret_namespace": "operators", "repeat_secs": 0,
        "allow_insecure": true, "allow_private": true,
        "receivers": [{"id": "ops", "url": url, "secret": {"secret": "hook", "key": "key"}}]});
    p.apply(Some(cfg.clone())).await.unwrap();
    for id in ["create", "boot", "timeout", "cold"] {
        registry.upsert(serde_json::from_value(json!({"id": id, "namespace": "customer", "routes": [],
            "vm": {"driver": "firecracker", "port": 8080},
            "scaling": {"min_replicas": 0, "warm_pool": 0, "scale_to_zero_after_secs": 0}})).unwrap());
    }
    metrics.record_create_failure("create", "no disk space");
    metrics.record_boot_error("boot");
    metrics.record_boot_timeout("timeout");
    metrics.record_cold_start_timeout("cold");
    let now = now_secs();
    p.tick_at(now).await;
    wait_for(|| rx.seen.lock().unwrap().len() == 4).await;
    assert!(rx.seen.lock().unwrap().iter().all(|(_, b)| b["alert"]["rule"] == "scheduling_failed" && b["status"] == "firing"));
    p.apply(None).await.unwrap();
    let restarted = SchedulingAlerts::new(registry.clone(), secrets.clone(), dir.path(), "us4".into());
    restarted.attach(Arc::new(Metrics::new()));
    restarted.apply(Some(cfg.clone())).await.unwrap();
    restarted.tick_at(now + 300).await;
    assert_eq!(restarted.status().await["active"], 4, "reset counters are not recovery");
    assert_eq!(restarted.status().await["deliveries"]["queued"], 0, "no duplicate firing or false resolve");
    restarted.tick_at(now + 600).await;
    wait_for(|| rx.seen.lock().unwrap().len() == 8).await;
    assert!(rx.seen.lock().unwrap()[4..].iter().all(|(_, b)| b["status"] == "resolved"));
    restarted.apply(None).await.unwrap();
    // Enabling on a long-running process must not misdate lifetime counters
    // as new failures, even though this evaluator has no baseline sample.
    let late = SchedulingAlerts::new(registry.clone(), secrets.clone(), dir.path().join("late"), "us4".into());
    late.attach(metrics.clone());
    late.apply(Some(cfg.clone())).await.unwrap();
    late.tick_at(now + 3600).await;
    assert_eq!(late.status().await["active"], 0);
    assert_eq!(late.status().await["deliveries"]["queued"], 0);
    late.apply(None).await.unwrap();
    // Corrupt deduplication state must be visible and must not page every
    // customer afresh on each restart or overwrite the file being repaired.
    let state = dir.path().join("scheduling-alerts.json");
    std::fs::write(&state, b"broken").unwrap();
    let broken = SchedulingAlerts::new(registry, secrets, dir.path(), "us4".into());
    broken.attach(metrics);
    broken.apply(Some(cfg.clone())).await.unwrap();
    broken.tick_at(now).await;
    assert!(broken.status().await["state_error"].is_string());
    assert_eq!(broken.status().await["deliveries"]["queued"], 0);
    assert_eq!(std::fs::read(&state).unwrap(), b"broken");
    broken.apply(None).await.unwrap();
    for bad in [json!({}), json!({"secret_namespace": "operators", "receivers": []}),
        { let mut c = cfg.clone(); c["pending_secs"] = json!(0); c },
        { let mut c = cfg.clone(); c["repeat_secs"] = json!(1); c },
        { let mut c = cfg.clone(); c["receivers"][0]["secret"] = Value::Null; c }] {
        assert!(p.validate(&bad).is_err());
    }
}
