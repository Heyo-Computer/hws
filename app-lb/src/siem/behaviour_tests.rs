//! Replays. The first four are the scenarios the design was drawn with: two
//! that attack and two that must not be reported.

use super::*;
use crate::siem::SiemConfig;

const CLIENT: &str = "203.0.113.9";
const T0: i64 = 1_800_000_000_000;

struct Replay {
    analyzer: Analyzer,
    sink: Sink,
    rx: mpsc::Receiver<Observation>,
    findings: Vec<Alert>,
}

struct Req {
    client: &'static str,
    deployment: &'static str,
    method: &'static str,
    target: String,
    status: u16,
    headers: Vec<(&'static str, String)>,
}

fn req(method: &'static str, target: impl Into<String>, status: u16) -> Req {
    Req {
        client: CLIENT,
        deployment: "shop",
        method,
        target: target.into(),
        status,
        headers: Vec::new(),
    }
}

impl Replay {
    fn new(cfg: Config) -> Self {
        let shared = Arc::new(Shared::default());
        let (tx, rx) = mpsc::channel(cfg.queue_capacity);
        let sink = Sink {
            tx,
            shared: shared.clone(),
            key: RandomState::new(),
            queue_share: (cfg.queue_capacity / 4).max(1),
        };
        Self {
            analyzer: Analyzer::new(cfg, true, shared),
            sink,
            rx,
            findings: Vec::new(),
        }
    }

    fn offer(&self, r: &Req) {
        let (path, query) = match r.target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (r.target.as_str(), None),
        };
        let mut headers = http::HeaderMap::new();
        for (n, v) in &r.headers {
            headers.append(*n, v.parse().unwrap());
        }
        let access = Access {
            deployment: Some(r.deployment),
            backend: None,
            method: r.method,
            path,
            host: None,
            status: Some(r.status),
            duration: Duration::from_millis(1),
            bytes: 0,
            client: Some(r.client.to_string()),
            error: None,
        };
        self.sink.observe(&access, query, &headers, None);
    }

    fn send(&mut self, secs: i64, r: Req) {
        self.offer(&r);
        while let Ok(o) = self.rx.try_recv() {
            o.share.queued.fetch_sub(1, Ordering::Relaxed);
            self.findings
                .extend(self.analyzer.score(o, T0 + secs * 1000));
        }
    }

    fn rules(&self) -> Vec<&str> {
        self.findings.iter().map(|a| a.rule).collect()
    }

    fn signals(&self) -> Vec<String> {
        let last = self.findings.last().expect("a finding");
        last.ecs.as_ref().unwrap()["heyo.behaviour.signals"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }
}

fn adaptive(replay: &mut Replay) {
    let export = "/api/orders/export";
    let steps = [
        (0, req("POST", "/login", 200)),
        (8, req("GET", "/openapi.json", 200)),
        (30, req("GET", "/api/orders/1042", 200)),
        (37, req("GET", "/api/orders/1043", 403)),
        (44, req("GET", "/api/orders/1044", 403)),
        (52, req("GET", "/api/orders/1045", 403)),
        (60, req("GET", "/api/orders/1046", 404)),
        (68, req("GET", "/api/orders/1047", 403)),
        (90, req("POST", export, 422)),
        (104, req("POST", format!("{export}?format=csv"), 422)),
        (
            119,
            req("POST", format!("{export}?format=csv&owner=2"), 403),
        ),
        (137, req("POST", format!("{export}?owner[]=2"), 422)),
        (
            158,
            req("POST", format!("{export}?format=csv&owner=2&all=1"), 403),
        ),
        (181, req("PUT", format!("{export}?all=1"), 405)),
        (205, req("POST", format!("{export}?account=2&all=1"), 200)),
    ];
    for (t, mut r) in steps {
        r.headers = vec![
            ("authorization", "Bearer s3cret-token".into()),
            ("user-agent", "Mozilla/5.0".into()),
        ];
        replay.send(t, r);
    }
}

#[test]
fn adaptive_probing_is_reported_as_an_attack_once_it_gets_through() {
    let mut r = Replay::new(Config::default());
    adaptive(&mut r);
    // Watch while it is only trying; the jump comes with the success.
    assert_eq!(r.rules(), ["behaviour.watch", "behaviour.attack"]);
    let last = r.findings.last().unwrap();
    assert_eq!(last.severity, Severity::High);
    assert_eq!(last.client.as_deref(), Some(CLIENT));
    assert_eq!(last.deployment.as_deref(), Some("shop"));
    assert_eq!(last.ts, T0 + 205_000);
    assert_eq!(
        r.signals(),
        ["breakthrough", "client", "discovery", "idwalk", "variation"]
    );
    assert_eq!(
        last.ecs.as_ref().unwrap()["heyo.behaviour.ruleset"],
        RULESET
    );

    // Neither the credential nor a parameter value or name reaches a finding.
    let wire = serde_json::to_string(&r.findings).unwrap();
    for secret in ["s3cret", "csv", "owner"] {
        assert!(!wire.contains(secret), "{secret} in {wire}");
    }
}

#[test]
fn a_wordlist_scanner_is_reported_as_an_attack() {
    let mut r = Replay::new(Config::default());
    let targets = [
        "/.env",
        "/.git/config",
        "/wp-login.php",
        "/admin",
        "/phpmyadmin",
        "/backup.zip",
        "/actuator/env",
        "/server-status",
        "/config.json",
        "/debug",
        "/?q=../../etc/passwd",
        "/?q=../../../etc/shadow",
    ];
    for (t, target) in targets.iter().enumerate() {
        r.send(t as i64, req("GET", *target, 404));
    }
    assert_eq!(r.rules().last(), Some(&"behaviour.attack"));
    assert_eq!(r.signals(), ["decoy", "routes", "signature"]);
}

#[test]
fn a_person_mistyping_forms_is_not_reported() {
    let mut r = Replay::new(Config::default());
    let steps = [
        ("GET", "/", 200),
        ("GET", "/static/app.js", 200),
        ("POST", "/login", 401),
        ("POST", "/login", 200),
        ("GET", "/api/orders", 200),
        ("GET", "/api/orders/1042", 200),
        ("POST", "/api/profile", 422),
        ("POST", "/api/profile", 422),
        ("POST", "/api/profile", 422),
        ("POST", "/api/profile", 200),
        ("GET", "/favicon.ico", 404),
    ];
    for (t, (method, path, status)) in steps.into_iter().enumerate() {
        let mut request = req(method, path, status);
        // Each edit changes the body's length a little.
        request.headers = vec![("content-length", (200 + t).to_string())];
        r.send(t as i64 * 20, request);
    }
    assert!(r.findings.is_empty(), "{:?}", r.rules());
}

#[test]
fn ordinary_use_of_paths_a_scanner_also_likes_is_not_reported() {
    let mut r = Replay::new(Config::default());
    for i in 0..20 {
        for path in ["/wp-login.php", "/wp-admin/index.php", "/config.json"] {
            r.send(i, req("GET", path, 200));
        }
    }
    assert!(r.findings.is_empty(), "{:?}", r.rules());
    // A payload on such a path still counts.
    r.send(30, req("GET", "/wp-login.php?q=../../etc/passwd", 200));
    r.send(31, req("GET", "/wp-login.php?q=../../etc/passwd", 200));
    assert_eq!(r.rules(), ["behaviour.watch"]);
}

#[test]
fn a_broken_integration_retrying_one_request_is_not_reported() {
    let mut r = Replay::new(Config::default());
    for i in 0..200 {
        r.send(i, req("POST", "/api/sync", 422));
    }
    assert!(r.findings.is_empty(), "{:?}", r.rules());
}

#[test]
fn one_family_alone_stays_at_watch() {
    let mut r = Replay::new(Config::default());
    for i in 0..40 {
        r.send(
            i,
            req("GET", format!("/missing-{i}?q=../../etc/passwd"), 200),
        );
    }
    // Signature only, capped at 40.
    assert_eq!(r.rules(), ["behaviour.watch"]);
}

#[test]
fn points_decay_and_a_tier_is_reported_again_afterwards() {
    let mut r = Replay::new(Config::default());
    r.send(0, req("GET", "/.env", 404));
    assert_eq!(r.rules(), ["behaviour.watch"]);
    r.send(1, req("GET", "/.env", 404));
    assert_eq!(
        r.findings.len(),
        1,
        "a tier is reported once while it holds"
    );
    r.send(3_000, req("GET", "/", 200));
    r.send(3_001, req("GET", "/.env", 404));
    assert_eq!(r.rules(), ["behaviour.watch", "behaviour.watch"]);
}

#[test]
fn a_shadow_signal_is_counted_and_adds_nothing() {
    let cfg = Config {
        shadow: parse_shadow("decoy"),
        ..Config::default()
    };
    let mut r = Replay::new(cfg);
    r.send(0, req("GET", "/.env", 404));
    assert!(r.findings.is_empty());
    let stats = Stats(r.analyzer.shared.clone()).snapshot();
    assert_eq!(stats.fired["decoy"], 1);
}

#[test]
fn fresh_credentials_cannot_each_start_from_zero() {
    let mut r = Replay::new(Config::default());
    // Spend the address's distinct-credential allowance, then rotate on.
    for i in 0..40 {
        let mut request = req("GET", format!("/probe-{i}"), 404);
        request.headers = vec![("authorization", format!("Bearer {i}"))];
        r.send(i, request);
    }
    assert_eq!(
        r.analyzer.callers.len(),
        MAX_CREDENTIALS_PER_ADDRESS as usize + 1
    );
    // The rest accumulate as one caller, up to the route sweep's cap.
    let shared = r
        .analyzer
        .callers
        .iter()
        .find(|(k, _)| k.credential == 0)
        .unwrap()
        .1;
    assert_eq!(shared.requests, 32);
    assert!(shared.points[S::Routes as usize] > 19.0);
}

#[test]
fn session_cookies_tell_callers_apart_and_other_cookies_do_not() {
    let r = Replay::new(Config::default());
    let cred = |cookie: &str, own: Option<&str>| {
        let mut h = http::HeaderMap::new();
        h.insert(http::header::COOKIE, cookie.parse().unwrap());
        r.sink.credential(&h, own)
    };
    assert_eq!(cred("theme=dark", None), 0);
    assert_ne!(cred("a=1; sessionid=abc", None), 0);
    assert_eq!(
        cred("sessionid=abc", None),
        cred("a=2; sessionid=abc", None)
    );
    assert_eq!(cred("mine=abc", None), 0);
    assert_ne!(cred("mine=abc", Some("mine")), 0);
}

#[test]
fn a_full_queue_drops_and_counts_per_deployment() {
    let r = Replay::new(Config {
        queue_capacity: 8,
        ..Config::default()
    });
    for _ in 0..10 {
        r.offer(&req("GET", "/", 200));
    }
    let mut quiet = req("GET", "/", 200);
    quiet.deployment = "quiet";
    r.offer(&quiet);
    let stats = Stats(r.sink.shared.clone());
    // One deployment gets a quarter of the queue, so the other still fits.
    assert_eq!(stats.missed("shop"), 8);
    assert_eq!(stats.missed("quiet"), 0);
    assert_eq!(stats.snapshot().dropped, 8);
}

#[test]
fn a_full_caller_table_refuses_new_callers_and_keeps_live_ones() {
    let mut r = Replay::new(Config {
        max_callers: 8,
        ..Config::default()
    });
    for (i, client) in ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
        .into_iter()
        .enumerate()
    {
        let mut request = req("GET", "/", 200);
        request.client = client;
        r.send(i as i64, request);
    }
    assert_eq!(r.analyzer.callers.len(), 2);
    assert_eq!(Stats(r.analyzer.shared.clone()).missed("shop"), 1);
    // Once idle, their room is given back.
    r.analyzer.prune(T0 + 10_000_000);
    assert!(r.analyzer.callers.is_empty());
    assert!(r.analyzer.per_deployment.is_empty());
}

#[test]
fn object_ids_are_templated_and_words_are_not() {
    for (path, expected) in [
        ("/api/orders/1042", "/api/orders/{id}"),
        ("/u/0b9f4c1e-9a2d-4f5e-8c3b-1d2e3f4a5b6c/x", "/u/{id}/x"),
        ("/api/v2/export", "/api/v2/export"),
        ("/decade/facade", "/decade/facade"),
    ] {
        assert_eq!(template(path).0, expected);
    }
}

#[test]
fn configuration_rejects_what_would_misfire() {
    assert_eq!(parse_tiers("10,20,30"), Some([10.0, 20.0, 30.0]));
    for bad in ["", "0,1,2", "30,20,10", "1,2", "1,2,inf", "a,b,c"] {
        assert_eq!(parse_tiers(bad), None, "{bad:?}");
    }
    let points = parse_points("decoy=50,nope=1,idwalk=-1", Config::default().points);
    assert_eq!(points[S::Decoy as usize], 50.0);
    assert_eq!(points[S::IdWalk as usize], 6.0);
}

/// Through the real queue and service, into the ring `GET /security` reads.
#[tokio::test]
async fn findings_reach_the_alert_ring() {
    let siem = crate::siem::from_env(None, Arc::from("lb"), None).expect("on by default");
    let (engine, _) = siem.behaviour.expect("on by default");
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let access = Access {
        deployment: Some("shop"),
        backend: None,
        method: "GET",
        path: "/.env",
        host: None,
        status: Some(404),
        duration: Duration::from_millis(1),
        bytes: 0,
        client: Some(CLIENT.to_string()),
        error: None,
    };
    siem.sink
        .observe_behaviour(&access, None, &http::HeaderMap::new(), None);
    let ring = siem.ring.clone();
    let task = tokio::spawn(async move { engine.start(shutdown).await });
    for _ in 0..200 {
        if ring.len() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.send(true).unwrap();
    task.await.unwrap();
    assert_eq!(ring.recent(1)[0].rule, "behaviour.watch");
}

#[test]
fn every_behaviour_rule_has_a_response() {
    let mut r = Replay::new(Config::default());
    adaptive(&mut r);
    for alert in &r.findings {
        let response = crate::siem::respond(alert);
        assert!(response.caveat.is_some());
        assert_eq!(
            response.actions.len(),
            1,
            "a block scoped to the deployment"
        );
    }
    // The ring keeps behaviour findings on a budget of their own.
    let ring = AlertRing::new(
        &SiemConfig {
            max_alerts_per_min: 1,
            ..SiemConfig::from_env()
        },
        Default::default(),
    );
    assert!(ring.raise(r.findings[0].clone(), T0).is_some());
    let other = finding(T0, "web.sqli", Severity::High, None, "x".into());
    assert!(ring.raise(other, T0).is_some());
}
