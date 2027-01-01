//! Tails the daemon's native per-sandbox log streams.
//!
//! Historically this collector could only receive what an application pushed
//! itself: the daemon's log store held nothing but `execute_command` output, so
//! a `start_command`'s stdout went to a file inside the guest and died there.
//! The daemon now captures each sandbox's serial console and its start
//! command's stdout/stderr natively and serves them — 1000-entry backlog plus
//! live follow — over a WebSocket at `GET /sandboxes/:id/logs/stream`. This
//! module drinks from that: every line a managed VM prints lands here with
//! zero guest cooperation, no shipper, no ingest token inside the guest.
//!
//! # Fleets
//!
//! In a fleet the poll lists every member's deployments, but the daemon this
//! process is pointed at runs only this host's sandboxes. Another member's VM
//! is tailed through app-lb instead — `GET /deployments/:id/vms/:sandbox/
//! logs/stream`, which app-lb's fleet layer forwards to the member running the
//! VM, whose app-lb relays its own daemon's stream. The frames are the
//! daemon's, unchanged, so everything below applies to both.
//!
//! Which sandboxes to tail comes from the app-lb poll, because app-lb is the
//! authority on which VM serves which deployment — the daemon knows sandboxes,
//! not deployments. A backend the poller stops reporting gets its tailer
//! stopped; one it starts reporting gets one spawned. The push paths in
//! `ingest` remain for applications that emit structured records; an app that
//! both prints to stdout *and* pushes the same lines will store them twice,
//! under different `source` values.
//!
//! # Reconnects and duplicates
//!
//! The stream carries no cursor, only a count-based backlog, and timestamps
//! have one-second precision. On the first attach we ask for the daemon's full
//! backlog (it caps at 1000) so boot lines predating this process are kept; on
//! reconnect we ask for a small backlog to cover the gap and drop replayed
//! frames we have already stored, recognised by (timestamp, source, message)
//! against a ring of recent lines. Only the replayed prefix is deduplicated —
//! a live application legitimately printing the same line twice in one second
//! must not lose the second copy. Across an app-obs restart the ring is empty,
//! so up to one backlog of duplicates can be stored; that trade goes the same
//! way every trade here goes: prefer a duplicate line to a lost one.

use crate::ingest::Sink;
use crate::sources::VmTarget;
use crate::store::schema::{LogRecord, Record};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;

/// First attach replays everything the daemon holds; its store caps at 1000
/// per sandbox, so this asks for all of it.
const FIRST_BACKLOG: usize = 1000;

/// Reconnect replay depth. Covers the lines printed during a short disconnect;
/// anything the sandbox printed beyond this during an outage is lost, which is
/// this codebase's standing trade against complexity.
const RECONNECT_BACKLOG: usize = 200;

/// How many recently-stored lines the dedup ring remembers. Must comfortably
/// exceed [`RECONNECT_BACKLOG`], or a replayed frame could outlive the memory
/// of its first delivery.
const SEEN_CAP: usize = 1024;

/// Reconnect backoff bounds. The floor keeps a crash-looping sandbox from
/// being hammered; the ceiling keeps a recovered daemon from being ignored.
const BACKOFF_FLOOR: Duration = Duration::from_secs(2);
const BACKOFF_CEIL: Duration = Duration::from_secs(30);

// The ingress can time out the client-to-server direction after 60s even
// while the server is sending log lines. Ping independently of incoming data.
const HEARTBEAT: Duration = Duration::from_secs(20);

#[derive(Default, serde::Serialize)]
pub struct StreamStats {
    targets: AtomicU64,
    connected: AtomicU64,
    connections_total: AtomicU64,
    retries_total: AtomicU64,
    failures_total: AtomicU64,
    heartbeat_timeouts_total: AtomicU64,
    pongs_total: AtomicU64,
}

// Reconciliation aborts tasks, so ordinary exit-path decrements would leak.
struct Gauge<'a>(&'a AtomicU64);

impl<'a> Gauge<'a> {
    fn enter(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Relaxed);
        Self(counter)
    }
}

impl Drop for Gauge<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

/// How often the manager wakes without a snapshot change, to respawn a tailer
/// task that died (a panic — disconnects are handled inside the task).
const REAP_INTERVAL: Duration = Duration::from_secs(30);

/// One frame off the daemon's stream. Mirrors the daemon's `LogEntry`
/// serialisation: epoch seconds, lowercase source and level. Only the fields
/// consumed here are declared, so the daemon can add to its frames without
/// breaking this.
#[derive(Debug, Deserialize)]
struct WireEntry {
    /// Epoch **seconds** — the daemon's wire precision for log timestamps.
    timestamp: u64,
    /// `stdout`, `stderr`, or `console`.
    source: String,
    #[serde(default)]
    level: Option<String>,
    message: String,
}

/// Old daemons prioritize the word `error` anywhere over the logger's
/// declared level. Restrict the override to recognizable log headers.
pub(crate) fn declared_level(message: &str, payload: Option<&serde_json::Value>) -> Option<&'static str> {
    fn canonical(token: &str) -> Option<&'static str> {
        match token.trim().to_ascii_lowercase().as_str() {
            "trace" | "debug" => Some("debug"),
            "info" => Some("info"),
            "warn" | "warning" => Some("warning"),
            "err" | "error" | "fatal" | "panic" | "critical" => Some("error"),
            _ => None,
        }
    }
    if let Some(json) = payload {
        return ["level", "severity"].iter().find_map(|k| canonical(json.get(*k)?.as_str()?));
    }
    static HEADER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"(?ix)^\s*(?:\x1b\[[0-9;]*m\s*)*",
            r"(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)(?:\x1b\[[0-9;]*m)*\s+)?",
            r#"(?:\x1b\[[0-9;]*m\s*)*(?:(?:level|severity)=)?[\["]?"#,
            r#"(trace|debug|info|warn(?:ing)?|err(?:or)?|fatal|panic|critical)[\]"]?(?:\s|:|\x1b|$)"#,
        )).unwrap()
    });
    canonical(&HEADER.captures(message)?[1])
}

impl WireEntry {
    fn into_record(self, deployment: &str, backend: &str) -> Record {
        let mut payload = if self.message.trim_start().starts_with(['{', '[']) {
            serde_json::from_str::<serde_json::Value>(&self.message).ok()
        } else {
            None
        };
        if let Some(value) = &mut payload {
            crate::ingest::redact(value);
        }
        let correlation = crate::store::schema::Correlation::default()
            .resolve(payload.as_ref())
            .resolve(payload.as_ref().and_then(|v| v.get("fields")));
        Record::Log(LogRecord {
            level_resolved: true,
            target: None,
            correlation,
            ts_millis: (self.timestamp as i64).saturating_mul(1000),
            deployment: deployment.to_string(),
            backend: Some(backend.to_string()),
            source: self.source,
            level: declared_level(&self.message, payload.as_ref()).map(str::to_owned).or(self.level),
            // Keep the full searchable line once, including structured fields.
            message: payload.map(|v| v.to_string()).unwrap_or(self.message),
            fields: None,
            host: None,
            namespace: None,
        })
    }

    /// Identity for reconnect dedup. A hash rather than the strings themselves
    /// so the ring costs 8 bytes a line; a collision drops an innocent line at
    /// hash-collision odds, which loses to actual disk errors.
    fn dedup_key(&self) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.timestamp.hash(&mut hasher);
        self.source.hash(&mut hasher);
        self.message.hash(&mut hasher);
        hasher.finish()
    }
}

/// FIFO set of recently-stored line identities.
struct SeenRing {
    order: VecDeque<u64>,
    set: HashSet<u64>,
    cap: usize,
}

impl SeenRing {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::with_capacity(cap),
            set: HashSet::with_capacity(cap),
            cap,
        }
    }

    fn contains(&self, key: u64) -> bool {
        self.set.contains(&key)
    }

    fn insert(&mut self, key: u64) {
        if !self.set.insert(key) {
            return; // already present; keep its original eviction position
        }
        self.order.push_back(key);
        if self.order.len() > self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
    }
}

/// A server that speaks the daemon's log stream protocol: the daemon itself,
/// or app-lb relaying another fleet member's.
#[derive(Debug, Clone)]
pub struct Upstream {
    /// `ws://` or `wss://`, no trailing slash.
    base: String,
    ping_interval: Duration,
    /// The whole `Authorization` header value, when one is needed.
    authorization: Option<Arc<String>>,
}

impl Upstream {
    /// The daemon. `token` is its bearer, needed when it runs with
    /// `JWT_SECRET` set.
    pub fn daemon(base_url: &str, token: Option<String>) -> Self {
        Self {
            base: http_to_ws(base_url.trim_end_matches('/')),
            ping_interval: HEARTBEAT,
            authorization: token.map(|t| Arc::new(format!("Bearer {t}"))),
        }
    }

    /// app-lb uses the same credentials as the metrics poll. A service bearer
    /// token takes precedence over the legacy Basic credentials.
    pub fn applb(base_url: &str, user: Option<String>, password: Option<String>, token: Option<String>) -> Self {
        let authorization = token.map(|token| Arc::new(format!("Bearer {token}"))).or_else(|| password.map(|password| {
            let user = user.unwrap_or_else(|| "admin".into());
            Arc::new(format!("Basic {}", base64(format!("{user}:{password}").as_bytes())))
        }));
        Self { base: http_to_ws(base_url.trim_end_matches('/')), ping_interval: HEARTBEAT, authorization }
    }
}

/// Owns one tailer task per live VM backend and reconciles them against the
/// target set the app-lb poller publishes.
pub struct Tailers {
    /// This host's daemon, absent when all managed guests use the relay.
    daemon: Option<Upstream>,
    /// app-lb, for sandboxes another fleet member runs.
    relay: Upstream,
    targets: tokio::sync::watch::Receiver<Vec<VmTarget>>,
    sink: Sink,
}

struct RunningTailer {
    deployment: String,
    host: Option<String>,
    task: tokio::task::JoinHandle<()>,
}

impl Tailers {
    pub fn new(
        daemon: Option<Upstream>,
        relay: Upstream,
        targets: tokio::sync::watch::Receiver<Vec<VmTarget>>,
        sink: Sink,
    ) -> Self {
        Self { daemon, relay, targets, sink }
    }

    /// Where `target`'s stream is read from, and the path that names it there.
    fn route(&self, target: &VmTarget) -> (Upstream, String) {
        match (&target.host, &self.daemon) {
            (None, Some(daemon)) => (daemon.clone(), format!("/sandboxes/{}/logs/stream", target.backend)),
            _ => (
                self.relay.clone(),
                format!("/deployments/{}/vms/{}/logs/stream", target.deployment, target.backend),
            ),
        }
    }

    /// Reconcile until the target publisher goes away (process shutdown).
    pub async fn run(mut self) {
        let mut running: HashMap<String, RunningTailer> = HashMap::new();

        loop {
            let wanted: HashMap<String, VmTarget> = self
                .targets
                .borrow_and_update()
                .iter()
                // The deployment-scoped relay cannot name unmanaged guests.
                .filter(|t| self.daemon.is_some() || t.deployment != super::applb::UNMANAGED_DEPLOYMENT)
                .map(|t| (t.backend.clone(), t.clone()))
                .collect();

            // Stop what is no longer wanted (or moved deployments, which makes
            // its stored attribution wrong, or moved hosts, which makes its
            // route wrong), and forget tasks that died so the spawn pass below
            // restarts them.
            running.retain(|backend, tailer| {
                let keep = wanted
                    .get(backend)
                    .is_some_and(|t| t.deployment == tailer.deployment && t.host == tailer.host)
                    && !tailer.task.is_finished();
                if !keep {
                    tailer.task.abort();
                }
                keep
            });

            for (backend, target) in wanted {
                if running.contains_key(&backend) {
                    continue;
                }
                let (upstream, path) = self.route(&target);
                tracing::info!(sandbox = %backend, deployment = %target.deployment,
                    relay = self.daemon.is_none() || target.host.is_some(), "tailing sandbox logs");
                let task = tokio::spawn(tail(
                    upstream,
                    path,
                    target.deployment.clone(),
                    backend.clone(),
                    self.sink.clone(),
                ));
                running.insert(
                    backend,
                    RunningTailer { deployment: target.deployment, host: target.host, task },
                );
            }

            // Sleep until the snapshot changes, waking periodically to respawn
            // panicked tasks. A closed channel means the poller — and with it
            // the process — is going down.
            match tokio::time::timeout(REAP_INTERVAL, self.targets.changed()).await {
                Ok(Err(_)) => break,
                Ok(Ok(())) | Err(_) => {}
            }
        }

        for (_, tailer) in running {
            tailer.task.abort();
        }
    }
}

/// Stream one sandbox's logs forever, reconnecting with backoff. Ends only by
/// abort from the manager.
async fn tail(
    upstream: Upstream,
    path: String,
    deployment: String,
    backend: String,
    sink: Sink,
) {
    let mut backlog = FIRST_BACKLOG;
    let mut seen = SeenRing::new(SEEN_CAP);
    let mut delay = BACKOFF_FLOOR;
    let stats = sink.stats();
    let _target = Gauge::enter(&stats.log_streams.targets);

    loop {
        let started = tokio::time::Instant::now();
        let result = stream_once(&upstream, &path, &deployment, &backend, backlog, &mut seen, &sink).await;
        if result.is_err() {
            // The collector tails itself. Per-attempt logs would feed its own
            // failures back into application search on every retry.
            stats.log_streams.failures_total.fetch_add(1, Relaxed);
        }
        if matches!(result, Ok(n) if n > 0) || started.elapsed() >= HEARTBEAT * 2 {
            delay = BACKOFF_FLOOR;
        }
        // Whatever the daemon replays next time overlaps what we stored; the
        // seen-ring drops the overlap.
        backlog = RECONNECT_BACKLOG;
        tokio::time::sleep(delay).await;
        stats.log_streams.retries_total.fetch_add(1, Relaxed);
        delay = (delay * 2).min(BACKOFF_CEIL);
    }
}

type StreamError = Box<dyn std::error::Error + Send + Sync>;

/// One connection: attach, drain frames into the sink until the peer closes.
/// Returns how many text frames arrived, so the caller can tell a healthy
/// stream that ended from a connect that never got anywhere.
async fn stream_once(
    upstream: &Upstream,
    path: &str,
    deployment: &str,
    backend: &str,
    backlog: usize,
    seen: &mut SeenRing,
    sink: &Sink,
) -> Result<u64, StreamError> {
    let url = format!("{}{}?backlog={}", upstream.base, path, backlog);
    let mut request = url.into_client_request()?;
    if let Some(authorization) = &upstream.authorization {
        request.headers_mut().insert(
            tokio_tungstenite::tungstenite::http::header::AUTHORIZATION,
            authorization.as_str().parse()?,
        );
    }

    let (mut socket, _) = tokio::time::timeout(HEARTBEAT, connect_async(request)).await??;
    let stats = sink.stats();
    let _connected = Gauge::enter(&stats.log_streams.connected);
    stats.log_streams.connections_total.fetch_add(1, Relaxed);
    let mut heartbeat = tokio::time::interval(upstream.ping_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut awaiting_pong = false;

    let mut frames = 0u64;
    // The server sends the backlog replay first, then live frames, with no
    // marker between them. Dedup-check exactly the first `backlog` frames:
    // every replayed frame is inside that prefix, and the few live frames that
    // may also fall in it are only dropped if they collide with a stored
    // (second, source, message) — the documented trade.
    let mut replay_left = backlog;

    loop {
        let message = tokio::select! {
            _ = heartbeat.tick() => {
                if awaiting_pong {
                    stats.log_streams.heartbeat_timeouts_total.fetch_add(1, Relaxed);
                    return Err("log stream heartbeat expired".into());
                }
                tokio::time::timeout(HEARTBEAT, socket.send(Message::Ping(Vec::new()))).await??;
                awaiting_pong = true;
                continue;
            }
            frame = socket.next() => match frame {
                Some(frame) => frame,
                None => break,
            },
        };
        match message? {
            Message::Text(text) => {
                frames += 1;
                // A frame this process can't parse is a daemon newer than it;
                // skip the frame rather than the stream.
                let Ok(entry) = serde_json::from_str::<WireEntry>(text.as_ref()) else {
                    continue;
                };
                let key = entry.dedup_key();
                if replay_left > 0 {
                    replay_left -= 1;
                    if seen.contains(key) {
                        continue;
                    }
                }
                seen.insert(key);
                sink.send(entry.into_record(deployment, backend));
            }
            Message::Close(_) => break,
            Message::Pong(payload) if awaiting_pong && payload.is_empty() => {
                awaiting_pong = false;
                stats.log_streams.pongs_total.fetch_add(1, Relaxed);
            }
            // Pings are answered by tungstenite itself; binary frames are not
            // part of this protocol.
            _ => {}
        }
    }

    Ok(frames)
}

/// Standard, padded base64 — enough for a Basic header, without a dependency.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The daemon URL is configured as `http(s)://`, the same string every other
/// client uses; the stream endpoint needs the WebSocket scheme.
fn http_to_ws(base_url: &str) -> String {
    if let Some(rest) = base_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base_url.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_entries_parse_the_daemon_frame_shape() {
        // What the daemon actually sends: epoch seconds, lowercase enums,
        // level omitted when unknown.
        let entry: WireEntry = serde_json::from_str(
            r#"{"timestamp":1785260096,"source":"stderr","level":"error","message":"boom"}"#,
        )
        .unwrap();
        assert_eq!(entry.timestamp, 1_785_260_096);
        assert_eq!(entry.source, "stderr");
        assert_eq!(entry.level.as_deref(), Some("error"));

        for (message, expected) in [
            ("\x1b[2m2027-01-01T22:55:49.064683Z\x1b[0m \x1b[34mDEBUG\x1b[0m app_obs: error=IO error", "debug"),
            (r#"{"level":"info","message":"error count"}"#, "info"),
            ("[WARN] upstream returned an error", "warning"),
            ("request failed: DEBUG response", "error"),
        ] {
            let entry = WireEntry { timestamp: 1, source: "stdout".into(), level: Some("error".into()), message: message.into() };
            let Record::Log(record) = entry.into_record("demo", "sb-abc") else { unreachable!() };
            assert_eq!(record.level.as_deref(), Some(expected));
        }

        let bare: WireEntry =
            serde_json::from_str(r#"{"timestamp":1,"source":"console","message":"[    0.0] Linux"}"#)
                .unwrap();
        assert_eq!(bare.level, None);
    }

    #[test]
    fn records_carry_the_deployment_and_backend_the_poller_knew() {
        let entry = WireEntry {
            timestamp: 1785260096,
            source: "stdout".into(),
            level: None,
            message: r#"{"deployment":"spoof","backend":"wrong","trace_id":"4BF92F3577B34DA6A3CE929D0E0E4736","fields":{"span_id":"0000000000000000","request_id":"Req-A","x-api-key":"private"}}"#.into(),
        };
        let Record::Log(record) = entry.into_record("demo", "sb-abc") else {
            panic!("expected a log record");
        };
        assert_eq!(record.deployment, "demo");
        assert_eq!(record.backend.as_deref(), Some("sb-abc"));
        assert_eq!(record.ts_millis, 1_785_260_096_000, "seconds became millis");
        assert_eq!(record.source, "stdout");
        assert_eq!(record.correlation.trace_id.as_deref(), Some("4bf92f3577b34da6a3ce929d0e0e4736"));
        assert!(record.correlation.span_id.is_none());
        assert_eq!(record.correlation.request_id.as_deref(), Some("Req-A"));
        assert!(record.fields.is_none());
        assert!(record.message.contains("Req-A") && !record.message.contains("private"));
    }

    #[test]
    fn the_seen_ring_evicts_oldest_first_and_tolerates_reinsertion() {
        let mut ring = SeenRing::new(2);
        ring.insert(1);
        ring.insert(1); // must not occupy a second slot
        ring.insert(2);
        assert!(ring.contains(1) && ring.contains(2));
        ring.insert(3);
        assert!(!ring.contains(1), "oldest evicted");
        assert!(ring.contains(2) && ring.contains(3));
    }

    #[test]
    fn unparseable_base_urls_pass_through_and_fail_at_connect() {
        assert_eq!(http_to_ws("http://127.0.0.1:34099"), "ws://127.0.0.1:34099");
        assert_eq!(http_to_ws("https://host"), "wss://host");
        // Not this function's job to validate; the connect error names the
        // string the operator actually configured.
        assert_eq!(http_to_ws("garbage"), "garbage");
    }

    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            ("admin:pa:ss", "YWRtaW46cGE6c3M="),
        ] {
            assert_eq!(base64(input.as_bytes()), expected, "{input:?}");
        }
    }

    #[test]
    fn upstreams_carry_their_own_credentials() {
        let daemon = Upstream::daemon("http://127.0.0.1:34099/", Some("tok".into()));
        assert_eq!(daemon.base, "ws://127.0.0.1:34099");
        assert_eq!(daemon.authorization.as_deref().map(String::as_str), Some("Bearer tok"));

        let applb = Upstream::applb("http://127.0.0.1:9090", None, Some("pw".into()), None);
        assert_eq!(applb.authorization.as_deref().map(String::as_str), Some("Basic YWRtaW46cHc="));
        // No password, no header: app-lb's gate is off.
        assert!(Upstream::applb("http://x", Some("u".into()), None, None).authorization.is_none());
    }

    fn tailers() -> Tailers {
        let (_tx, rx) = tokio::sync::watch::channel(Vec::new());
        let (sink, _rx) = Sink::new(1);
        Tailers::new(
            Some(Upstream::daemon("http://daemon:34099", None)),
            Upstream::applb("http://applb:9090", None, None, None),
            rx,
            sink,
        )
    }

    #[test]
    fn this_hosts_sandboxes_go_to_the_daemon_and_others_through_app_lb() {
        let mut tailers = tailers();
        let local = VmTarget { deployment: "web".into(), backend: "sb-1".into(), host: None };
        let (upstream, path) = tailers.route(&local);
        assert_eq!(upstream.base, "ws://daemon:34099");
        assert_eq!(path, "/sandboxes/sb-1/logs/stream");

        tailers.daemon = None;
        let (upstream, path) = tailers.route(&local);
        assert_eq!(upstream.base, "ws://applb:9090");
        assert_eq!(path, "/deployments/web/vms/sb-1/logs/stream");

        let remote = VmTarget { host: Some("us4".into()), ..local };
        let (upstream, path) = tailers.route(&remote);
        assert_eq!(upstream.base, "ws://applb:9090");
        assert_eq!(path, "/deployments/web/vms/sb-1/logs/stream");
    }

    #[tokio::test]
    async fn the_relay_is_asked_by_deployment_with_service_credentials() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        for token in [None, Some("collector-token".to_string())] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut seen_tx = Some(seen_tx);
                let callback = |req: &Request, resp: Response| {
                    let auth = req.headers().get("authorization").map(|v| v.to_str().unwrap().to_string());
                    seen_tx.take().unwrap().send((req.uri().to_string(), auth)).unwrap();
                    Ok(resp)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, callback).await.unwrap();
                socket
                    .send(Message::Text(r#"{"timestamp":1,"source":"stdout","message":"far away"}"#.into()))
                    .await
                    .unwrap();
                socket.close(None).await.ok();
            });

            let relay = Upstream::applb(&format!("http://{addr}"), Some("ops".into()), Some("pw".into()), token.clone());
            let (sink, mut rx) = Sink::new(8);
            let mut seen = SeenRing::new(SEEN_CAP);
            let frames = stream_once(&relay, "/deployments/web/vms/sb-1/logs/stream", "web", "sb-1", 1000, &mut seen, &sink)
                .await
                .unwrap();
            assert_eq!(frames, 1);

            let (uri, auth) = seen_rx.await.unwrap();
            assert_eq!(uri, "/deployments/web/vms/sb-1/logs/stream?backlog=1000");
            assert_eq!(auth.as_deref(), Some(if token.is_some() { "Bearer collector-token" } else { "Basic b3BzOnB3" }));
            let Ok(Record::Log(log)) = rx.try_recv() else { panic!("expected the relayed line") };
            assert_eq!((log.deployment.as_str(), log.backend.as_deref()), ("web", Some("sb-1")));
        }
    }

    #[tokio::test]
    async fn heartbeat_keeps_a_one_way_stream_alive_and_detects_a_silent_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (sink, _rx) = Sink::new(8);
        let stats = sink.stats();
        let streams = &stats.log_streams;
        let mut upstream = Upstream::daemon(&url, None);
        upstream.ping_interval = Duration::from_millis(250);
        let task = tokio::spawn(tail(upstream, "/logs".into(), "web".into(), "sb-1".into(), sink));
        let (stream, _) = listener.accept().await.unwrap();
        let mut server = tokio_tungstenite::accept_async(stream).await.unwrap();
        // Simulate an ingress with a client-read deadline, even as the
        // application continues sending data in the opposite direction.
        for n in 1..=5 {
            let ping = tokio::time::timeout(Duration::from_millis(750), async {
                loop {
                    tokio::select! {
                        msg = server.next() => return msg,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {
                            server.send(Message::Text(r#"{"timestamp":1,"source":"stdout","message":"line"}"#.into())).await.unwrap();
                        }
                    }
                }
            }).await.unwrap();
            assert!(matches!(ping, Some(Ok(Message::Ping(_)))));
            if n == 5 { break; } // Withhold the last automatic pong.
            server.flush().await.unwrap();
        }
        assert_eq!(streams.connections_total.load(Relaxed), 1);
        assert_eq!(streams.connected.load(Relaxed), 1);
        assert_eq!(streams.pongs_total.load(Relaxed), 4);
        let mut byte = [0];
        let closed = tokio::time::timeout(Duration::from_secs(1),
            tokio::io::AsyncReadExt::read(server.get_mut(), &mut byte)).await.unwrap();
        assert_eq!(closed.unwrap(), 0);
        assert_eq!(streams.failures_total.load(Relaxed), 1);
        assert_eq!(streams.heartbeat_timeouts_total.load(Relaxed), 1);
        assert_eq!(streams.connected.load(Relaxed), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(streams.targets.load(Relaxed), 0);
    }

    /// A stand-in daemon: accepts one WebSocket, sends the given frames, then
    /// closes.
    async fn serve_frames(frames: Vec<String>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            for frame in frames {
                socket.send(Message::Text(frame.into())).await.unwrap();
            }
            socket.close(None).await.ok();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn a_stream_lands_in_the_sink_with_replay_dedup() {
        let line = |n: u64| {
            format!(r#"{{"timestamp":{n},"source":"stdout","message":"line {n}"}}"#)
        };

        // First connection: two lines, both new.
        let (sink, mut rx) = Sink::new(64);
        let mut seen = SeenRing::new(SEEN_CAP);
        let url = serve_frames(vec![line(1), line(2)]).await;
        let frames = stream_once(&Upstream::daemon(&url, None), "/sandboxes/sb-abc/logs/stream", "demo", "sb-abc", 100, &mut seen, &sink)
            .await
            .unwrap();
        assert_eq!(frames, 2);

        // Reconnect: the daemon replays line 2, then delivers a new line 3.
        let url = serve_frames(vec![line(2), line(3)]).await;
        let frames = stream_once(&Upstream::daemon(&url, None), "/sandboxes/sb-abc/logs/stream", "demo", "sb-abc", 100, &mut seen, &sink)
            .await
            .unwrap();
        assert_eq!(frames, 2, "the duplicate frame still arrived on the wire");

        // ...but only three records were stored.
        let mut messages = Vec::new();
        while let Ok(record) = rx.try_recv() {
            let Record::Log(log) = record else { panic!() };
            messages.push(log.message);
        }
        assert_eq!(messages, vec!["line 1", "line 2", "line 3"]);
    }

    #[tokio::test]
    async fn live_frames_beyond_the_replay_window_are_never_deduplicated() {
        // backlog=1 marks only the first frame as replay. The two identical
        // frames after it are live — an app printing the same line twice —
        // and both must be kept.
        let repeated = r#"{"timestamp":9,"source":"stdout","message":"tick"}"#.to_string();
        let (sink, mut rx) = Sink::new(64);
        let mut seen = SeenRing::new(SEEN_CAP);
        seen.insert(
            serde_json::from_str::<WireEntry>(&repeated)
                .unwrap()
                .dedup_key(),
        );

        let url = serve_frames(vec![repeated.clone(), repeated.clone(), repeated]).await;
        stream_once(&Upstream::daemon(&url, None), "/sandboxes/sb-abc/logs/stream", "demo", "sb-abc", 1, &mut seen, &sink)
            .await
            .unwrap();

        let mut stored = 0;
        while rx.try_recv().is_ok() {
            stored += 1;
        }
        assert_eq!(stored, 2, "replayed copy dropped, live copies kept");
    }
}
