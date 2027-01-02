//! Getting records in.
//!
//! # Why push exists, and why it binds every interface
//!
//! Push was originally the only way to get application logs at all — the
//! daemon's log store used to hold nothing but `execute_command` output. The
//! daemon now streams a sandbox's console and start-command output natively
//! (see `sources::heyvm`), so push remains for what the console never sees:
//! records with application-authored levels and structured fields.
//!
//! Each microVM sits on its own /30 — the host is at `guest_ip - 1` — so there
//! is no single address every guest could be pointed at. Guests instead send to
//! their **default gateway**, which is always this host on their subnet, and we
//! bind `0.0.0.0` so we are reachable on all of them.
//!
//! # Dropping is a feature
//!
//! Everything funnels through one bounded queue. When it is full, records are
//! dropped and counted; they are never allowed to block the sender. A customer's
//! application must not stall because the collector fell behind, so losing
//! telemetry is always the correct trade against applying backpressure.
//!
//! # Attribution and the install gate
//!
//! The sink is also the one place every record passes, whatever its source, so
//! it is where the namespace is stamped and where a namespace that has not
//! installed the obs plugin is turned away. See [`crate::namespaces`].

pub mod http;
pub mod syslog;

use crate::namespaces::{CATALOG, Directory, target_index};
use crate::store::schema::Record;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};

pub struct Queued {
    pub payload: Box<[u8]>,
    pub ack: Option<oneshot::Sender<()>>,
    _budget: OwnedSemaphorePermit,
}

// Tests for individual producers inspect records without starting a disk writer.
#[cfg(test)]
pub struct TestReceiver(mpsc::Receiver<Queued>);

#[cfg(test)]
impl TestReceiver {
    pub async fn recv(&mut self) -> Option<Record> {
        self.0.recv().await.map(|q| serde_json::from_slice(&q.payload).unwrap())
    }

    pub fn try_recv(&mut self) -> Result<Record, mpsc::error::TryRecvError> {
        self.0.try_recv().map(|q| serde_json::from_slice(&q.payload).unwrap())
    }
}

pub fn redact(value: &mut serde_json::Value) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            for (key, field) in map {
                let normalized: String = key.chars().filter(char::is_ascii_alphanumeric)
                    .map(|c| c.to_ascii_lowercase()).collect();
                if ["password", "passwd", "secret", "token", "cookie", "authorization", "apikey", "privatekey"]
                    .iter().any(|name| normalized.contains(*name))
                {
                    *field = Value::String("[REDACTED]".into());
                } else {
                    redact(field);
                }
            }
        }
        Value::Array(values) => values.iter_mut().for_each(redact),
        _ => {}
    }
}

pub fn redact_message(message: String) -> String {
    if message.trim_start().starts_with(['{', '[']) {
        if let Ok(mut value) = serde_json::from_str(&message) {
            redact(&mut value);
            return value.to_string();
        }
    }
    message
}

/// The write end of the ingest queue, shared by every source.
#[derive(Clone)]
pub struct Sink {
    tx: mpsc::Sender<Queued>,
    budget: Arc<Semaphore>,
    queue_bytes: u32,
    stats: Arc<Stats>,
    /// Stamps the namespace and applies the install gate. `None` writes every
    /// record unattributed, which only tests want.
    directory: Option<Arc<Directory>>,
}

#[derive(Default)]
pub struct Stats {
    pub log_streams: crate::sources::heyvm::StreamStats,
    pub accepted: AtomicU64,
    pub dropped: AtomicU64,
    pub wal_bytes: AtomicU64,
    pub synced: AtomicU64,
    pub replayed: AtomicU64,
    pub wal_failed: AtomicU64,
    pub checkpoint_failed: AtomicU64,
    pub disk_pressure: AtomicU64,
    /// Records for a namespace that has not installed the obs plugin. Not a
    /// failure — the sender did nothing wrong and must not retry — so counted
    /// apart from `dropped`.
    pub gated: AtomicU64,
    logs: Vec<[Mutex<LogStats>; STRIPES]>,
}

// Bound memory by catalog size, not connections. Keep the receipt/event pair
// coherent without serializing every producer of a busy deployment.
const STRIPES: usize = 8;
thread_local! {
    static STRIPE: usize = {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed) % STRIPES
    };
}

#[derive(Default, Clone, Copy)]
struct LogStats {
    accepted: u64,
    dropped: u64,
    persisted: u64,
    failed: u64,
    last_persisted: Option<i64>,
    last: Option<(i64, i64)>, // collector receipt and sender timestamp
}

// Only the external canary has a guaranteed cadence. It is not a tenant
// service, so keep it outside the searchable service catalog.
fn monitored_sources() -> impl Iterator<Item = &'static crate::namespaces::Target> {
    static PROBE: std::sync::LazyLock<crate::namespaces::Target> = std::sync::LazyLock::new(|| crate::namespaces::Target {
        namespace: crate::store::schema::UNATTRIBUTED.into(), deployment: "_hmonitor".into(),
        service: "hmonitor-probe".into(), environment: "local".into(), region: "local".into(),
        log_stale_after_secs: std::num::NonZeroU32::new(300),
    });
    CATALOG.iter().chain(std::iter::once(&*PROBE))
}

fn source_index(log: &crate::store::schema::LogRecord) -> Option<usize> {
    log.target.as_ref().and_then(|t| target_index(Some(&t.namespace), &t.deployment))
        .or_else(|| (log.deployment == "_hmonitor" && log.source == "hmonitor"
        && log.namespace.as_deref() == Some(crate::store::schema::UNATTRIBUTED)).then(|| CATALOG.len()))
}

impl Stats {
    pub fn flushed(&self, records: &[Record], success: bool) {
        // A deployment can change ownership within one partition.
        let mut counts = std::collections::HashMap::new();
        for record in records {
            if let Record::Log(log) = record {
                if let Some(i) = source_index(log) {
                    *counts.entry(i).or_insert(0u64) += 1;
                }
            }
        }
        for (i, count) in counts {
            // Persistence has a single writer, once per batch.
            let mut stats = self.logs[i][0].lock().unwrap();
            if success {
                stats.persisted += count;
                stats.last_persisted = Some(chrono::Utc::now().timestamp_millis());
            } else {
                stats.failed += count;
            }
        }
    }
}

impl LogStats {
    fn snapshot(self, target: &crate::namespaces::Target, now: i64) -> serde_json::Value {
        let age = self.last.map(|(received, _)| now.saturating_sub(received).max(0));
        let status = |age| match (age, target.log_stale_after_secs) {
            (_, None) => "unmonitored",
            (None, Some(_)) => "missing",
            (Some(ms), Some(limit)) if ms >= i64::from(limit.get()) * 1000 => "stale",
            _ => "fresh",
        };
        serde_json::json!({
            "target": target, "status": status(age), "accepted": self.accepted,
            "persisted": self.persisted, "persist_failed": self.failed,
            "last_persisted_ms": self.last_persisted,
            "persistence_status": status(self.last_persisted.map(|ts| now.saturating_sub(ts).max(0))),
            "dropped": self.dropped, "age_ms": age,
            "last_received_ms": self.last.map(|(received, _)| received),
            "lag_ms": self.last.map(|(received, event)| received.saturating_sub(event)),
        })
    }
}

enum Admission {
    Accepted,
    Dropped,
    Filtered,
    Rejected,
}

impl Sink {
    #[cfg(test)]
    pub fn new(capacity: usize) -> (Self, TestReceiver) {
        let (sink, rx) = Self::bounded(capacity, 64 << 20);
        (sink, TestReceiver(rx))
    }

    pub fn bounded(capacity: usize, queue_bytes: u32) -> (Self, mpsc::Receiver<Queued>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Self {
                tx,
                queue_bytes,
                budget: Arc::new(Semaphore::new(queue_bytes as usize)),
                stats: Arc::new(Stats {
                    logs: monitored_sources().map(|_| Default::default()).collect(),
                    ..Default::default()
                }),
                directory: None,
            },
            rx,
        )
    }

    /// Attribute every record through `directory` and apply its install gate.
    pub fn with_directory(mut self, directory: Arc<Directory>) -> Self {
        self.directory = Some(directory);
        self
    }

    /// Queue a record. Returns `false` if it was dropped for lack of room.
    ///
    /// `try_send` rather than `send` is the whole point: `send` would await a
    /// free slot and turn a backed-up collector into latency in whatever is
    /// shipping to us.
    ///
    /// A record the install gate refuses returns `true`: it was handled as
    /// intended, and a sender told otherwise would retry it forever.
    pub fn send(&self, record: Record) -> bool {
        !matches!(self.submit(record, None, None), Admission::Dropped)
    }

    fn submit(&self, mut record: Record, scope: Option<&str>, ack: Option<oneshot::Sender<()>>) -> Admission {
        if let Some(namespace) = scope {
            // Do not disclose the install state to a scoped token whose
            // deployment may have changed owners.
            let Some(owner) = self.directory.as_ref().and_then(|d| d.admit(record.deployment())) else {
                return Admission::Rejected;
            };
            if owner != namespace { return Admission::Rejected; }
            record.set_namespace(owner);
        } else if record.deployment() == "syslog" {
            record.set_namespace(crate::store::schema::UNATTRIBUTED.into());
        } else if let Some(directory) = &self.directory {
            if matches!(record, Record::Security(_)) {
                let namespace = directory.attribute(record.deployment());
                record.set_namespace(namespace);
            } else {
                match directory.admit(record.deployment()) {
                    Some(namespace) => record.set_namespace(namespace),
                    None => {
                        self.stats.gated.fetch_add(1, Ordering::Relaxed);
                        return Admission::Filtered;
                    }
                }
            }
        }
        if crate::store::partition::check_deployment(record.deployment()).is_err()
            || chrono::DateTime::from_timestamp_millis(record.ts_millis()).is_none() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return Admission::Rejected;
        }
        let target = match &mut record {
            Record::Log(r) => {
                r.target = target_index(r.namespace.as_deref(), &r.deployment)
                    .map(|i| std::borrow::Cow::Borrowed(&CATALOG[i]));
                source_index(r).map(|i| (i, r.ts_millis))
            }
            _ => None,
        };
        let accepted = self.tx.try_reserve().ok().is_some_and(|slot| {
            let payload = serde_json::to_vec(&record).expect("serializable record").into_boxed_slice();
            let Ok(bytes) = u32::try_from(payload.len()) else { return false };
            let Ok(permit) = self.budget.clone().try_acquire_many_owned(bytes) else { return false };
            slot.send(Queued { payload, ack, _budget: permit });
            true
        });
        if accepted {
            self.stats.accepted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
        if let Some((i, event)) = target {
            let mut stats = self.stats.logs[i][STRIPE.with(|s| *s)].lock().unwrap();
            if accepted {
                stats.accepted += 1;
                stats.last = Some((chrono::Utc::now().timestamp_millis(), event));
            } else {
                stats.dropped += 1;
            }
        }
        if accepted { Admission::Accepted } else { Admission::Dropped }
    }

    pub fn durability(&self) -> serde_json::Value {
        serde_json::json!({
            "queue_bytes": self.queue_bytes as usize - self.budget.available_permits(),
            "wal_bytes": self.stats.wal_bytes.load(Ordering::Relaxed),
            "synced": self.stats.synced.load(Ordering::Relaxed),
            "replayed": self.stats.replayed.load(Ordering::Relaxed),
            "wal_failed": self.stats.wal_failed.load(Ordering::Relaxed),
            "checkpoint_failed": self.stats.checkpoint_failed.load(Ordering::Relaxed),
            "disk_pressure": self.stats.disk_pressure.load(Ordering::Relaxed),
        })
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    /// Local to this collector. Only configured targets and the probe allocate slots.
    pub fn log_sources(&self, now: i64) -> Vec<serde_json::Value> {
        monitored_sources().zip(&self.stats.logs).map(|(target, stripes)| {
            let mut stats = *stripes[0].lock().unwrap();
            for stripe in &stripes[1..] {
                let other = *stripe.lock().unwrap();
                stats.accepted += other.accepted;
                stats.dropped += other.dropped;
                if other.last.map(|v| v.0) > stats.last.map(|v| v.0) {
                    stats.last = other.last;
                }
            }
            stats.snapshot(target, now)
        }).collect()
    }

    pub fn accepted(&self) -> u64 {
        self.stats.accepted.load(Ordering::Relaxed)
    }

    pub fn dropped(&self) -> u64 {
        self.stats.dropped.load(Ordering::Relaxed)
    }

    pub fn gated(&self) -> u64 {
        self.stats.gated.load(Ordering::Relaxed)
    }
}

/// Constant-time comparison for the ingest token, so a matching prefix can't be
/// timed out of it. Same approach as app-lb's dashboard auth.
pub fn token_matches(expected: &str, presented: Option<&str>) -> bool {
    let Some(presented) = presented.and_then(|v| v.strip_prefix("Bearer ")) else {
        return false;
    };
    let (a, b) = (expected.as_bytes(), presented.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::schema::LogRecord;

    #[test]
    fn source_totals_include_concurrent_producers_and_overflow() {
        let (sink, _rx) = Sink::new(7);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..3 {
                        let Record::Log(mut row) = log() else { unreachable!() };
                        row.namespace = Some(CATALOG[0].namespace.clone());
                        row.deployment = CATALOG[0].deployment.clone();
                        sink.send(Record::Log(row));
                    }
                });
            }
        });
        let sources = sink.log_sources(chrono::Utc::now().timestamp_millis());
        assert_eq!(sources[0]["accepted"], 7);
        assert_eq!(sources[0]["dropped"], 5);
        assert!(sources[0]["last_received_ms"].is_number());
    }

    fn log() -> Record {
        Record::Log(LogRecord {
            level_resolved: true,
            target: None,
            correlation: Default::default(),
            ts_millis: 1_785_260_096_000,
            deployment: "demo".into(),
            backend: None,
            source: "stdout".into(),
            level: None,
            message: "x".into(),
            fields: None,
            host: None,
            namespace: None,
        })
    }

    #[tokio::test]
    async fn freshness_uses_receipt_time_even_when_the_sender_clock_is_ahead() {
        let mut target = crate::namespaces::parse_catalog(r#"[{
            "namespace":"team-a", "deployment":"demo", "service.name":"worker",
            "deployment.environment.name":"test", "region":"west", "log_stale_after_secs":5
        }]"#).unwrap().pop().unwrap();
        let mut stats = LogStats::default();
        assert_eq!(stats.snapshot(&target, 0)["status"], "missing");
        stats.last = Some((1000, 9000));
        assert_eq!(stats.snapshot(&target, 5999)["status"], "fresh");
        let stale = stats.snapshot(&target, 6000);
        assert_eq!(stale["status"], "stale");
        assert_eq!(stale["lag_ms"], -8000);
        target.log_stale_after_secs = None;
        assert_eq!(stats.snapshot(&target, 6000)["status"], "unmonitored");
    }

    #[tokio::test]
    async fn a_full_queue_drops_instead_of_blocking() {
        // The defining property of this layer. If this ever blocks, a slow
        // collector becomes latency in somebody's application.
        let (sink, _rx) = Sink::new(2);
        assert!(sink.send(log()));
        assert!(sink.send(log()));

        // Third send has nowhere to go. It must return immediately, not await.
        let overflow = tokio::time::timeout(std::time::Duration::from_millis(100), async {
            sink.send(log())
        })
        .await
        .expect("send must never block");

        assert!(!overflow, "the record was dropped");
        assert_eq!(sink.accepted(), 2);
        assert_eq!(sink.dropped(), 1);
    }

    #[tokio::test]
    async fn records_are_stamped_with_their_namespace_or_gated_out() {
        use crate::namespaces::Gate;
        use std::collections::{HashMap, HashSet};

        let directory = Arc::new(Directory::new(true));
        directory.set_namespaces(HashMap::from([
            ("demo".to_string(), "team-a".to_string()),
            ("other".to_string(), "team-b".to_string()),
        ]));
        directory.set_gate(Gate::Installed(HashSet::from(["team-a".to_string()])));
        let (sink, mut rx) = Sink::new(8);
        let sink = sink.with_directory(directory);

        assert!(sink.send(log()));
        let Record::Log(written) = rx.recv().await.unwrap() else {
            unreachable!()
        };
        assert_eq!(written.namespace.as_deref(), Some("team-a"));

        let Record::Log(mut other) = log() else {
            unreachable!()
        };
        other.deployment = "other".into();
        assert!(
            sink.send(Record::Log(other)),
            "a gated record is not the sender's failure"
        );
        assert!(rx.try_recv().is_err(), "team-b never installed obs");
        assert_eq!((sink.accepted(), sink.dropped(), sink.gated()), (1, 0, 1));
    }

    #[tokio::test]
    async fn draining_the_queue_makes_room_again() {
        let (sink, mut rx) = Sink::new(1);
        assert!(sink.send(log()));
        assert!(!sink.send(log()));
        rx.recv().await.unwrap();
        assert!(sink.send(log()), "a drained slot is reusable");
    }

    #[test]
    fn token_comparison_requires_the_bearer_scheme_and_exact_value() {
        assert!(token_matches("s3cret", Some("Bearer s3cret")));
        assert!(!token_matches("s3cret", Some("Bearer wrong")));
        assert!(!token_matches("s3cret", Some("Bearer s3cre")), "prefix");
        assert!(!token_matches("s3cret", Some("s3cret")), "no scheme");
        assert!(
            !token_matches("s3cret", Some("Basic s3cret")),
            "wrong scheme"
        );
        assert!(!token_matches("s3cret", None));
    }
}
