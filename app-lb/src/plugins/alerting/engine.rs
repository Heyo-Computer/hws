//! The alert state machine, kept free of I/O so it can be driven tick by tick
//! in tests: observations in, transitions and notifications out.
//!
//! One alert per `(namespace, rule, deployment)`, identified by a stable
//! [`fingerprint`]. Its life:
//!
//! ```text
//!   inactive ──cond──▶ pending ──for_secs──▶ firing ──!cond──▶ resolved
//!                         │                    │
//!                       !cond ──▶ (forgotten)  └─ every repeat_secs: re-notify
//!                                                 (unless acked or silenced)
//! ```
//!
//! A firing alert is announced once it is not silenced — so a silence that
//! lapses while the alert still fires announces it then — and a resolve is
//! announced for every alert whose firing was. An acknowledgement stops the
//! repeats and is cleared when the alert resolves.
//!
//! ## Incidents
//!
//! A firing alert is also an incident, with a [`Phase`] of its own:
//!
//! ```text
//!   open ──ack──▶ acknowledged
//!     │                │ (a person's ack takes ownership; an agent's
//!     │                │  only stops the escalation clock)
//!     └─ no ack within ack_within_secs, or /escalate ──▶ escalated
//!                                     … ──resolve──▶ resolved
//! ```
//!
//! Every change appends to the incident's [`Entry`] timeline and stamps it
//! with the namespace's next `rev`, so `GET …/api/incidents?after=<rev>` is a
//! change feed an agent can poll and resume.

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::config::{AlertingConfig, Condition, Measure, Op, Rule, Severity};

/// Resolved alerts kept per namespace, newest last.
pub const MAX_RESOLVED: usize = 100;
pub const MAX_SILENCES: usize = 100;
/// Samples kept per deployment: a day at the default tick, and a bound on
/// memory at any tick.
const MAX_SAMPLES: usize = 6000;
/// The longest counter window a rule may name, which is how far back samples
/// are kept.
const SAMPLE_HORIZON_SECS: u64 = 86_400;
/// The longest metric window, which is how far back traffic samples are kept.
pub const TRAFFIC_HORIZON_SECS: u64 = 3_600;
/// Entries kept on one incident's timeline: the first (it fired) and the
/// newest ones.
pub const MAX_TIMELINE: usize = 100;
pub const MAX_PROPOSALS: usize = 20;
/// Findings kept as an incident's evidence, newest last.
pub const MAX_EVIDENCE: usize = 20;

/// `sha256(namespace \0 rule \0 deployment)`, the first 16 bytes in hex.
pub fn fingerprint(ns: &str, rule: &str, deployment: &str) -> String {
    let mut h = Sha256::new();
    h.update(ns.as_bytes());
    h.update([0]);
    h.update(rule.as_bytes());
    h.update([0]);
    h.update(deployment.as_bytes());
    hex(&h.finalize()[..16])
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

// ---- what the engine is told -------------------------------------------------

/// The cumulative per-deployment counters windowed conditions read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub create_failures: u64,
    pub boot_timeouts: u64,
    pub cold_start_timeouts: u64,
}

impl Counters {
    /// `self - base`, where a counter that went backwards (the deployment was
    /// re-registered and its metrics started over) counts from zero.
    fn since(self, base: Counters) -> Counters {
        let d = |now: u64, then: u64| if now >= then { now - then } else { now };
        Counters {
            create_failures: d(self.create_failures, base.create_failures),
            boot_timeouts: d(self.boot_timeouts, base.boot_timeouts),
            cold_start_timeouts: d(self.cold_start_timeouts, base.cold_start_timeouts),
        }
    }
}

/// One deployment of the namespace, as of this tick.
#[derive(Debug, Clone, Default)]
pub struct Observation {
    /// Replicas that could take a request now.
    pub available: u32,
    /// Replicas the deployment has or is meant to have: ready, booting, or
    /// its minimum. Zero for a pool scaled to zero, which is not an outage.
    pub wanted: u32,
    /// For a static deployment, the upstreams failing their health check.
    pub unhealthy_upstreams: Vec<String>,
    pub counters: Counters,
    /// Cumulative request counters, for metric conditions.
    pub traffic: Traffic,
    /// Why a rollout is stalled, when one is.
    pub rollout_stall: Option<String>,
}

/// Cumulative request counters of one deployment on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traffic {
    pub total: u64,
    /// 5xx answers and requests that got no answer at all.
    pub failed: u64,
    /// Latency histogram bucket counts over [`crate::metrics::LATENCY_BOUNDS_MS`].
    pub latency: Vec<u64>,
}

/// What a window of traffic looked like.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrafficWindow {
    pub requests: u64,
    pub failed: u64,
    /// The time the window actually spans, which is shorter than asked for
    /// until enough samples exist.
    pub secs: u64,
    pub p50_ms: f64,
    pub p99_ms: f64,
}

/// The last result of one check.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub deployment: String,
    pub path: String,
    pub ok: bool,
    pub passing: u32,
    pub total: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub checked_at: u64,
}

/// Counter samples per deployment, for windowed conditions.
#[derive(Debug, Default)]
pub struct Samples {
    rings: HashMap<String, VecDeque<(u64, Counters)>>,
    traffic: HashMap<String, VecDeque<(u64, Traffic)>>,
}

impl Samples {
    pub fn record_traffic(&mut self, deployment: &str, now: u64, t: Traffic) {
        let ring = self.traffic.entry(deployment.to_string()).or_default();
        ring.push_back((now, t));
        while ring.len() > MAX_SAMPLES
            || (ring.len() > 1 && ring[1].0.saturating_add(TRAFFIC_HORIZON_SECS) <= now)
        {
            ring.pop_front();
        }
    }

    /// The traffic of the last `window` seconds, against the newest sample at
    /// least that old (or the oldest there is). `None` with fewer than two
    /// samples: one sample is a point, not a window.
    pub fn traffic_window(&self, deployment: &str, now: u64, window: u64) -> Option<TrafficWindow> {
        let ring = self.traffic.get(deployment)?;
        if ring.len() < 2 {
            return None;
        }
        let (t1, latest) = ring.back()?;
        let cutoff = now.saturating_sub(window);
        let (t0, base) = ring
            .iter()
            .rev()
            .find(|(t, _)| *t <= cutoff)
            .or_else(|| ring.front())?;
        // A counter that went backwards started over: count from zero.
        let d = |now: u64, then: u64| if now >= then { now - then } else { now };
        let reset = latest.total < base.total;
        let requests = if reset {
            latest.total
        } else {
            latest.total - base.total
        };
        let failed = if reset {
            latest.failed
        } else {
            d(latest.failed, base.failed)
        };
        let buckets: Vec<u64> = latest
            .latency
            .iter()
            .enumerate()
            .map(|(i, n)| {
                if reset {
                    *n
                } else {
                    d(*n, base.latency.get(i).copied().unwrap_or(0))
                }
            })
            .collect();
        let count: u64 = buckets.iter().sum();
        let bounds = crate::metrics::LATENCY_BOUNDS_MS;
        Some(TrafficWindow {
            requests,
            failed,
            secs: t1.saturating_sub(*t0),
            p50_ms: crate::metrics::percentile(bounds, &buckets, count, 0.50),
            p99_ms: crate::metrics::percentile(bounds, &buckets, count, 0.99),
        })
    }

    pub fn record(&mut self, deployment: &str, now: u64, c: Counters) {
        let ring = self.rings.entry(deployment.to_string()).or_default();
        ring.push_back((now, c));
        // Keep one sample older than the horizon, so a full-horizon window
        // still has a base.
        while ring.len() > MAX_SAMPLES
            || (ring.len() > 1 && ring[1].0.saturating_add(SAMPLE_HORIZON_SECS) <= now)
        {
            ring.pop_front();
        }
    }

    /// Forget deployments not seen this tick.
    pub fn retain(&mut self, live: impl Fn(&str) -> bool) {
        self.rings.retain(|d, _| live(d));
        self.traffic.retain(|d, _| live(d));
    }

    /// How much each counter grew over the last `window` seconds: against the
    /// newest sample at least `window` old, or the oldest there is.
    pub fn delta(&self, deployment: &str, now: u64, window: u64) -> Counters {
        let Some(ring) = self.rings.get(deployment) else {
            return Counters::default();
        };
        let Some(&(_, latest)) = ring.back() else {
            return Counters::default();
        };
        let cutoff = now.saturating_sub(window);
        let base = ring
            .iter()
            .rev()
            .find(|(t, _)| *t <= cutoff)
            .or_else(|| ring.front())
            .map(|(_, c)| *c)
            .unwrap_or_default();
        latest.since(base)
    }
}

/// What a condition said this tick.
#[derive(Debug, Clone, PartialEq)]
pub enum Eval {
    /// It holds; the one-line summary.
    Holds(String),
    Clear,
    /// It could not be judged (its source is unreachable): an alert neither
    /// fires nor resolves on it.
    Unknown,
}

impl Eval {
    fn of(summary: Option<String>) -> Self {
        summary.map_or(Eval::Clear, Eval::Holds)
    }
}

/// Whether `cond` holds for `deployment`. A [`Condition::SecurityEvents`] is
/// judged by the plugin from the feed it polls, not here: [`Eval::Unknown`].
pub fn evaluate(
    cond: &Condition,
    deployment: &str,
    obs: &Observation,
    checks: &BTreeMap<String, CheckResult>,
    samples: &Samples,
    now: u64,
) -> Eval {
    Eval::of(evaluate_state(cond, deployment, obs, checks, samples, now))
}

fn evaluate_state(
    cond: &Condition,
    deployment: &str,
    obs: &Observation,
    checks: &BTreeMap<String, CheckResult>,
    samples: &Samples,
    now: u64,
) -> Option<String> {
    match cond {
        Condition::SecurityEvents { .. } => None,
        Condition::Metric {
            measure,
            op,
            threshold,
            window_secs,
            min_requests,
        } => {
            let w = samples.traffic_window(deployment, now, *window_secs)?;
            let value = match measure {
                Measure::RequestsPerMin => {
                    if w.secs == 0 {
                        return None;
                    }
                    w.requests as f64 * 60.0 / w.secs as f64
                }
                _ if w.requests < *min_requests => return None,
                Measure::ErrorRate => w.failed as f64 * 100.0 / w.requests as f64,
                Measure::P50Ms => w.p50_ms,
                Measure::P99Ms => w.p99_ms,
            };
            let breached = match op {
                Op::Gt => value > *threshold,
                Op::Lt => value < *threshold,
            };
            breached.then(|| {
                format!(
                    "{deployment}: {} {value:.1} is {} {threshold} over the last {}s ({} requests)",
                    measure.as_str(),
                    if *op == Op::Gt { "above" } else { "below" },
                    w.secs,
                    w.requests
                )
            })
        }
        Condition::NoHealthyReplicas => (obs.wanted > 0 && obs.available == 0).then(|| {
            format!("{deployment}: no healthy replicas (0 of {} available)", obs.wanted)
        }),
        Condition::HealthyReplicasBelow { n } => (obs.available < *n).then(|| {
            format!(
                "{deployment}: {} healthy replica{}, below {n}",
                obs.available,
                if obs.available == 1 { "" } else { "s" }
            )
        }),
        Condition::CreateFailures { n, window_secs } => {
            let d = samples.delta(deployment, now, *window_secs).create_failures;
            (d >= *n).then(|| format!("{deployment}: {d} VM creates failed in the last {window_secs}s"))
        }
        Condition::BootTimeouts { n, window_secs } => {
            let d = samples.delta(deployment, now, *window_secs).boot_timeouts;
            (d >= *n).then(|| format!("{deployment}: {d} VMs timed out booting in the last {window_secs}s"))
        }
        Condition::ColdStartTimeouts { n, window_secs } => {
            let d = samples.delta(deployment, now, *window_secs).cold_start_timeouts;
            (d >= *n).then(|| {
                format!("{deployment}: {d} requests timed out waiting for a cold start in the last {window_secs}s")
            })
        }
        Condition::UpstreamUnhealthy => (!obs.unhealthy_upstreams.is_empty()).then(|| {
            format!(
                "{deployment}: upstream{} unhealthy: {}",
                if obs.unhealthy_upstreams.len() == 1 { "" } else { "s" },
                obs.unhealthy_upstreams.join(", ")
            )
        }),
        Condition::RolloutStalled => obs
            .rollout_stall
            .as_ref()
            .map(|why| format!("{deployment}: rollout stalled: {why}")),
        Condition::CheckFailing { check } => {
            let r = checks.get(check).filter(|r| r.deployment == deployment)?;
            (!r.ok).then(|| {
                let mut s = format!(
                    "{deployment}: check {check} ({}) failing: {} of {} replicas passing",
                    r.path, r.passing, r.total
                );
                if let Some(e) = &r.last_error {
                    s.push_str(&format!(" ({e})"));
                }
                s
            })
        }
    }
}

/// The deployments a rule applies to, out of the namespace's own.
pub fn targets<'a>(rule: &'a Rule, cfg: &'a AlertingConfig, deployments: &'a BTreeMap<String, Observation>) -> Vec<&'a str> {
    let named: Option<&str> = match &rule.condition {
        // A check probes one deployment; a `*` rule over it means that one.
        Condition::CheckFailing { check } => cfg
            .checks
            .iter()
            .find(|c| &c.id == check)
            .map(|c| c.deployment.as_str()),
        _ => None,
    };
    let wanted = match (rule.deployment.as_str(), named) {
        ("*", Some(d)) => Some(d),
        ("*", None) => None,
        (d, _) => Some(d),
    };
    match wanted {
        Some(d) => deployments.get_key_value(d).map(|(k, _)| k.as_str()).into_iter().collect(),
        None => deployments.keys().map(String::as_str).collect(),
    }
}

// ---- state -----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertStatus {
    Pending,
    Firing,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub fingerprint: String,
    pub rule: String,
    pub deployment: String,
    pub severity: Severity,
    pub condition: String,
    pub status: AlertStatus,
    pub summary: String,
    /// When the condition was first seen holding.
    pub pending_since: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<u64>,
    /// Whether the firing notification went out (it is held while silenced).
    #[serde(default)]
    pub notified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_notified_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_comment: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Where the incident stands. `open` until someone acts on it.
    #[serde(default)]
    pub phase: Phase,
    /// Who is handling it: the last to acknowledge it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalated_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_reason: Option<String>,
    /// What happened, oldest first. At most [`MAX_TIMELINE`] entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timeline: Vec<Entry>,
    /// Actions an agent proposed and a person must approve.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proposals: Vec<Proposal>,
    /// The findings behind a security-events incident, newest last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    /// The namespace revision of this incident's last change.
    #[serde(default)]
    pub rev: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Open,
    Acknowledged,
    Escalated,
    Resolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorKind {
    /// The plugin itself.
    System,
    /// A token: automation, which is what an agent holds.
    Agent,
    /// A person signed in to the console, or the operator.
    Human,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    /// `user:<id>`, `token:<id>`, `operator`, or `alerting`.
    pub id: String,
}

impl Actor {
    pub fn system() -> Self {
        Actor {
            kind: ActorKind::System,
            id: "alerting".into(),
        }
    }

    /// From the principal the host put on the request: `None` is the
    /// operator.
    pub fn of_principal(principal: Option<&str>) -> Self {
        match principal {
            None => Actor {
                kind: ActorKind::Human,
                id: "operator".into(),
            },
            Some(p) if p.starts_with("token:") => Actor {
                kind: ActorKind::Agent,
                id: p.into(),
            },
            Some(p) => Actor {
                kind: ActorKind::Human,
                id: p.into(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Fired,
    Notified,
    Acked,
    Note,
    Action,
    Proposal,
    Approved,
    Rejected,
    Escalated,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub ts: u64,
    pub kind: EntryKind,
    pub actor: Actor,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    /// A fleet guard rule (`POST /security/rules`): applied by the operator.
    GuardRule,
    /// A silence on this namespace's alerts.
    Silence,
    /// A change to one of the namespace's security groups.
    SecurityGroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    pub kind: ProposalKind,
    /// The body that would be applied.
    pub body: serde_json::Value,
    pub rationale: String,
    pub status: ProposalStatus,
    pub proposed_by: Actor,
    pub proposed_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
    /// What applying it did, or why it could not be applied here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

/// One finding behind a security-events incident, as app-obs reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub event_id: String,
    pub rule: String,
    pub severity: String,
    pub title: String,
    pub ts: i64,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
}

impl Alert {
    /// Append to the timeline, keeping the first entry and the newest.
    pub fn record(&mut self, ts: u64, kind: EntryKind, actor: Actor, text: impl Into<String>) {
        self.timeline.push(Entry {
            ts,
            kind,
            actor,
            text: text.into(),
        });
        if self.timeline.len() > MAX_TIMELINE {
            self.timeline.remove(1);
        }
    }

    pub fn pending_proposals(&self) -> usize {
        self.proposals
            .iter()
            .filter(|p| p.status == ProposalStatus::Pending)
            .count()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matchers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Silence {
    pub id: String,
    pub matchers: Matchers,
    /// Unix seconds.
    pub until: u64,
    #[serde(default)]
    pub comment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub created_at: u64,
}

impl Silence {
    pub fn matches(&self, a: &Alert, now: u64) -> bool {
        self.until > now
            && self.matchers.rule.as_ref().is_none_or(|r| *r == a.rule)
            && self.matchers.deployment.as_ref().is_none_or(|d| *d == a.deployment)
            && self.matchers.severity.is_none_or(|s| s == a.severity)
    }
}

/// One namespace's alerts and silences: what is persisted.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NsState {
    /// Pending and firing, by fingerprint.
    #[serde(default)]
    pub alerts: BTreeMap<String, Alert>,
    #[serde(default)]
    pub resolved: VecDeque<Alert>,
    #[serde(default)]
    pub silences: Vec<Silence>,
    /// The last revision handed out: every incident change takes the next.
    #[serde(default)]
    pub rev: u64,
}

impl NsState {
    pub fn silenced(&self, a: &Alert, now: u64) -> bool {
        self.silences.iter().any(|s| s.matches(a, now))
    }

    /// The next revision, for an incident that just changed.
    pub fn next_rev(&mut self) -> u64 {
        self.rev += 1;
        self.rev
    }

    /// Move a firing alert to the resolved list, by hand or because its
    /// condition cleared. Returns it, as resolved.
    pub fn resolve(
        &mut self,
        fp: &str,
        now: u64,
        actor: Actor,
        text: impl Into<String>,
    ) -> Option<Alert> {
        let mut alert = self.alerts.remove(fp)?;
        alert.status = AlertStatus::Resolved;
        alert.phase = Phase::Resolved;
        alert.resolved_at = Some(now);
        alert.acked_by = None;
        alert.acked_at = None;
        alert.ack_comment = None;
        for p in alert
            .proposals
            .iter_mut()
            .filter(|p| p.status == ProposalStatus::Pending)
        {
            p.status = ProposalStatus::Rejected;
            p.decided_at = Some(now);
            p.outcome = Some("the incident resolved before a decision".into());
        }
        alert.record(now, EntryKind::Resolved, actor, text);
        alert.rev = self.next_rev();
        self.resolved.push_back(alert.clone());
        while self.resolved.len() > MAX_RESOLVED {
            self.resolved.pop_front();
        }
        Some(alert)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Firing,
    /// No one acknowledged it in time, or someone escalated it: for people.
    Escalated,
    Resolved,
}

impl Event {
    pub fn as_str(self) -> &'static str {
        match self {
            Event::Firing => "firing",
            Event::Escalated => "escalated",
            Event::Resolved => "resolved",
        }
    }
}

/// Who hears about `event` for `alert` under `rule`.
pub fn audience(rule: Option<&Rule>, alert: &Alert, event: Event) -> Vec<String> {
    let Some(rule) = rule else { return Vec::new() };
    let Some(e) = &rule.escalation else {
        return rule.receivers.clone();
    };
    let humans_now = e.notify_humans_at.is_some_and(|at| alert.severity >= at);
    let escalated = alert.phase == Phase::Escalated || alert.escalated_at.is_some();
    let mut out: Vec<String> = match event {
        Event::Escalated => e.human_receivers.clone(),
        Event::Firing if escalated || humans_now => e
            .agent_receivers
            .iter()
            .chain(&e.human_receivers)
            .cloned()
            .collect(),
        Event::Firing => e.agent_receivers.clone(),
        // Whoever heard it fire hears it resolve.
        Event::Resolved if escalated || humans_now => e
            .agent_receivers
            .iter()
            .chain(&e.human_receivers)
            .cloned()
            .collect(),
        Event::Resolved => e.agent_receivers.clone(),
    };
    let mut seen = std::collections::HashSet::new();
    out.retain(|r| seen.insert(r.clone()));
    out
}

/// A notification to send.
#[derive(Debug, Clone)]
pub struct Notification {
    pub event: Event,
    pub alert: Alert,
    pub receivers: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub notifications: Vec<Notification>,
    /// Whether anything worth persisting changed.
    pub changed: bool,
}

/// Advance one namespace's alerts by one tick. `active` is every
/// `(rule, deployment)` the rules were evaluated for, with what each said; an
/// alert not in it (its rule or deployment is gone) counts as no longer
/// holding, and one whose condition is [`Eval::Unknown`] stays as it is.
pub fn step(
    state: &mut NsState,
    ns: &str,
    cfg: &AlertingConfig,
    active: &[(String, String, Eval)],
    now: u64,
) -> Outcome {
    let mut out = Outcome::default();
    let before = state.silences.len();
    state.silences.retain(|s| s.until > now);
    out.changed |= state.silences.len() != before;

    let rules: HashMap<&str, &Rule> = cfg.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut holding = std::collections::HashSet::new();
    let mut unknown = std::collections::HashSet::new();

    for (rule_id, deployment, eval) in active {
        let Some(rule) = rules.get(rule_id.as_str()) else {
            continue;
        };
        let fp = fingerprint(ns, rule_id, deployment);
        let summary = match eval {
            Eval::Holds(s) => s,
            Eval::Unknown => {
                unknown.insert(fp);
                continue;
            }
            Eval::Clear => continue, // handled with the vanished ones below
        };
        holding.insert(fp.clone());
        let alert = state.alerts.entry(fp.clone()).or_insert_with(|| {
            out.changed = true;
            Alert {
                fingerprint: fp.clone(),
                rule: rule_id.clone(),
                deployment: deployment.clone(),
                severity: rule.severity,
                condition: rule.condition.kind().to_string(),
                status: AlertStatus::Pending,
                summary: summary.clone(),
                pending_since: now,
                started_at: None,
                resolved_at: None,
                notified: false,
                last_notified_at: None,
                acked_by: None,
                acked_at: None,
                ack_comment: None,
                labels: BTreeMap::from([
                    ("namespace".to_string(), ns.to_string()),
                    ("deployment".to_string(), deployment.clone()),
                    ("rule".to_string(), rule_id.clone()),
                    ("severity".to_string(), rule.severity.as_str().to_string()),
                    ("condition".to_string(), rule.condition.kind().to_string()),
                ]),
                phase: Phase::Open,
                owner: None,
                escalated_at: None,
                escalation_reason: None,
                timeline: Vec::new(),
                proposals: Vec::new(),
                evidence: Vec::new(),
                rev: 0,
            }
        });
        alert.summary = summary.clone();
        // A rule edited in place takes effect on its live alert.
        alert.severity = rule.severity;
        if alert.status == AlertStatus::Pending
            && now.saturating_sub(alert.pending_since) >= rule.for_secs
        {
            alert.status = AlertStatus::Firing;
            alert.started_at = Some(now);
            alert.record(now, EntryKind::Fired, Actor::system(), summary.clone());
            alert.rev = {
                state.rev += 1;
                state.rev
            };
            out.changed = true;
        }
    }

    // Announce, repeat, escalate, and resolve.
    let fps: Vec<String> = state.alerts.keys().cloned().collect();
    for fp in fps {
        if unknown.contains(&fp) {
            continue;
        }
        let holds = holding.contains(&fp);
        let silenced = state.silenced(&state.alerts[&fp], now);
        let rule = rules.get(state.alerts[&fp].rule.as_str()).copied();
        if holds {
            let alert = state.alerts.get_mut(&fp).expect("listed above");
            if alert.status != AlertStatus::Firing {
                continue;
            }
            // The escalation clock runs while no one has acknowledged it,
            // silenced or not: a silence quiets the agents, it does not
            // stand in for them.
            let overdue = rule.and_then(|r| r.escalation.as_ref()).is_some_and(|e| {
                alert.phase == Phase::Open
                    && alert
                        .started_at
                        .is_some_and(|t| now.saturating_sub(t) >= e.ack_within_secs)
            });
            if overdue {
                let secs = rule
                    .and_then(|r| r.escalation.as_ref())
                    .map_or(0, |e| e.ack_within_secs);
                let reason = format!("no acknowledgement within {secs}s");
                escalate(alert, now, Actor::system(), &reason);
                state.rev += 1;
                alert.rev = state.rev;
                out.changed = true;
                if !silenced {
                    let receivers = audience(rule, alert, Event::Escalated);
                    if !receivers.is_empty() {
                        out.notifications.push(Notification {
                            event: Event::Escalated,
                            alert: alert.clone(),
                            receivers,
                        });
                    }
                }
            }
            if silenced {
                continue;
            }
            let repeat = rule.map_or(0, |r| r.repeat_secs);
            let due = if !alert.notified {
                true
            } else {
                alert.acked_by.is_none()
                    && repeat > 0
                    && alert
                        .last_notified_at
                        .is_none_or(|t| now.saturating_sub(t) >= repeat)
            };
            if due {
                let receivers = audience(rule, alert, Event::Firing);
                alert.notified = true;
                alert.last_notified_at = Some(now);
                if !receivers.is_empty() {
                    alert.record(
                        now,
                        EntryKind::Notified,
                        Actor::system(),
                        receivers.join(", "),
                    );
                    state.rev += 1;
                    alert.rev = state.rev;
                }
                out.changed = true;
                out.notifications.push(Notification {
                    event: Event::Firing,
                    alert: alert.clone(),
                    receivers,
                });
            }
            continue;
        }
        // No longer holding.
        out.changed = true;
        if state.alerts[&fp].status == AlertStatus::Pending {
            state.alerts.remove(&fp);
            continue; // never fired: nothing to resolve
        }
        let notified = state.alerts[&fp].notified;
        let Some(mut alert) = state.resolve(&fp, now, Actor::system(), "the condition cleared")
        else {
            continue;
        };
        if notified {
            alert.last_notified_at = Some(now);
            if let Some(last) = state.resolved.back_mut() {
                last.last_notified_at = Some(now);
            }
            out.notifications.push(Notification {
                event: Event::Resolved,
                receivers: audience(rule, &alert, Event::Resolved),
                alert,
            });
        }
    }
    out
}

/// Mark `alert` escalated (the caller stamps its revision and notifies).
pub fn escalate(alert: &mut Alert, now: u64, actor: Actor, reason: &str) {
    alert.phase = Phase::Escalated;
    alert.escalated_at = Some(now);
    alert.escalation_reason = Some(reason.to_string());
    alert.record(now, EntryKind::Escalated, actor, reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::alerting::config::parse_install;
    use serde_json::json;

    fn cfg(rule: serde_json::Value) -> AlertingConfig {
        let open = crate::net_guard::Policy {
            allow_insecure: true,
            allow_private: true,
        };
        parse_install(
            &json!({
                "receivers": [{"id": "ops", "url": "https://hooks.example.com/"}],
                "rules": [rule],
            }),
            open,
        )
        .unwrap()
    }

    fn on(rule: &str) -> Vec<(String, String, Eval)> {
        vec![(rule.into(), "web".into(), Eval::Holds("web is down".into()))]
    }
    fn off(rule: &str) -> Vec<(String, String, Eval)> {
        vec![(rule.into(), "web".into(), Eval::Clear)]
    }
    fn events(o: &Outcome) -> Vec<Event> {
        o.notifications.iter().map(|n| n.event).collect()
    }

    #[test]
    fn fingerprints_are_stable_and_distinct() {
        let a = fingerprint("team-a", "down", "web");
        assert_eq!(a, fingerprint("team-a", "down", "web"));
        assert_eq!(a.len(), 32);
        assert_ne!(a, fingerprint("team-b", "down", "web"));
        assert_ne!(a, fingerprint("team-a", "down", "api"));
        // The separator keeps the parts from running together.
        assert_ne!(fingerprint("a", "bc", "d"), fingerprint("ab", "c", "d"));
        // Pinned: a fingerprint is an id clients keep.
        assert_eq!(fingerprint("ns", "r", "d"), "55ddd906e01934c74877501a7397c83a");
    }

    #[test]
    fn pending_waits_for_for_secs_then_fires_once_and_resolves() {
        let c = cfg(json!({"id": "down", "deployment": "web", "condition": {"type": "no_healthy_replicas"},
            "for_secs": 60, "receivers": ["ops"], "repeat_secs": 0}));
        let mut s = NsState::default();
        let o = step(&mut s, "a", &c, &on("down"), 1000);
        assert!(o.changed && o.notifications.is_empty());
        let a = s.alerts.values().next().unwrap();
        assert_eq!(a.status, AlertStatus::Pending);

        let o = step(&mut s, "a", &c, &on("down"), 1059);
        assert!(o.notifications.is_empty(), "not yet");
        let o = step(&mut s, "a", &c, &on("down"), 1060);
        assert_eq!(events(&o), [Event::Firing]);
        assert_eq!(o.notifications[0].receivers, ["ops"]);
        assert_eq!(o.notifications[0].alert.started_at, Some(1060));
        assert!(step(&mut s, "a", &c, &on("down"), 5000).notifications.is_empty(), "repeat_secs 0");

        let o = step(&mut s, "a", &c, &off("down"), 5015);
        assert_eq!(events(&o), [Event::Resolved]);
        assert_eq!(o.notifications[0].alert.resolved_at, Some(5015));
        assert!(s.alerts.is_empty());
        assert_eq!(s.resolved.len(), 1);
        assert_eq!(s.resolved[0].status, AlertStatus::Resolved);
    }

    #[test]
    fn a_blip_shorter_than_for_secs_never_notifies() {
        let c = cfg(json!({"id": "down", "deployment": "web", "condition": {"type": "no_healthy_replicas"},
            "for_secs": 60, "receivers": ["ops"]}));
        let mut s = NsState::default();
        step(&mut s, "a", &c, &on("down"), 0);
        let o = step(&mut s, "a", &c, &off("down"), 30);
        assert!(o.notifications.is_empty());
        assert!(s.alerts.is_empty() && s.resolved.is_empty());
    }

    #[test]
    fn repeats_every_repeat_secs_until_acked_and_ack_clears_on_resolve() {
        let c = cfg(json!({"id": "down", "deployment": "web", "condition": {"type": "no_healthy_replicas"},
            "receivers": ["ops"], "repeat_secs": 600}));
        let mut s = NsState::default();
        assert_eq!(events(&step(&mut s, "a", &c, &on("down"), 0)), [Event::Firing]);
        assert!(step(&mut s, "a", &c, &on("down"), 599).notifications.is_empty());
        assert_eq!(events(&step(&mut s, "a", &c, &on("down"), 600)), [Event::Firing]);
        let a = s.alerts.values_mut().next().unwrap();
        a.acked_by = Some("user:1".into());
        a.acked_at = Some(700);
        assert!(step(&mut s, "a", &c, &on("down"), 5000).notifications.is_empty(), "acked");
        let o = step(&mut s, "a", &c, &off("down"), 5001);
        assert_eq!(events(&o), [Event::Resolved], "a resolve still goes out");
        assert!(s.resolved[0].acked_by.is_none());
        // Fires again later as a fresh, unacked alert.
        assert_eq!(events(&step(&mut s, "a", &c, &on("down"), 6000)), [Event::Firing]);
        assert!(s.alerts.values().next().unwrap().acked_by.is_none());
    }

    #[test]
    fn a_silence_holds_notifications_until_it_lapses_and_is_then_pruned() {
        let c = cfg(json!({"id": "down", "deployment": "web", "severity": "critical",
            "condition": {"type": "no_healthy_replicas"}, "receivers": ["ops"]}));
        let mut s = NsState::default();
        s.silences.push(Silence {
            id: "s1".into(),
            matchers: Matchers { rule: Some("down".into()), deployment: None, severity: Some(Severity::Critical) },
            until: 100,
            comment: "maintenance".into(),
            created_by: None,
            created_at: 0,
        });
        // A silence for another rule does nothing to this one.
        s.silences.push(Silence {
            id: "s2".into(),
            matchers: Matchers { rule: Some("other".into()), ..Default::default() },
            until: 10_000,
            comment: String::new(),
            created_by: None,
            created_at: 0,
        });
        let o = step(&mut s, "a", &c, &on("down"), 10);
        assert!(o.notifications.is_empty(), "silenced");
        assert_eq!(s.alerts.values().next().unwrap().status, AlertStatus::Firing);
        let o = step(&mut s, "a", &c, &on("down"), 100);
        assert_eq!(events(&o), [Event::Firing], "announced once the silence lapses");
        assert_eq!(s.silences.len(), 1, "the lapsed silence is pruned");
        assert_eq!(s.silences[0].id, "s2");
    }

    #[test]
    fn an_alert_silenced_throughout_resolves_quietly() {
        let c = cfg(json!({"id": "down", "deployment": "web",
            "condition": {"type": "no_healthy_replicas"}, "receivers": ["ops"]}));
        let mut s = NsState::default();
        s.silences.push(Silence {
            id: "s".into(),
            matchers: Matchers { deployment: Some("web".into()), ..Default::default() },
            until: 1000,
            comment: String::new(),
            created_by: None,
            created_at: 0,
        });
        step(&mut s, "a", &c, &on("down"), 10);
        let o = step(&mut s, "a", &c, &off("down"), 20);
        assert!(o.notifications.is_empty());
        assert_eq!(s.resolved.len(), 1);
    }

    #[test]
    fn a_removed_rule_or_deployment_resolves_its_alert() {
        let c = cfg(json!({"id": "down", "deployment": "web",
            "condition": {"type": "no_healthy_replicas"}, "receivers": ["ops"]}));
        let mut s = NsState::default();
        step(&mut s, "a", &c, &on("down"), 10);
        let o = step(&mut s, "a", &c, &[], 20);
        assert_eq!(events(&o), [Event::Resolved]);
    }

    #[test]
    fn windowed_counters_use_deltas_and_survive_resets() {
        let mut s = Samples::default();
        let c = |n| Counters { create_failures: n, ..Default::default() };
        s.record("web", 0, c(5));
        s.record("web", 300, c(6));
        s.record("web", 600, c(9));
        assert_eq!(s.delta("web", 600, 300).create_failures, 3);
        assert_eq!(s.delta("web", 600, 600).create_failures, 4);
        assert_eq!(s.delta("web", 600, 10_000).create_failures, 4, "oldest sample is the base");
        s.record("web", 900, c(1));
        assert_eq!(s.delta("web", 900, 300).create_failures, 1, "a reset counts from zero");
        assert_eq!(s.delta("api", 900, 300), Counters::default());
        s.retain(|d| d != "web");
        assert_eq!(s.delta("web", 900, 300), Counters::default());
    }

    #[test]
    fn conditions_read_their_observation() {
        let samples = Samples::default();
        let checks = BTreeMap::new();
        let obs = Observation {
            available: 0,
            wanted: 2,
            ..Default::default()
        };
        assert!(
            evaluate_state(
                &Condition::NoHealthyReplicas,
                "web",
                &obs,
                &checks,
                &samples,
                0
            )
            .is_some()
        );
        let idle = Observation {
            available: 0,
            wanted: 0,
            ..Default::default()
        };
        assert!(
            evaluate_state(
                &Condition::NoHealthyReplicas,
                "web",
                &idle,
                &checks,
                &samples,
                0
            )
            .is_none(),
            "scaled to zero"
        );
        let one = Observation {
            available: 1,
            wanted: 3,
            ..Default::default()
        };
        assert!(
            evaluate_state(
                &Condition::HealthyReplicasBelow { n: 2 },
                "web",
                &one,
                &checks,
                &samples,
                0
            )
            .is_some()
        );
        assert!(
            evaluate_state(
                &Condition::HealthyReplicasBelow { n: 1 },
                "web",
                &one,
                &checks,
                &samples,
                0
            )
            .is_none()
        );
        let up = Observation {
            unhealthy_upstreams: vec!["10.0.0.1:80".into()],
            ..Default::default()
        };
        assert!(
            evaluate_state(
                &Condition::UpstreamUnhealthy,
                "web",
                &up,
                &checks,
                &samples,
                0
            )
            .unwrap()
            .contains("10.0.0.1:80")
        );
        assert!(
            evaluate_state(
                &Condition::RolloutStalled,
                "web",
                &obs,
                &checks,
                &samples,
                0
            )
            .is_none()
        );
        let stalled = Observation {
            rollout_stall: Some("candidate unhealthy".into()),
            ..Default::default()
        };
        assert!(
            evaluate_state(
                &Condition::RolloutStalled,
                "web",
                &stalled,
                &checks,
                &samples,
                0
            )
            .is_some()
        );

        let mut checks = BTreeMap::new();
        checks.insert(
            "home".to_string(),
            CheckResult {
                id: "home".into(),
                deployment: "web".into(),
                path: "/".into(),
                ok: false,
                passing: 0,
                total: 2,
                last_error: Some("503".into()),
                checked_at: 0,
            },
        );
        let cond = Condition::CheckFailing {
            check: "home".into(),
        };
        assert!(
            evaluate_state(&cond, "web", &obs, &checks, &samples, 0)
                .unwrap()
                .contains("0 of 2")
        );
        assert!(
            evaluate_state(&cond, "api", &obs, &checks, &samples, 0).is_none(),
            "another deployment's check"
        );
        checks.get_mut("home").unwrap().ok = true;
        assert!(evaluate_state(&cond, "web", &obs, &checks, &samples, 0).is_none());
    }

    fn esc_cfg(notify_humans_at: Option<&str>) -> AlertingConfig {
        let open = crate::net_guard::Policy {
            allow_insecure: true,
            allow_private: true,
        };
        let mut rule = json!({"id": "down", "deployment": "web", "condition": {"type": "no_healthy_replicas"},
            "severity": "warning", "repeat_secs": 0,
            "escalation": {"agent_receivers": ["bot"], "ack_within_secs": 300, "human_receivers": ["people"]}});
        if let Some(at) = notify_humans_at {
            rule["escalation"]["notify_humans_at"] = json!(at);
        }
        parse_install(&json!({
            "receivers": [
                {"id": "bot", "url": "https://agent.example.com/", "format": "agent", "secret": {"secret": "s", "key": "k"}},
                {"id": "people", "url": "https://hooks.slack.com/x", "format": "slack"}
            ],
            "rules": [rule],
        }), open).unwrap()
    }

    #[test]
    fn agents_hear_first_and_people_when_no_one_acknowledges_in_time() {
        let c = esc_cfg(None);
        let mut s = NsState::default();
        let o = step(&mut s, "a", &c, &on("down"), 1000);
        assert_eq!(events(&o), [Event::Firing]);
        assert_eq!(o.notifications[0].receivers, ["bot"]);
        let a = s.alerts.values().next().unwrap();
        assert_eq!(a.phase, Phase::Open);
        let kinds: Vec<_> = a.timeline.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [EntryKind::Fired, EntryKind::Notified]);
        let rev = a.rev;
        assert!(rev >= 1 && s.rev == rev);

        assert!(
            step(&mut s, "a", &c, &on("down"), 1299)
                .notifications
                .is_empty()
        );
        let o = step(&mut s, "a", &c, &on("down"), 1300);
        assert_eq!(events(&o), [Event::Escalated]);
        assert_eq!(o.notifications[0].receivers, ["people"]);
        let a = s.alerts.values().next().unwrap();
        assert_eq!(a.phase, Phase::Escalated);
        assert_eq!(
            a.escalation_reason.as_deref(),
            Some("no acknowledgement within 300s")
        );
        assert!(a.rev > rev);
        // Once.
        assert!(
            step(&mut s, "a", &c, &on("down"), 2000)
                .notifications
                .is_empty()
        );

        // Both hear it resolve.
        let o = step(&mut s, "a", &c, &off("down"), 2100);
        assert_eq!(events(&o), [Event::Resolved]);
        assert_eq!(o.notifications[0].receivers, ["bot", "people"]);
        assert_eq!(s.resolved[0].phase, Phase::Resolved);
        assert_eq!(
            s.resolved[0].timeline.last().unwrap().kind,
            EntryKind::Resolved
        );
    }

    #[test]
    fn an_acknowledgement_stops_the_escalation_clock_and_severity_can_skip_it() {
        let c = esc_cfg(None);
        let mut s = NsState::default();
        step(&mut s, "a", &c, &on("down"), 1000);
        let a = s.alerts.values_mut().next().unwrap();
        a.phase = Phase::Acknowledged;
        a.acked_by = Some("token:bot".into());
        assert!(
            step(&mut s, "a", &c, &on("down"), 5000)
                .notifications
                .is_empty()
        );

        // Warning at or above `notify_humans_at`: both, at once.
        let c = esc_cfg(Some("warning"));
        let mut s = NsState::default();
        let o = step(&mut s, "a", &c, &on("down"), 1000);
        assert_eq!(o.notifications[0].receivers, ["bot", "people"]);
    }

    #[test]
    fn an_unknown_condition_neither_fires_nor_resolves() {
        let c = cfg(
            json!({"id": "down", "deployment": "web", "condition": {"type": "no_healthy_replicas"},
            "receivers": ["ops"]}),
        );
        let mut s = NsState::default();
        step(&mut s, "a", &c, &on("down"), 1000);
        let unknown = vec![("down".to_string(), "web".to_string(), Eval::Unknown)];
        let o = step(&mut s, "a", &c, &unknown, 1100);
        assert!(o.notifications.is_empty());
        assert_eq!(s.alerts.len(), 1, "kept");
        // Unknown does not create one either.
        let mut empty = NsState::default();
        step(&mut empty, "a", &c, &unknown, 1100);
        assert!(empty.alerts.is_empty());
    }

    #[test]
    fn a_manual_resolve_closes_pending_proposals_and_takes_a_revision() {
        let c = cfg(
            json!({"id": "down", "deployment": "web", "condition": {"type": "no_healthy_replicas"},
            "receivers": ["ops"]}),
        );
        let mut s = NsState::default();
        step(&mut s, "a", &c, &on("down"), 1000);
        let fp = s.alerts.keys().next().unwrap().clone();
        s.alerts.get_mut(&fp).unwrap().proposals.push(Proposal {
            id: "p1".into(),
            kind: ProposalKind::Silence,
            body: json!({}),
            rationale: "noise".into(),
            status: ProposalStatus::Pending,
            proposed_by: Actor::of_principal(Some("token:t")),
            proposed_at: 1000,
            decided_by: None,
            decided_at: None,
            outcome: None,
        });
        let before = s.rev;
        let a = s
            .resolve(&fp, 1200, Actor::of_principal(Some("user:u")), "fixed")
            .unwrap();
        assert_eq!(a.phase, Phase::Resolved);
        assert_eq!(a.proposals[0].status, ProposalStatus::Rejected);
        assert_eq!(a.rev, before + 1);
        assert!(s.alerts.is_empty() && s.resolved.len() == 1);
    }

    #[test]
    fn the_timeline_keeps_its_first_entry_and_the_newest() {
        let c = cfg(
            json!({"id": "down", "deployment": "web", "condition": {"type": "no_healthy_replicas"},
            "receivers": ["ops"]}),
        );
        let mut s = NsState::default();
        step(&mut s, "a", &c, &on("down"), 1000);
        let a = s.alerts.values_mut().next().unwrap();
        for i in 0..250 {
            a.record(2000 + i, EntryKind::Note, Actor::system(), format!("n{i}"));
        }
        assert_eq!(a.timeline.len(), MAX_TIMELINE);
        assert_eq!(a.timeline[0].kind, EntryKind::Fired);
        assert_eq!(a.timeline.last().unwrap().text, "n249");
    }

    #[test]
    fn metric_conditions_read_windowed_traffic() {
        let mut samples = Samples::default();
        let t = |total, failed, fast, slow| Traffic {
            total,
            failed,
            // 13 bounds + overflow: put `fast` at <=10ms and `slow` at <=2500ms.
            latency: {
                let mut b = vec![0u64; crate::metrics::LATENCY_BOUNDS_MS.len() + 1];
                b[3] = fast;
                b[10] = slow;
                b
            },
        };
        samples.record_traffic("web", 0, t(1000, 10, 1000, 0));
        samples.record_traffic("web", 300, t(1100, 60, 1050, 50));
        let obs = Observation::default();
        let checks = BTreeMap::new();
        let err = Condition::Metric {
            measure: Measure::ErrorRate,
            op: Op::Gt,
            threshold: 10.0,
            window_secs: 300,
            min_requests: 20,
        };
        let got =
            evaluate_state(&err, "web", &obs, &checks, &samples, 300).expect("50 of 100 failed");
        assert!(got.contains("error_rate 50.0"), "{got}");
        let p99 = Condition::Metric {
            measure: Measure::P99Ms,
            op: Op::Gt,
            threshold: 1000.0,
            window_secs: 300,
            min_requests: 20,
        };
        assert!(evaluate_state(&p99, "web", &obs, &checks, &samples, 300).is_some());
        let rpm = Condition::Metric {
            measure: Measure::RequestsPerMin,
            op: Op::Lt,
            threshold: 5.0,
            window_secs: 300,
            min_requests: 20,
        };
        assert!(
            evaluate_state(&rpm, "web", &obs, &checks, &samples, 300).is_none(),
            "20/min is not below 5"
        );
        let quiet = Condition::Metric {
            measure: Measure::ErrorRate,
            op: Op::Gt,
            threshold: 10.0,
            window_secs: 300,
            min_requests: 500,
        };
        assert!(
            evaluate_state(&quiet, "web", &obs, &checks, &samples, 300).is_none(),
            "too few requests to judge"
        );
        assert!(
            evaluate_state(&err, "api", &obs, &checks, &samples, 300).is_none(),
            "no samples"
        );
    }
}
