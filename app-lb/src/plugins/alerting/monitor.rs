//! app-obs owns the queries. Each namespace's rules, incidents and last
//! evaluated minutes share a CAS record with the notification outbox.
//! Rule revisions fence edits independently
//! of the store revision, which changes even on uneventful evaluations.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::config::{self, AlertingConfig, Condition, Rule, Severity};
use super::delivery::{self, AlertPayload, Deliverer, Job};
use super::engine::{self, AlertStatus, Notification, NsState, Silence};
use crate::deployment::now_secs;
use crate::fleet_store::{Collection, Expect, StoreError};
use crate::plugins::{PluginHost, PluginRecord};
use crate::secrets::SecretStore;

const MAX_RULES: usize = 64;
const HISTORY: usize = 20;
type Error = (StatusCode, &'static str);
const BAD_RULE: Error = (StatusCode::BAD_REQUEST, "invalid monitor rule");
const INVALID: Error = (StatusCode::BAD_REQUEST, "invalid monitor request");
const STALE: Error = (StatusCode::CONFLICT, "monitor changed; reload and retry");
const UNAVAILABLE: Error = (StatusCode::SERVICE_UNAVAILABLE, "monitor storage unavailable");

#[derive(Deserialize)]
struct Settings {
    name: String,
    service: String,
    environment: String,
    enabled: bool,
    severity: Severity,
    sustain_minutes: u64,
    repeat_minutes: u64,
    receiver: String,
}

impl Settings {
    fn parse(rule: &Value) -> Result<Self, Error> {
        if !rule.is_object() || rule.to_string().len() > crate::obs_alerts::MAX_RULE_BYTES {
            return Err(BAD_RULE);
        }
        let s: Self = serde_json::from_value(rule.clone()).map_err(|_| BAD_RULE)?;
        if s.name.trim().is_empty() || s.service.trim().is_empty()
            || [&s.name, &s.service, &s.environment].iter().any(|v| v.len() > 256 || v.contains(char::is_control))
            || s.severity == Severity::Info || s.sustain_minutes > 1440
            || !(1..=10080).contains(&s.repeat_minutes)
        {
            return Err(BAD_RULE);
        }
        Ok(s)
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    revision: String,
    rule: Value,
    state: NsState,
    last_minute: Option<u64>,
    #[serde(default)]
    unknown: bool,
    #[serde(default)]
    deleted: bool,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pending: VecDeque<Pending>,
}

// Never persist a webhook URL, its headers or its signing secret here.
#[derive(Serialize, Deserialize)]
struct Pending {
    delivery_id: String,
    receiver_hash: [u8; 32],
    event: String,
    body: String,
    lease_until: u64,
}

type Rules = BTreeMap<String, Record>;

fn token() -> String {
    let mut bytes = [0; 16];
    openssl::rand::rand_bytes(&mut bytes).expect("entropy for monitor identity");
    engine::hex(&bytes)
}

impl Record {
    fn view(&self, id: &str) -> Value {
        json!({
            "id": id, "revision": self.revision, "rule": self.rule,
            "incident": self.state.alerts.values().next(), "history": self.state.resolved,
            "silenced_until": self.state.silences.first().map(|s| s.until).filter(|t| *t > now_secs()),
            "last_minute": self.last_minute,
            "unknown": self.last_minute.is_none() || self.unknown,
        })
    }

    fn step(&mut self, ns: &str, id: &str, summary: Option<String>, at: u64) -> Result<Vec<Notification>, Error> {
        let s = Settings::parse(&self.rule)?;
        let cfg = AlertingConfig {
            rules: vec![Rule {
                id: id.into(), deployment: s.service.clone(), condition: Condition::Monitor,
                for_secs: s.sustain_minutes * 60, repeat_secs: s.repeat_minutes * 60,
                receivers: (!s.receiver.is_empty()).then_some(s.receiver).into_iter().collect(),
                severity: s.severity,
            }],
            ..Default::default()
        };
        let active = [(id.to_owned(), s.service, summary)];
        let mut out = engine::step(&mut self.state, ns, &cfg, &active, at);
        for alert in self.state.alerts.values_mut().chain(out.notifications.iter_mut().map(|n| &mut n.alert)) {
            alert.labels.insert("name".into(), s.name.clone());
            alert.labels.insert("environment".into(), s.environment.clone());
        }
        while self.state.resolved.len() > HISTORY {
            self.state.resolved.pop_front();
        }
        Ok(out.notifications)
    }

    fn evaluate(&mut self, ns: &str, id: &str, req: &Value) -> Result<Option<Vec<Notification>>, Error> {
        if self.rule["enabled"] != true {
            return Err(STALE);
        }
        let minute = req["minute"].as_u64().filter(|t| t % 60_000 == 0).ok_or(INVALID)?;
        let unknown = req["unknown"].as_bool().ok_or(INVALID)?;
        let summary = match req.get("summary") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() && s.len() <= 2048 => Some(s.clone()),
            _ => return Err(INVALID),
        };
        if self.last_minute.is_some_and(|last| last >= minute) {
            return Ok(None);
        }
        // A gap is not evidence of a sustained breach. Unknown observations
        // neither resolve nor repeat an already firing incident.
        if unknown || self.last_minute.is_some_and(|last| minute - last > 60_000) {
            self.state.alerts.retain(|_, a| a.status == AlertStatus::Firing);
        }
        self.last_minute = Some(minute);
        self.unknown = unknown;
        if unknown {
            return Ok(Some(Vec::new()));
        }
        self.step(ns, id, summary, minute / 1000).map(Some)
    }
}

#[derive(Clone)]
pub struct Monitor {
    store: Arc<dyn Collection>,
    // FileCollection revisions are process-local. Serialize the read with
    // the write here as well as using CAS against other fleet members.
    writes: Arc<Mutex<()>>,
    deliverer: Arc<Deliverer>,
}

impl Monitor {
    pub fn new(store: Arc<dyn Collection>, secrets: Arc<SecretStore>) -> Self {
        Self { store, writes: Arc::default(), deliverer: Deliverer::new(secrets) }
    }

    // The evaluator can fail over to a member other than the alerting
    // plugin's home. Read its actual installed configuration, not the local
    // running plugin's set of active namespaces or a caller-supplied URL.
    fn install(&self, plugins: &dyn Collection, ns: &str) -> Result<AlertingConfig, Error> {
        let Some((bytes, _)) = plugins.get_authoritative(super::PLUGIN_ID).map_err(|_| UNAVAILABLE)? else {
            return Ok(AlertingConfig::default());
        };
        let plugin: PluginRecord = serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?;
        let Some(install) = plugin.installs.get(ns).filter(|_| plugin.enabled) else {
            return Ok(AlertingConfig::default());
        };
        let policy = config::parse_fleet(&plugin.config).map_err(|_| UNAVAILABLE)?.policy();
        self.deliverer.set_policy(policy);
        Ok(config::parse_install(&install.config, policy).unwrap_or_default())
    }

    fn commit(&self, ns: &str, rules: &Rules, expect: Expect) -> Result<(), Error> {
        let result = if rules.is_empty() {
            self.store.delete(ns, expect).map(|_| ())
        } else {
            let bytes = serde_json::to_vec(rules).map_err(|_| UNAVAILABLE)?;
            self.store.put(ns, &bytes, expect).map(|_| ())
        };
        result.map_err(|e| match e {
            StoreError::Conflict { .. } => STALE,
            _ => UNAVAILABLE,
        })
    }

    // Called on the blocking pool. Claim only the head so recovery cannot
    // overtake firing. Completion and the next claim share one CAS.
    fn drain(&self, plugins: Arc<dyn Collection>, ns: String, id: String, done: Option<(String, u64)>) -> Result<(), Error> {
        let _guard = self.writes.lock().map_err(|_| UNAVAILABLE)?;
        let Some((bytes, rev)) = self.store.get_authoritative(&ns).map_err(|_| UNAVAILABLE)? else { return Ok(()) };
        let mut rules: Rules = serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?;
        let Some(r) = rules.get_mut(&id) else { return Ok(()) };
        if let Some((key, lease)) = done {
            if !r.pending.front().is_some_and(|p| p.delivery_id == key && p.lease_until == lease) { return Ok(()); }
            r.pending.pop_front();
        } else if r.pending.front().is_none_or(|p| p.lease_until > now_secs()) {
            return Ok(());
        }
        while let Some(p) = r.pending.front_mut() {
            let install = self.install(plugins.as_ref(), &ns)?;
            let Some(receiver) = install.receivers.into_iter().find(|receiver| {
                openssl::sha::sha256(&serde_json::to_vec(receiver).unwrap()) == p.receiver_hash
            }) else {
                tracing::warn!(%ns, delivery = %p.delivery_id, "discarding notification for changed or removed receiver");
                r.pending.pop_front();
                continue;
            };
            let Ok(permit) = self.deliverer.permits.clone().try_acquire_owned() else { break };
            let lease = now_secs() + 120;
            p.lease_until = lease;
            let job = Job {
                namespace: ns.clone(), receiver, event: delivery::event_header(&p.event),
                fingerprint: None, body: p.body.as_bytes().to_vec(), delivery_id: p.delivery_id.clone(),
            };
            self.commit(&ns, &rules, Expect::Revision(rev))?;
            let me = self.clone();
            tokio::spawn(async move {
                let key = job.delivery_id.clone();
                // Even a stalled DNS lookup must end before another member
                // can take over the lease. The feed retries expired claims.
                if tokio::time::timeout(Duration::from_secs(90), me.deliverer.deliver(job)).await.is_err() { return; }
                drop(permit);
                tokio::task::spawn_blocking(move || {
                    if let Err(e) = me.drain(plugins, ns, id, Some((key, lease))) {
                        tracing::warn!(?e, "could not settle monitor notification");
                    }
                });
            });
            return Ok(());
        }
        if r.deleted && r.pending.is_empty() { rules.remove(&id); }
        self.commit(&ns, &rules, Expect::Revision(rev))
    }

    fn all(&self, host: &PluginHost) -> Result<Value, Error> {
        let mut enabled = Vec::new();
        // The feed's local snapshot is enough for discovery. Every evaluation
        // checks the authoritative rule revision and enabled flag again.
        for entry in self.store.list().map_err(|_| UNAVAILABLE)? {
            let rules: Rules = serde_json::from_slice(&entry.body.map_err(|_| UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
            for (id, r) in rules {
                if r.pending.front().is_some_and(|p| p.lease_until <= now_secs()) {
                    if let Err(e) = self.drain(host.store.backing.clone(), entry.key.clone(), id.clone(), None) {
                        tracing::warn!(?e, "could not recover monitor notification");
                    }
                }
                if r.rule["enabled"] == true {
                    enabled.push(json!({"namespace":entry.key, "id":id, "revision":r.revision, "rule":r.rule}));
                }
            }
        }
        Ok(json!({"rules":enabled}))
    }

    pub fn handle(&self, host: &PluginHost, req: Value) -> Result<Value, Error> {
        let action = req["action"].as_str().ok_or(INVALID)?;
        match action {
            "all" if req.get("namespace").is_none() => return self.all(host),
            "list" | "create" | "update" | "delete" | "ack" | "silence" | "evaluate" => {}
            _ => return Err(INVALID),
        }
        let ns = req["namespace"].as_str().filter(|n| n.len() <= 200 && crate::config::is_valid_namespace(n)).ok_or(INVALID)?;
        let _guard = self.writes.lock().map_err(|_| UNAVAILABLE)?;
        let (mut rules, expect): (Rules, _) = match self.store.get_authoritative(ns).map_err(|_| UNAVAILABLE)? {
            Some((bytes, rev)) => (serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?, Expect::Revision(rev)),
            None => (Rules::new(), Expect::Absent),
        };
        let install = self.install(host.store.backing.as_ref(), ns)?;
        if action == "list" {
            let rules: Vec<_> = rules.iter().filter(|(_, r)| !r.deleted).map(|(id, r)| r.view(id)).collect();
            let receivers: Vec<_> = install.receivers.iter().map(|r| &r.id).collect();
            return Ok(json!({"rules":rules, "receivers":receivers}));
        }
        let id = if action == "create" {
            if rules.len() >= MAX_RULES {
                return Err((StatusCode::CONFLICT, "namespace monitor limit reached"));
            }
            token()
        } else {
            let id = req["id"].as_str().ok_or(INVALID)?;
            let revision = req["revision"].as_str().ok_or(INVALID)?;
            let r = rules.get(id).filter(|r| !r.deleted).ok_or((StatusCode::NOT_FOUND, "monitor not found"))?;
            if r.revision != revision {
                return Err(STALE);
            }
            id.to_owned()
        };
        let mut notifications = Vec::new();
        match action {
            "create" | "update" => {
                let rule = &req["rule"];
                let s = Settings::parse(rule)?;
                let old = rules.get(&id);
                let disabling = !s.enabled && old.is_some_and(|r| r.rule["receiver"] == s.receiver);
                if !s.receiver.is_empty() && !disabling && !install.receivers.iter().any(|r| r.id == s.receiver) {
                    return Err((StatusCode::BAD_REQUEST, "receiver not installed in this namespace"));
                }
                let mut r = Record {
                    rule: rule.clone(), revision: token(), state: NsState::default(),
                    last_minute: None, unknown: true, pending: VecDeque::new(), deleted: false,
                };
                if let Some(old) = rules.get_mut(&id) {
                    if old.rule == *rule {
                        return Ok(old.view(&id));
                    }
                    // Close the old definition with its original receiver.
                    notifications = old.step(ns, &id, None, now_secs())?;
                    r.state = std::mem::take(&mut old.state);
                    r.pending = std::mem::take(&mut old.pending);
                }
                rules.insert(id.clone(), r);
            }
            "delete" => {
                let old = rules.get_mut(&id).ok_or(STALE)?;
                notifications = old.step(ns, &id, None, now_secs())?;
                old.deleted = true;
                old.rule["enabled"] = json!(false);
            }
            "ack" => {
                let fp = req["fingerprint"].as_str().ok_or(INVALID)?;
                let r = rules.get_mut(&id).ok_or(STALE)?;
                let incident = r.state.alerts.get_mut(fp).filter(|a| a.status == AlertStatus::Firing).ok_or(STALE)?;
                incident.acked_by = Some("app-obs".into());
                incident.acked_at = Some(now_secs());
            }
            "silence" => {
                let until = req["until"].as_u64().ok_or(INVALID)?;
                let r = rules.get_mut(&id).ok_or(STALE)?;
                r.state.silences.clear();
                if until != 0 {
                    if until <= now_secs() {
                        return Err(INVALID);
                    }
                    r.state.silences.push(Silence {
                        id: id.clone(), until, created_at: now_secs(), matchers: Default::default(),
                        created_by: Some("app-obs".into()), comment: String::new(),
                    });
                }
            }
            "evaluate" => {
                let r = rules.get_mut(&id).ok_or(STALE)?;
                let Some(events) = r.evaluate(ns, &id, &req)? else {
                    return Ok(json!({"ok":true, "applied":false}));
                };
                notifications = events;
            }
            _ => return Err(INVALID),
        }
        let record = rules.get_mut(&id).ok_or(STALE)?;
        for n in notifications {
            let Some(receiver) = install.receivers.iter().find(|r| n.receivers.contains(&r.id)) else { continue };
            if record.pending.len() >= 32 { return Err(UNAVAILABLE); }
            let delivery_id = delivery::new_delivery_id();
            let mut payload = AlertPayload::from(&n.alert);
            payload.rule = n.alert.labels["name"].clone();
            record.pending.push_back(Pending {
                receiver_hash: openssl::sha::sha256(&serde_json::to_vec(receiver).map_err(|_| UNAVAILABLE)?),
                event: n.event.as_str().into(), lease_until: 0,
                body: String::from_utf8(delivery::body(receiver.format, ns, n.event.as_str(), &payload, &delivery_id)).map_err(|_| UNAVAILABLE)?,
                delivery_id,
            });
        }
        let ready = record.pending.front().is_some_and(|p| p.lease_until <= now_secs());
        if record.deleted && record.pending.is_empty() { rules.remove(&id); }
        self.commit(ns, &rules, expect)?;
        drop(_guard);
        if ready {
            if let Err(e) = self.drain(host.store.backing.clone(), ns.into(), id.clone(), None) {
                tracing::warn!(?e, "deferring monitor delivery to next feed");
            }
        }
        Ok(match action {
            "delete" => json!({"ok":true}),
            "evaluate" => json!({"ok":true, "applied":true}),
            _ => rules[&id].view(&id),
        })
    }
}
