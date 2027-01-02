//! app-obs owns the queries. Each namespace's rules, incidents and last
//! evaluated minutes share a CAS record. Only the writer that committed the
//! transition may enqueue it; a crash between commit and enqueue can lose a
//! notification, never replay it. Rule revisions fence edits independently
//! of the store revision, which changes even on uneventful evaluations.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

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

pub struct Monitor {
    store: Arc<dyn Collection>,
    // FileCollection revisions are process-local. Serialize the read with
    // the write here as well as using CAS against other fleet members.
    writes: Mutex<()>,
    deliverer: Arc<Deliverer>,
    worker: OnceLock<tokio::task::JoinHandle<()>>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

impl Monitor {
    pub fn new(store: Arc<dyn Collection>, secrets: Arc<SecretStore>) -> Self {
        Self { store, writes: Mutex::new(()), deliverer: Deliverer::new(secrets), worker: OnceLock::new() }
    }

    // The evaluator can fail over to a member other than the alerting
    // plugin's home. Read its actual installed configuration, not the local
    // running plugin's set of active namespaces or a caller-supplied URL.
    fn install(&self, host: &PluginHost, ns: &str) -> Result<AlertingConfig, Error> {
        let Some((bytes, _)) = host.store.backing.get_authoritative(super::PLUGIN_ID).map_err(|_| UNAVAILABLE)? else {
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

    fn all(&self) -> Result<Value, Error> {
        let mut enabled = Vec::new();
        // The feed's local snapshot is enough for discovery. Every evaluation
        // checks the authoritative rule revision and enabled flag again.
        for entry in self.store.list().map_err(|_| UNAVAILABLE)? {
            let rules: Rules = serde_json::from_slice(&entry.body.map_err(|_| UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
            for (id, r) in rules {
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
            "all" if req.get("namespace").is_none() => return self.all(),
            "list" | "create" | "update" | "delete" | "ack" | "silence" | "evaluate" => {}
            _ => return Err(INVALID),
        }
        let ns = req["namespace"].as_str().filter(|n| n.len() <= 200 && crate::config::is_valid_namespace(n)).ok_or(INVALID)?;
        let _guard = self.writes.lock().map_err(|_| UNAVAILABLE)?;
        let (mut rules, expect): (Rules, _) = match self.store.get_authoritative(ns).map_err(|_| UNAVAILABLE)? {
            Some((bytes, rev)) => (serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?, Expect::Revision(rev)),
            None => (Rules::new(), Expect::Absent),
        };
        let install = self.install(host, ns)?;
        if action == "list" {
            let rules: Vec<_> = rules.iter().map(|(id, r)| r.view(id)).collect();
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
            let r = rules.get(id).ok_or((StatusCode::NOT_FOUND, "monitor not found"))?;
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
                    last_minute: None, unknown: true,
                };
                if let Some(old) = rules.get_mut(&id) {
                    if old.rule == *rule {
                        return Ok(old.view(&id));
                    }
                    // Close the old definition with its original receiver.
                    notifications = old.step(ns, &id, None, now_secs())?;
                    r.state = std::mem::take(&mut old.state);
                }
                rules.insert(id.clone(), r);
            }
            "delete" => {
                let mut old = rules.remove(&id).ok_or(STALE)?;
                notifications = old.step(ns, &id, None, now_secs())?;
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
        let commit = if rules.is_empty() {
            self.store.delete(ns, expect).map(|_| ())
        } else {
            let bytes = serde_json::to_vec(&rules).map_err(|_| UNAVAILABLE)?;
            self.store.put(ns, &bytes, expect).map(|_| ())
        };
        commit.map_err(|e| match e {
            StoreError::Conflict { .. } => STALE,
            _ => UNAVAILABLE,
        })?;
        for n in notifications {
            let Some(receiver) = install.receivers.iter().find(|r| n.receivers.contains(&r.id)) else { continue };
            self.worker.get_or_init(|| tokio::spawn(self.deliverer.clone().run()));
            let delivery_id = delivery::new_delivery_id();
            let mut payload = AlertPayload::from(&n.alert);
            payload.rule = n.alert.labels["name"].clone();
            self.deliverer.enqueue(Job {
                namespace: ns.into(), receiver: receiver.clone(), event: delivery::event_header(n.event.as_str()),
                fingerprint: Some(n.alert.fingerprint),
                body: delivery::body(receiver.format, ns, n.event.as_str(), &payload, &delivery_id),
                delivery_id,
            });
        }
        Ok(match action {
            "delete" => json!({"ok":true}),
            "evaluate" => json!({"ok":true, "applied":true}),
            _ => rules[&id].view(&id),
        })
    }
}
