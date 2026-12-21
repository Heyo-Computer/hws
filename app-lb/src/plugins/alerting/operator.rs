//! Host-local operator alerts. No namespace installs or namespace routes.
//! Fleet configuration is shared, but observations and durable state are local:
//! a home-only evaluator cannot see another host's waiters or create failures.

use super::config::{Condition, Receiver, Rule, Severity};
use super::*;

pub const PLUGIN_ID: &str = "scheduling-alerts";
const FAILURE_WINDOW_SECS: u64 = 600;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// An operator-owned namespace containing the webhook signing secret.
    secret_namespace: String,
    receivers: Vec<Receiver>,
    #[serde(default = "pending_secs")]
    pending_secs: u64,
    #[serde(default = "repeat_secs")]
    repeat_secs: u64,
    #[serde(default)]
    allow_insecure: Option<bool>,
    #[serde(default)]
    allow_private: Option<bool>,
}

fn pending_secs() -> u64 {
    300
}
fn repeat_secs() -> u64 {
    3600
}

impl Config {
    fn policy(&self) -> crate::net_guard::Policy {
        crate::net_guard::Policy::resolve(self.allow_insecure, self.allow_private)
    }

    fn rules(&self) -> AlertingConfig {
        AlertingConfig {
            receivers: self.receivers.clone(),
            checks: Vec::new(),
            rules: vec![
                Rule {
                    id: "scheduling_failed".into(),
                    deployment: "*".into(),
                    condition: Condition::SchedulingFailures {
                        window_secs: FAILURE_WINDOW_SECS,
                    },
                    for_secs: 0,
                    severity: Severity::Critical,
                    receivers: self.receivers.iter().map(|r| r.id.clone()).collect(),
                    repeat_secs: self.repeat_secs,
                },
                Rule {
                    id: "scheduling_pending".into(),
                    deployment: "*".into(),
                    condition: Condition::SchedulingPending,
                    for_secs: self.pending_secs,
                    severity: Severity::Critical,
                    receivers: self.receivers.iter().map(|r| r.id.clone()).collect(),
                    repeat_secs: self.repeat_secs,
                },
            ],
        }
    }
}

fn parse(value: &Value) -> Result<Config, String> {
    let cfg: Config = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    if !crate::config::is_valid_namespace(&cfg.secret_namespace) {
        return Err("secret_namespace must name an operator-owned namespace".into());
    }
    if !(15..=86_400).contains(&cfg.pending_secs) {
        return Err("pending_secs must be between 15 and 86400".into());
    }
    if cfg.receivers.is_empty() || cfg.receivers.iter().any(|r| r.secret.is_none()) {
        return Err(
            "at least one receiver is required; every receiver must have a signing secret".into(),
        );
    }
    config::parse_install(
        &serde_json::to_value(cfg.rules()).map_err(|e| e.to_string())?,
        cfg.policy(),
    )?;
    Ok(cfg)
}

pub struct SchedulingAlerts {
    me: Weak<Self>,
    registry: Arc<Registry>,
    host: String,
    metrics: OnceLock<Arc<Metrics>>,
    config: RwLock<Option<Config>>,
    store: Store,
    writes: tokio::sync::Mutex<()>,
    deliverer: Arc<Deliverer>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl SchedulingAlerts {
    pub fn new(
        registry: Arc<Registry>,
        secrets: Arc<SecretStore>,
        state_dir: impl Into<PathBuf>,
        host: String,
    ) -> Arc<Self> {
        let path = state_dir.into().join("scheduling-alerts.json");
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            registry,
            host,
            metrics: OnceLock::new(),
            config: RwLock::new(None),
            store: Store::from_document(Arc::new(FileDocument::new(&path, FileOptions::PLAIN))),
            writes: tokio::sync::Mutex::new(()),
            deliverer: Deliverer::new(secrets),
            tasks: Mutex::new(Vec::new()),
        })
    }

    pub fn attach(&self, metrics: Arc<Metrics>) {
        let _ = self.metrics.set(metrics);
    }

    pub(super) async fn tick_at(&self, now: u64) {
        let _held = self.writes.lock().await;
        let Some(cfg) = self.config.read().unwrap().clone() else {
            return;
        };
        let Some(metrics) = self.metrics.get() else {
            return;
        };
        // A corrupt file must not silently reset deduplication on every restart.
        if self.store.broken.is_some() {
            return;
        }
        let rules = cfg.rules();
        let mut all = self.store.namespaces.lock().unwrap();
        let before = all.clone();
        let mut changed = false;
        let mut active = BTreeMap::<String, Vec<_>>::new();
        let deployments = self.registry.deployments();
        for d in deployments.values().filter(|d| d.spec.is_managed()) {
            let a = metrics.deployment_snapshot(&d.spec.id).autoscale;
            let failures = &mut all
                .entry(d.spec.namespace.clone())
                .or_default()
                .scheduling_failures;
            let previous = failures.get(&d.spec.id).copied().unwrap_or(0);
            let latest = previous.max(a.last_scheduling_failure_at);
            if latest > 0 && now.saturating_sub(latest) < FAILURE_WINDOW_SECS && latest != previous
            {
                failures.insert(d.spec.id.clone(), latest);
                changed = true;
            }
            let obs = Observation {
                available: d.backends().iter().filter(|b| b.is_available()).count() as u32,
                desired: Some(d.desired_replicas()),
                waiters: d.waiters(),
                last_scheduling_failure_at: latest,
                last_boot_error: d.last_boot_error(),
                ..Default::default()
            };
            for rule in &rules.rules {
                let mut summary = engine::evaluate(
                    &rule.condition,
                    &d.spec.id,
                    &obs,
                    &BTreeMap::new(),
                    &Samples::default(),
                    now,
                );
                if let Some(s) = &mut summary {
                    *s = format!("{} / {}: {s}", self.host, d.spec.namespace);
                    if rule.condition == Condition::SchedulingPending {
                        if let Some(wait) = d.image_wait() {
                            s.push_str(&format!("; image: {wait}"));
                        }
                    }
                }
                active.entry(d.spec.namespace.clone()).or_default().push((
                    rule.id.clone(),
                    d.spec.id.clone(),
                    summary,
                ));
            }
        }
        // Evaluate vanished namespaces too, to resolve deleted deployments.
        for ns in all.keys() {
            active.entry(ns.clone()).or_default();
        }
        let mut jobs = Vec::new();
        for (ns, active) in active {
            let state = all.entry(ns.clone()).or_default();
            let count = state.scheduling_failures.len();
            state.scheduling_failures.retain(|id, t| {
                now.saturating_sub(*t) < FAILURE_WINDOW_SECS
                    && deployments
                        .get(id.as_str())
                        .is_some_and(|d| d.spec.namespace == ns && d.spec.is_managed())
            });
            changed |= count != state.scheduling_failures.len();
            // Host identity is part of the fingerprint, including for spread pools.
            let outcome = engine::step(state, &format!("{}/{ns}", self.host), &rules, &active, now);
            changed |= outcome.changed;
            for n in outcome.notifications {
                let mut payload = AlertPayload::from(&n.alert);
                payload.labels.insert("namespace".into(), ns.clone());
                payload.labels.insert("host".into(), self.host.clone());
                payload.labels.insert("scope".into(), "operator".into());
                for receiver in &cfg.receivers {
                    let delivery_id = delivery::new_delivery_id();
                    jobs.push(Job {
                        // Delivery credentials and logs belong to the operator,
                        // never to the customer named in the payload.
                        namespace: cfg.secret_namespace.clone(),
                        receiver: receiver.clone(),
                        event: delivery::event_header(n.event.as_str()),
                        fingerprint: Some(n.alert.fingerprint.clone()),
                        body: delivery::body(
                            receiver.format,
                            &ns,
                            n.event.as_str(),
                            &payload,
                            &delivery_id,
                        ),
                        delivery_id,
                    });
                }
            }
        }
        if changed && let Err(e) = self.store.persist(&all) {
            tracing::error!(error = %e, "could not persist operator scheduling alerts");
            *all = before;
            return;
        }
        for job in jobs {
            self.deliverer.enqueue(job);
        }
    }
}

#[async_trait]
impl Plugin for SchedulingAlerts {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: PLUGIN_ID,
            name: "Operator scheduling alerts",
            description: "Signed operator alerts for failed and stuck managed capacity across all local namespaces. Runs on every fleet host; no namespace installs.",
            config_schema: json!({"type": "object", "required": ["secret_namespace", "receivers"],
                "properties": {"secret_namespace": {"type": "string"}, "receivers": {"type": "array"},
                    "pending_secs": {"type": "integer", "default": 300},
                    "repeat_secs": {"type": "integer", "default": 3600},
                    "allow_insecure": {"type": "boolean"}, "allow_private": {"type": "boolean"}}}),
        }
    }
    fn validate(&self, config: &Value) -> Result<(), String> {
        parse(config).map(|_| ())
    }
    fn every_host(&self, _config: &Value) -> bool {
        true
    }

    async fn apply(&self, config: Option<Value>) -> Result<(), String> {
        let cfg = config.as_ref().map(parse).transpose()?;
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let _held = self.writes.lock().await;
        if let Some(old) = self.config.read().unwrap().as_ref() {
            self.deliverer.forget(&old.secret_namespace);
        }
        *self.config.write().unwrap() = cfg.clone();
        let Some(cfg) = cfg else { return Ok(()) };
        self.deliverer.set_policy(cfg.policy());
        let me = self.me.clone();
        let ticker = tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(config::DEFAULT_TICK_SECS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(me) = me.upgrade() else { return };
                me.tick_at(now_secs()).await;
            }
        });
        self.tasks
            .lock()
            .unwrap()
            .extend([ticker, tokio::spawn(self.deliverer.clone().run())]);
        Ok(())
    }

    async fn status(&self) -> Value {
        json!({"host": self.host, "state_error": self.store.broken,
            "active": self.store.namespaces.lock().unwrap().values().map(|s| s.alerts.len()).sum::<usize>(),
            "deliveries": self.deliverer.stats()})
    }
}
