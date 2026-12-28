//! Scheduled and manual wakes over NATS JetStream (see [`crate::schedule`]).
//!
//! One stream, `<PREFIX>_WAKE`, on the subject `<prefix>.wake`. Fan-out
//! (`Limits` retention) rather than a work queue: every app-lb host has its own
//! durable consumer and keeps the wakes for deployments it runs. Publishing
//! sets `Nats-Msg-Id` to the wake's identity, so the planner's next tick, or a
//! second planner after a fleet-lease handover, does not deliver it twice
//! within the duplicate window; beyond it a repeat is harmless, because a hold
//! is absolute.
//!
//! A host that was down while a wake went by reads it when it comes back,
//! from its durable consumer's position, and holds the pool for whatever is
//! left of it. Messages older than [`MAX_AGE`] are gone by then, and so is any
//! hold they described.
//!
//! Configured by environment: `APP_LB_NATS_URL` (comma-separated servers),
//! with `APP_LB_NATS_CREDS` (a `.creds` file path) or `APP_LB_NATS_TOKEN`,
//! `APP_LB_NATS_PREFIX` (default `hws`) and `APP_LB_NATS_REPLICAS` (the
//! stream's replica count on a JetStream cluster, default 1; an existing
//! stream with fewer is raised, never lowered). Unset URL: no bus, and the
//! planner applies wakes to its own host directly.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_nats::jetstream::{self, consumer::pull::Config as PullConfig};
use async_nats::jetstream::consumer::{AckPolicy, DeliverPolicy};
use async_nats::jetstream::stream::{RetentionPolicy, StorageType};
use futures::StreamExt as _;

use crate::schedule::{self, Applied, Wake};

pub const URL_ENV: &str = "APP_LB_NATS_URL";
pub const CREDS_ENV: &str = "APP_LB_NATS_CREDS";
pub const TOKEN_ENV: &str = "APP_LB_NATS_TOKEN";
pub const PREFIX_ENV: &str = "APP_LB_NATS_PREFIX";
pub const REPLICAS_ENV: &str = "APP_LB_NATS_REPLICAS";
/// JetStream's own ceiling on a stream's replicas.
const MAX_REPLICAS: usize = 5;

/// How long JetStream keeps a wake. A day covers the longest hold.
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// Within this, a wake with the same id is dropped at publish.
const DUPLICATE_WINDOW: Duration = Duration::from_secs(10 * 60);
const RETRY: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct WakeBus {
    js: jetstream::Context,
    subject: String,
    stream: String,
    /// Set while the consumer is attached, cleared when it fails.
    listening: Arc<AtomicBool>,
}

impl std::fmt::Debug for WakeBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WakeBus").field("subject", &self.subject).finish()
    }
}

/// Settings read from the environment; `None` when `APP_LB_NATS_URL` is unset.
#[derive(Clone)]
pub struct Settings {
    servers: Vec<String>,
    creds: Option<String>,
    token: Option<String>,
    prefix: String,
    replicas: usize,
}

impl Settings {
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let get = |k: &str| lookup(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let Some(url) = get(URL_ENV) else { return Ok(None) };
        let servers: Vec<String> = url.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
        if servers.iter().any(|s| s.contains('@')) {
            return Err(format!(
                "{URL_ENV} must not carry credentials in the URL; use {CREDS_ENV} or {TOKEN_ENV}"
            ));
        }
        let prefix = get(PREFIX_ENV).unwrap_or_else(|| "hws".into());
        if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(format!("{PREFIX_ENV}={prefix:?} must be letters, digits, '_' or '-'"));
        }
        let replicas = match get(REPLICAS_ENV) {
            None => 1,
            Some(v) => match v.parse::<usize>() {
                Ok(n) if (1..=MAX_REPLICAS).contains(&n) => n,
                _ => return Err(format!("{REPLICAS_ENV}={v:?} must be a number from 1 to {MAX_REPLICAS}")),
            },
        };
        Ok(Some(Self { servers, creds: get(CREDS_ENV), token: get(TOKEN_ENV), prefix, replicas }))
    }
}

impl Settings {
    /// A JetStream context on a connection of its own, named for the server's
    /// connection list. It reconnects by itself once made.
    pub(crate) async fn connect(&self, name: &str) -> Result<jetstream::Context, String> {
        let mut opts = async_nats::ConnectOptions::new().name(name);
        if let Some(path) = &self.creds {
            opts = opts
                .credentials_file(path)
                .await
                .map_err(|e| format!("{CREDS_ENV}: {e}"))?;
        } else if let Some(token) = &self.token {
            opts = opts.token(token.clone());
        }
        let servers = self
            .servers
            .iter()
            .map(|s| s.parse::<async_nats::ServerAddr>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{URL_ENV}: {e}"))?;
        let client = opts
            .connect(servers)
            .await
            .map_err(|e| format!("could not connect to NATS ({}): {e}", self.servers.join(",")))?;
        Ok(jetstream::new(client))
    }

    /// A stream or subject name under this installation's prefix.
    pub(crate) fn stream_name(&self, suffix: &str) -> String {
        format!("{}_{suffix}", self.prefix.to_uppercase().replace('-', "_"))
    }

    pub(crate) fn subject(&self, suffix: &str) -> String {
        format!("{}.{suffix}", self.prefix)
    }

    /// Get or make `stream`, where every host reads every message: kept for
    /// [`MAX_AGE`] whether or not it was read.
    pub(crate) async fn fan_out_stream(
        &self,
        js: &jetstream::Context,
        stream: &str,
        subject: &str,
    ) -> Result<(), String> {
        let mut existing = js
            .get_or_create_stream(jetstream::stream::Config {
                name: stream.to_string(),
                subjects: vec![subject.to_string()],
                retention: RetentionPolicy::Limits,
                storage: StorageType::File,
                max_age: MAX_AGE,
                duplicate_window: DUPLICATE_WINDOW,
                num_replicas: self.replicas,
                ..Default::default()
            })
            .await
            .map_err(|e| format!("JetStream stream {stream}: {e}"))?;
        // A stream made before the cluster (or by a host with the default)
        // has one replica: raise it, so losing a node does not lose the bus.
        // Never lower it: another host's setting may be the right one.
        let config = existing
            .info()
            .await
            .map_err(|e| format!("JetStream stream {stream}: {e}"))?
            .config
            .clone();
        if config.num_replicas < self.replicas {
            let from = config.num_replicas;
            js.update_stream(jetstream::stream::Config { num_replicas: self.replicas, ..config })
                .await
                .map_err(|e| format!("JetStream stream {stream}: raising replicas to {}: {e}", self.replicas))?;
            tracing::info!(%stream, from, to = self.replicas, "raised the stream's replicas");
        }
        Ok(())
    }
}

/// `role`'s durable consumer name on this host.
pub(crate) fn durable_name(role: &str, host: &str) -> String {
    format!("{role}-{host}")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

impl WakeBus {
    pub async fn connect(settings: &Settings) -> Result<Self, String> {
        let js = settings.connect("app-lb").await?;
        let stream = settings.stream_name("WAKE");
        let subject = settings.subject("wake");
        settings.fan_out_stream(&js, &stream, &subject).await?;
        Ok(Self { js, subject, stream, listening: Arc::default() })
    }

    /// Whether this host is receiving wakes now, not merely connected once.
    pub fn listening(&self) -> bool {
        self.listening.load(Ordering::Relaxed)
    }

    /// Publish one wake and wait for JetStream to store it (or drop it as a
    /// duplicate).
    pub async fn publish(&self, wake: &Wake) -> Result<(), String> {
        let body = serde_json::to_vec(wake).map_err(|e| e.to_string())?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("Nats-Msg-Id", wake.msg_id().as_str());
        self.js
            .publish_with_headers(self.subject.clone(), headers, body.into())
            .await
            .map_err(|e| format!("publish: {e}"))?
            .await
            .map_err(|e| format!("publish ack: {e}"))?;
        Ok(())
    }

    /// This host's durable consumer. New on first creation, so a host that
    /// joins does not replay a day of wakes; after that it resumes where it
    /// left off.
    async fn consumer(&self, host: &str) -> Result<jetstream::consumer::PullConsumer, String> {
        let durable = durable_name("app-lb-wake", host);
        let stream = self.js.get_stream(&self.stream).await.map_err(|e| format!("stream {}: {e}", self.stream))?;
        stream
            .get_or_create_consumer(
                &durable,
                PullConfig {
                    durable_name: Some(durable.clone()),
                    deliver_policy: DeliverPolicy::New,
                    ack_policy: AckPolicy::Explicit,
                    ack_wait: Duration::from_secs(30),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("consumer {durable}: {e}"))
    }

    /// Hold every wake for a deployment this host runs, forever. Reconnects
    /// on error.
    pub fn spawn_consumer(self: Arc<Self>, host: String, registry: Arc<crate::registry::Registry>) {
        tokio::spawn(async move {
            loop {
                let ended = self.consume(&host, &registry).await;
                self.listening.store(false, Ordering::Relaxed);
                match ended {
                    Ok(()) => tracing::warn!("wake consumer ended; reconnecting"),
                    Err(e) => tracing::warn!(error = %e, "wake consumer failed; retrying"),
                }
                tokio::time::sleep(RETRY).await;
            }
        });
    }

    async fn consume(&self, host: &str, registry: &crate::registry::Registry) -> Result<(), String> {
        let consumer = self.consumer(host).await?;
        let mut messages = consumer.messages().await.map_err(|e| e.to_string())?;
        self.listening.store(true, Ordering::Relaxed);
        while let Some(message) = messages.next().await {
            let message = message.map_err(|e| e.to_string())?;
            match serde_json::from_slice::<Wake>(&message.payload) {
                Ok(wake) => match schedule::apply(registry, &wake, crate::deployment::now_secs() as i64) {
                    Applied::Held | Applied::NotHere | Applied::Expired => {}
                },
                // A malformed message is acknowledged and dropped: redelivering
                // it would never make it parse.
                Err(e) => tracing::warn!(error = %e, "dropping a wake message that does not parse"),
            }
            if let Err(e) = message.ack().await {
                tracing::debug!(error = %e, "wake ack failed; it will be redelivered");
            }
        }
        Ok(())
    }
}

/// How a wake was delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    /// Published to JetStream; whichever host runs the deployment holds it.
    Nats,
    /// Applied to this host's registry directly.
    Local,
}

/// Scheduled and manual wakes for this host: the planner, the consumer, and
/// the one way to send a wake that the admin API uses too.
pub struct Wakes {
    settings: Option<Settings>,
    bus: std::sync::OnceLock<Arc<WakeBus>>,
    registry: Arc<crate::registry::Registry>,
    /// This host's name for its durable consumer: the fleet host, or `local`.
    host: String,
    /// In a fleet, the lease that makes this host the planner; alone, `None`
    /// and this host always plans.
    planner: Option<Arc<crate::fleet_sync::Lease>>,
}

impl Wakes {
    pub fn new(
        settings: Option<Settings>,
        registry: Arc<crate::registry::Registry>,
        host: Option<String>,
        planner: Option<Arc<crate::fleet_sync::Lease>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            settings,
            bus: std::sync::OnceLock::new(),
            registry,
            host: host.unwrap_or_else(|| "local".into()),
            planner,
        })
    }

    /// Deliver `wake`: over NATS when connected, else to this host. A
    /// publish that fails is applied here as well, so an outage still wakes
    /// what this host runs.
    pub async fn send(&self, wake: &Wake) -> Result<Delivery, String> {
        let now = crate::deployment::now_secs() as i64;
        if let Some(bus) = self.bus.get() {
            match bus.publish(wake).await {
                Ok(()) => return Ok(Delivery::Nats),
                Err(e) => {
                    tracing::warn!(deployment = %wake.deployment, error = %e, "wake not published; applying it on this host");
                }
            }
        }
        match schedule::apply(&self.registry, wake, now) {
            Applied::Held => Ok(Delivery::Local),
            Applied::Expired => Err("the hold has already ended".into()),
            Applied::NotHere => Err(format!(
                "deployment {:?} does not run on this host and no wake bus ({URL_ENV}) is connected to reach the one that does",
                wake.deployment
            )),
        }
    }

    fn is_planner(&self) -> bool {
        self.planner.as_ref().is_none_or(|l| l.held().is_some())
    }

    /// The planner sends every wake. Any other host relies on receiving them,
    /// so one that is not receiving holds its own deployments' schedules.
    async fn tick(&self, planner: bool) {
        if planner {
            self.plan_once().await;
        } else if !self.bus.get().is_some_and(|bus| bus.listening()) {
            self.hold_own().await;
        }
    }

    async fn plan_once(&self) {
        let now = crate::deployment::now_secs() as i64;
        let specs = self.registry.all_specs();
        for wake in schedule::plan(specs.iter().map(|s| s.as_ref()), now) {
            match self.send(&wake).await {
                Ok(_) => {}
                // Placed on another host and no bus: that host plans nothing
                // (it does not hold the lease), so say so once per tick.
                Err(e) => tracing::debug!(deployment = %wake.deployment, error = %e, "scheduled wake not delivered"),
            }
        }
    }

    /// A host that is not the planner still holds its own deployments'
    /// schedules when no bus reaches it: nothing else would.
    async fn hold_own(&self) {
        let now = crate::deployment::now_secs() as i64;
        let own: Vec<_> = self.registry.deployments().values().map(|d| d.spec.clone()).collect();
        for wake in schedule::plan(own.iter(), now) {
            schedule::apply(&self.registry, &wake, now);
        }
    }
}

/// The background service: connect (retrying), consume, and plan every
/// [`schedule::TICK`].
pub struct Scheduler(pub Arc<Wakes>);

#[async_trait::async_trait]
impl pingora_core::services::background::BackgroundService for Scheduler {
    async fn start(&self, mut shutdown: pingora_core::server::ShutdownWatch) {
        let wakes = self.0.clone();
        if let Some(settings) = wakes.settings.clone() {
            let w = wakes.clone();
            tokio::spawn(async move {
                loop {
                    match WakeBus::connect(&settings).await {
                        Ok(bus) => {
                            let bus = Arc::new(bus);
                            let _ = w.bus.set(bus.clone());
                            tracing::info!("wake bus connected");
                            bus.spawn_consumer(w.host.clone(), w.registry.clone());
                            return;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "wake bus unavailable; scheduled wakes apply per host until it connects");
                            tokio::time::sleep(RETRY).await;
                        }
                    }
                }
            });
        }
        let mut tick = tokio::time::interval(schedule::TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tick.tick() => {}
            }
            wakes.tick(wakes.is_planner()).await;
        }
    }
}

/// A real NATS with JetStream for tests, when `APP_LB_TEST_NATS_URL` names one,
/// under names of the test's own.
#[cfg(test)]
pub(crate) fn test_settings(name: &str) -> Option<Settings> {
    let url = std::env::var("APP_LB_TEST_NATS_URL").ok()?;
    let prefix = format!("applbtest{name}{}", std::process::id());
    Some(Settings { servers: vec![url], creds: None, token: None, prefix, replicas: 1 })
}

#[cfg(test)]
impl Settings {
    /// The one test server's address, and the same settings through another.
    pub(crate) fn through(&self, url: String) -> (String, Self) {
        (self.servers[0].trim_start_matches("nats://").to_string(), Self { servers: vec![url], ..self.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings_from(vars: &[(&str, &str)]) -> Result<Option<Settings>, String> {
        let vars: std::collections::HashMap<String, String> =
            vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Settings::from_lookup(|k| vars.get(k).cloned())
    }

    /// On a three-node cluster (`APP_LB_TEST_NATS_CLUSTER_URL`; skipped
    /// without one): a host on the default makes a one-replica stream, a host
    /// with `APP_LB_NATS_REPLICAS=3` raises it, and the default never lowers it.
    #[tokio::test]
    async fn the_wake_stream_is_raised_on_a_cluster_and_never_lowered() {
        let Ok(url) = std::env::var("APP_LB_TEST_NATS_CLUSTER_URL") else { return };
        let prefix = format!("applbrep{}", std::process::id());
        let at = |replicas| Settings { servers: vec![url.clone()], creds: None, token: None, prefix: prefix.clone(), replicas };
        let replicas = |bus: WakeBus| async move {
            bus.js.get_stream(&bus.stream).await.unwrap().info().await.unwrap().config.num_replicas
        };
        assert_eq!(replicas(WakeBus::connect(&at(1)).await.unwrap()).await, 1);
        assert_eq!(replicas(WakeBus::connect(&at(3)).await.unwrap()).await, 3);
        let bus = WakeBus::connect(&at(1)).await.unwrap();
        assert_eq!(replicas(bus.clone()).await, 3);
        bus.js.delete_stream(&bus.stream).await.unwrap();
    }


    #[test]
    fn replicas_default_to_one_and_must_be_one_to_five() {
        let url = (URL_ENV, "tls://queue.example.com:4222");
        assert_eq!(settings_from(&[url]).unwrap().unwrap().replicas, 1);
        assert_eq!(settings_from(&[url, (REPLICAS_ENV, "3")]).unwrap().unwrap().replicas, 3);
        for bad in ["0", "6", "three", "-1"] {
            let err = settings_from(&[url, (REPLICAS_ENV, bad)]).err().unwrap();
            assert!(err.contains(REPLICAS_ENV), "{err}");
        }
        assert!(settings_from(&[(REPLICAS_ENV, "3")]).unwrap().is_none(), "no URL, no bus");
        assert!(settings_from(&[(URL_ENV, "tls://u:p@queue.example.com:4222")]).is_err());
    }

    /// Against a real NATS with JetStream, when `APP_LB_TEST_NATS_URL` names
    /// one (e.g. `docker run --rm -p 4222:4222 nats:2 -js`); skipped otherwise.
    #[tokio::test]
    async fn a_published_wake_reaches_the_host_that_runs_it_once() {
        let Some(settings) = test_settings("wake") else {
            eprintln!("APP_LB_TEST_NATS_URL unset; skipping");
            return;
        };
        let dir = std::env::temp_dir().join(format!("applb-wake-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let registry = Arc::new(crate::registry::Registry::new(dir.join("deployments.json")));
        registry.upsert(
            serde_json::from_value(serde_json::json!({
                "id": "agent", "routes": [], "vm": {"driver": "firecracker", "port": 8080}
            }))
            .unwrap(),
        );
        let bus = Arc::new(WakeBus::connect(&settings).await.unwrap());
        assert!(!bus.listening(), "connected is not receiving");
        // The durable consumer delivers only what arrives after it exists.
        bus.consumer("test-host").await.unwrap();
        bus.clone().spawn_consumer("test-host".into(), registry.clone());

        let now = crate::deployment::now_secs() as i64;
        let wake = Wake {
            deployment: "agent".into(),
            namespace: "default".into(),
            lease: "schedule-am".into(),
            fire_at: now,
            hold_until: now + 600,
        };
        // Twice, as two planners would: JetStream keeps one.
        bus.publish(&wake).await.unwrap();
        bus.publish(&wake).await.unwrap();
        let info = bus.js.get_stream(&bus.stream).await.unwrap().info().await.unwrap().clone();
        assert_eq!(info.state.messages, 1, "Nats-Msg-Id must collapse the duplicate");

        let d = registry.get("agent").unwrap();
        for _ in 0..50 {
            if d.demand_lease_until("schedule-am").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(d.demand_lease_until("schedule-am"), Some((now + 600) as u64));
        assert_eq!(d.desired_replicas(), 1);
        assert!(bus.listening());

        // Another namespace's deployment of the same id is not woken.
        let other = Wake { namespace: "acme".into(), lease: "schedule-pm".into(), ..wake.clone() };
        bus.publish(&other).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(d.demand_lease_until("schedule-pm"), None);

        bus.js.delete_stream(&bus.stream).await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A bus that connected once and then lost its servers must not leave a
    /// host that is not the planner without its own schedules.
    #[tokio::test]
    async fn a_host_that_stopped_receiving_holds_its_own_schedules() {
        let dir = std::env::temp_dir().join(format!("applb-wake-down-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let registry = Arc::new(crate::registry::Registry::new(dir.join("deployments.json")));
        registry.upsert(
            serde_json::from_value(serde_json::json!({
                "id": "agent", "routes": [], "vm": {"driver": "firecracker", "port": 8080},
                "scaling": {"schedules": [{"name": "am", "cron": "* * * * *", "awake_for_secs": 600}]}
            }))
            .unwrap(),
        );
        let wakes = Wakes::new(None, registry.clone(), Some("b".into()), None);
        // Nothing listens on this port; the client keeps trying by itself.
        let client = async_nats::ConnectOptions::new()
            .retry_on_initial_connect()
            .connect("nats://127.0.0.1:1")
            .await
            .unwrap();
        let bus = WakeBus {
            js: jetstream::new(client),
            subject: "hws.wake".into(),
            stream: "HWS_WAKE".into(),
            listening: Arc::default(),
        };
        let listening = bus.listening.clone();
        wakes.bus.set(Arc::new(bus)).unwrap();
        let held = || registry.get("agent").unwrap().demand_lease_until("schedule-am");

        listening.store(true, Ordering::Relaxed);
        wakes.tick(false).await;
        assert_eq!(held(), None, "the planner's wake is on its way");
        listening.store(false, Ordering::Relaxed);
        wakes.tick(false).await;
        assert!(held().is_some(), "no wake can arrive");
        let _ = std::fs::remove_dir_all(dir);
    }
}
