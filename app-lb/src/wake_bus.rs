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
//! and `APP_LB_NATS_PREFIX` (default `hws`). Unset URL: no bus, and the
//! planner applies wakes to its own host directly.

use std::sync::Arc;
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
}

impl Settings {
    pub fn from_env() -> Result<Option<Self>, String> {
        let get = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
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
        Ok(Some(Self { servers, creds: get(CREDS_ENV), token: get(TOKEN_ENV), prefix }))
    }
}

impl WakeBus {
    pub async fn connect(settings: &Settings) -> Result<Self, String> {
        let mut opts = async_nats::ConnectOptions::new().name("app-lb");
        if let Some(path) = &settings.creds {
            opts = opts
                .credentials_file(path)
                .await
                .map_err(|e| format!("{CREDS_ENV}: {e}"))?;
        } else if let Some(token) = &settings.token {
            opts = opts.token(token.clone());
        }
        let servers = settings
            .servers
            .iter()
            .map(|s| s.parse::<async_nats::ServerAddr>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{URL_ENV}: {e}"))?;
        let client = opts
            .connect(servers)
            .await
            .map_err(|e| format!("could not connect to NATS ({}): {e}", settings.servers.join(",")))?;
        let js = jetstream::new(client);
        let stream = format!("{}_WAKE", settings.prefix.to_uppercase().replace('-', "_"));
        let subject = format!("{}.wake", settings.prefix);
        js.get_or_create_stream(jetstream::stream::Config {
            name: stream.clone(),
            subjects: vec![subject.clone()],
            retention: RetentionPolicy::Limits,
            storage: StorageType::File,
            max_age: MAX_AGE,
            duplicate_window: DUPLICATE_WINDOW,
            ..Default::default()
        })
        .await
        .map_err(|e| format!("JetStream stream {stream}: {e}"))?;
        Ok(Self { js, subject, stream })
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
        let durable: String = format!("app-lb-wake-{host}")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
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
                match self.consume(&host, &registry).await {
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
    /// schedules when there is no bus: without one, nothing else would.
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
            if wakes.is_planner() {
                wakes.plan_once().await;
            } else if wakes.bus.get().is_none() {
                wakes.hold_own().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a real NATS with JetStream, when `APP_LB_TEST_NATS_URL` names
    /// one (e.g. `docker run --rm -p 4222:4222 nats:2 -js`); skipped otherwise.
    fn test_settings() -> Option<Settings> {
        let url = std::env::var("APP_LB_TEST_NATS_URL").ok()?;
        let prefix = format!("applbtest{}", std::process::id());
        Some(Settings { servers: vec![url], creds: None, token: None, prefix })
    }

    #[tokio::test]
    async fn a_published_wake_reaches_the_host_that_runs_it_once() {
        let Some(settings) = test_settings() else {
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

        // Another namespace's deployment of the same id is not woken.
        let other = Wake { namespace: "acme".into(), lease: "schedule-pm".into(), ..wake.clone() };
        bus.publish(&other).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(d.demand_lease_until("schedule-pm"), None);

        bus.js.delete_stream(&bus.stream).await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
