//! A page when the fleet store is unreachable.
//!
//! The store is the one thing every alerting path in the fleet depends on:
//! namespace alerting rules and app-obs alert rules both live in it, and the
//! app-obs evaluator's lease is in it too. So when the store goes away those
//! paths go quiet exactly when they are needed. This one keeps nothing in the
//! store: each host watches its own view of it and posts to an operator
//! webhook from its own environment.
//!
//! - `APP_LB_FLEET_STORE_ALERT_URL`: where to post. Unset, nothing is sent.
//!   It usually embeds a credential (a Slack incoming webhook does), so it is
//!   never logged.
//! - `APP_LB_FLEET_STORE_ALERT_FORMAT`: `json` (default) or `slack`.
//! - `APP_LB_FLEET_STORE_ALERT_AFTER_SECS`: how long the store must have been
//!   unreachable before the first post (default 60).
//! - `APP_LB_FLEET_STORE_ALERT_REPEAT_SECS`: how often to post again while it
//!   stays unreachable (default 1800).
//!
//! Every host posts for itself, so a fleet-wide outage sends one message per
//! host — which is also how a reader tells "the store is down" from "this host
//! cannot reach it". A recovery is posted once, and only after a firing one.

use async_trait::async_trait;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const URL_ENV: &str = "APP_LB_FLEET_STORE_ALERT_URL";
pub const FORMAT_ENV: &str = "APP_LB_FLEET_STORE_ALERT_FORMAT";
pub const AFTER_ENV: &str = "APP_LB_FLEET_STORE_ALERT_AFTER_SECS";
pub const REPEAT_ENV: &str = "APP_LB_FLEET_STORE_ALERT_REPEAT_SECS";

const CHECK_EVERY: Duration = Duration::from_secs(5);
const POST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Slack,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub url: String,
    pub format: Format,
    pub after: Duration,
    pub repeat: Duration,
}

impl Config {
    /// `None` when no URL is set. A malformed setting is reported and the
    /// default used: a typo must not silently disable the page.
    pub fn from_env() -> Option<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let url = get(URL_ENV)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            tracing::error!("{URL_ENV} is not an http(s) URL; the fleet store alert is off");
            return None;
        }
        let format = match get(FORMAT_ENV).as_deref().map(str::trim) {
            None | Some("") | Some("json") => Format::Json,
            Some("slack") => Format::Slack,
            Some(other) => {
                tracing::warn!(
                    value = other,
                    "{FORMAT_ENV} is not json or slack; using json"
                );
                Format::Json
            }
        };
        let secs = |key: &str, default: u64| match get(key).map(|v| v.trim().parse::<u64>()) {
            None => Duration::from_secs(default),
            Some(Ok(n)) if n > 0 => Duration::from_secs(n),
            Some(_) => {
                tracing::warn!("{key} is not a positive number of seconds; using {default}");
                Duration::from_secs(default)
            }
        };
        Some(Self {
            url,
            format,
            after: secs(AFTER_ENV, 60),
            repeat: secs(REPEAT_ENV, 1800),
        })
    }
}

/// What to post after one observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Unreachable for `down_for` (the first post, or a repeat).
    Firing { down_for: Duration },
    /// Reachable again after `down_for`.
    Resolved { down_for: Duration },
}

/// When the store went away and when this host last said so.
#[derive(Debug, Default)]
pub struct Alarm {
    down_since: Option<Instant>,
    last_post: Option<Instant>,
}

impl Alarm {
    pub fn observe(&mut self, available: bool, now: Instant, cfg: &Config) -> Option<Notice> {
        if available {
            let since = self.down_since.take()?;
            // A blip shorter than `after` was never announced, so it is not
            // resolved either.
            return self.last_post.take().map(|_| Notice::Resolved {
                down_for: now.duration_since(since),
            });
        }
        let since = *self.down_since.get_or_insert(now);
        let down_for = now.duration_since(since);
        let due = match self.last_post {
            None => down_for >= cfg.after,
            Some(at) => now.duration_since(at) >= cfg.repeat,
        };
        if !due {
            return None;
        }
        self.last_post = Some(now);
        Some(Notice::Firing { down_for })
    }
}

pub fn body(format: Format, host: &str, notice: &Notice, error: Option<&str>) -> serde_json::Value {
    let (status, down_for) = match notice {
        Notice::Firing { down_for } => ("firing", down_for),
        Notice::Resolved { down_for } => ("resolved", down_for),
    };
    let secs = down_for.as_secs();
    match format {
        Format::Json => serde_json::json!({
            "alert": "fleet_store_unavailable",
            "status": status,
            "host": host,
            "down_secs": secs,
            "error": error,
        }),
        Format::Slack => {
            let text = match notice {
                Notice::Firing { .. } => format!(
                    ":rotating_light: app-lb on {host} cannot reach the fleet store (down {}). It serves its last snapshot and refuses changes.{}",
                    human(secs),
                    error
                        .map(|e| format!(" Last error: {e}"))
                        .unwrap_or_default()
                ),
                Notice::Resolved { .. } => format!(
                    ":white_check_mark: app-lb on {host} reaches the fleet store again (it was down {}).",
                    human(secs)
                ),
            };
            serde_json::json!({ "text": text })
        }
    }
}

fn human(secs: u64) -> String {
    match secs {
        s if s < 120 => format!("{s}s"),
        s if s < 7200 => format!("{}m", s / 60),
        s => format!("{}h{}m", s / 3600, (s % 3600) / 60),
    }
}

/// Watches the store's availability as the fleet feed sees it.
pub struct FleetStoreAlert {
    fleet: Arc<crate::fleet_sync::Fleet>,
    host: String,
    cfg: Config,
}

impl FleetStoreAlert {
    pub fn new(fleet: Arc<crate::fleet_sync::Fleet>, host: String, cfg: Config) -> Self {
        Self { fleet, host, cfg }
    }

    async fn post(&self, client: &reqwest::Client, notice: &Notice, error: Option<&str>) {
        let payload = body(self.cfg.format, &self.host, notice, error);
        match client.post(&self.cfg.url).json(&payload).send().await {
            Ok(r) if r.status().is_success() => {
                tracing::info!(notice = ?notice, "posted the fleet store alert")
            }
            Ok(r) => {
                tracing::warn!(status = %r.status(), "the fleet store alert webhook refused the post")
            }
            // reqwest's error can quote the URL; keep only its kind.
            Err(e) => tracing::warn!(
                timeout = e.is_timeout(),
                connect = e.is_connect(),
                "could not post the fleet store alert"
            ),
        }
    }
}

#[async_trait]
impl BackgroundService for FleetStoreAlert {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let client = match reqwest::Client::builder().timeout(POST_TIMEOUT).build() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "the fleet store alert has no HTTP client; it is off");
                return;
            }
        };
        tracing::info!(
            after_secs = self.cfg.after.as_secs(),
            repeat_secs = self.cfg.repeat.as_secs(),
            "fleet store alert armed"
        );
        let mut alarm = Alarm::default();
        loop {
            let status = self.fleet.status();
            if let Some(notice) = alarm.observe(status.available, Instant::now(), &self.cfg) {
                self.post(&client, &notice, status.last_error.as_deref())
                    .await;
            }
            tokio::select! {
                _ = tokio::time::sleep(CHECK_EVERY) => {}
                _ = shutdown.changed() => if *shutdown.borrow() { return; },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            url: "https://hooks.example/x".into(),
            format: Format::Json,
            after: Duration::from_secs(60),
            repeat: Duration::from_secs(1800),
        }
    }

    #[test]
    fn a_page_waits_out_a_blip_then_repeats_and_resolves_once() {
        let (c, t0) = (cfg(), Instant::now());
        let at = |s| t0 + Duration::from_secs(s);
        let mut a = Alarm::default();
        assert_eq!(a.observe(true, at(0), &c), None);
        // A 30 s blip is neither announced nor resolved.
        assert_eq!(a.observe(false, at(10), &c), None);
        assert_eq!(a.observe(true, at(40), &c), None);
        // A real outage: the first post at 60 s, quiet until the repeat.
        assert_eq!(a.observe(false, at(100), &c), None);
        assert_eq!(
            a.observe(false, at(160), &c),
            Some(Notice::Firing {
                down_for: Duration::from_secs(60)
            })
        );
        assert_eq!(a.observe(false, at(165), &c), None);
        assert_eq!(a.observe(false, at(1959), &c), None);
        assert_eq!(
            a.observe(false, at(1960), &c),
            Some(Notice::Firing {
                down_for: Duration::from_secs(1860)
            })
        );
        assert_eq!(
            a.observe(true, at(2000), &c),
            Some(Notice::Resolved {
                down_for: Duration::from_secs(1900)
            })
        );
        assert_eq!(a.observe(true, at(2005), &c), None);
        // The next outage starts its own clock.
        assert_eq!(a.observe(false, at(3000), &c), None);
        assert!(matches!(
            a.observe(false, at(3060), &c),
            Some(Notice::Firing { .. })
        ));
    }

    #[test]
    fn configuration_comes_from_the_environment_and_a_typo_keeps_the_page() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert!(Config::from_lookup(env(&[])).is_none());
        assert!(Config::from_lookup(env(&[(URL_ENV, "  ")])).is_none());
        assert!(Config::from_lookup(env(&[(URL_ENV, "hooks.example/x")])).is_none());
        let c = Config::from_lookup(env(&[
            (URL_ENV, "https://hooks.example/x"),
            (FORMAT_ENV, "slack"),
            (AFTER_ENV, "30"),
        ]))
        .unwrap();
        assert_eq!(
            (c.format, c.after, c.repeat),
            (
                Format::Slack,
                Duration::from_secs(30),
                Duration::from_secs(1800)
            )
        );
        let typo = Config::from_lookup(env(&[
            (URL_ENV, "https://hooks.example/x"),
            (FORMAT_ENV, "slak"),
            (AFTER_ENV, "soon"),
            (REPEAT_ENV, "0"),
        ]))
        .unwrap();
        assert_eq!(
            (typo.format, typo.after, typo.repeat),
            (
                Format::Json,
                Duration::from_secs(60),
                Duration::from_secs(1800)
            )
        );
    }

    #[test]
    fn the_payloads_name_the_host_and_how_long() {
        let firing = Notice::Firing {
            down_for: Duration::from_secs(300),
        };
        let json = body(Format::Json, "us4", &firing, Some("timed out"));
        assert_eq!(json["alert"], "fleet_store_unavailable");
        assert_eq!(json["status"], "firing");
        assert_eq!(json["host"], "us4");
        assert_eq!(json["down_secs"], 300);
        assert_eq!(json["error"], "timed out");
        let slack = body(Format::Slack, "us4", &firing, Some("timed out"));
        let text = slack["text"].as_str().unwrap();
        assert!(
            text.contains("us4") && text.contains("5m") && text.contains("timed out"),
            "{text}"
        );
        let resolved = body(
            Format::Slack,
            "us4",
            &Notice::Resolved {
                down_for: Duration::from_secs(9000),
            },
            None,
        );
        assert!(resolved["text"].as_str().unwrap().contains("2h30m"));
    }
}
