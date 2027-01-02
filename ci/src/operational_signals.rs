//! Low-cardinality log signals consumed by hMonitor. No connection strings,
//! runner names, tenant labels, job identifiers or raw errors belong here.
use crate::store::Store;
use chrono::Utc;
use std::time::{Duration, Instant};

const PERIOD: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(5);
const DRIFT_MS: f64 = 5_000.0;

fn clock_sample(start: f64, end: f64, elapsed: f64, database: f64) -> Option<(f64, f64)> {
    if ((end - start) - elapsed).abs() > 100.0 { return None; }
    let offset = database - (start + elapsed / 2.0);
    // PostgreSQL sampled somewhere within the round trip.
    Some((offset, (offset.abs() - elapsed / 2.0).max(0.0)))
}

#[test]
fn clock_sample_excludes_round_trip_and_rejects_wall_steps() {
    assert_eq!(clock_sample(10000., 10400., 400., 15400.), Some((5200., 5000.)));
    assert_eq!(clock_sample(10000., 10400., 400., 4999.), Some((-5201., 5001.)));
    assert_eq!(clock_sample(10000., 10400., 400., 10300.), Some((100., 0.)));
    assert_eq!(clock_sample(10000., 9200., 400., 10500.), None);
}

pub async fn ship(url: &str, token: &str, batch: serde_json::Value) -> anyhow::Result<()> {
    let client = reqwest::Client::builder();
    let client = if url == crate::config::LOCAL_RUNNER_INGEST { client.no_proxy() } else { client };
    let reply: serde_json::Value = client
        .timeout(TIMEOUT).redirect(reqwest::redirect::Policy::none()).build()?
        .post(url).bearer_auth(token).json(&batch).send().await?.error_for_status()?.json().await?;
    anyhow::ensure!(reply["accepted"].as_u64() == Some(1), "collector did not accept activity");
    Ok(())
}

pub fn spawn(store: Store) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PERIOD);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            // Acquire before timing the sample: pool contention is not network
            // uncertainty. Bound both acquisition and the query independently.
            let connection = tokio::time::timeout(TIMEOUT, store.pool().acquire()).await;
            let Ok(Ok(mut connection)) = connection else {
                tracing::warn!("ci_database_clock_unavailable");
                tracing::warn!("ci_native_runner_heartbeat_unavailable");
                continue;
            };
            let wall_start = Utc::now().timestamp_millis() as f64;
            let start = Instant::now();
            let result = tokio::time::timeout(TIMEOUT, sqlx::query_scalar::<_, f64>(
                "SELECT extract(epoch FROM clock_timestamp())::double precision * 1000.0",
            ).fetch_one(&mut *connection)).await;
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let wall_end = Utc::now().timestamp_millis() as f64;
            match result {
                Ok(Ok(database_ms)) => match clock_sample(wall_start, wall_end, elapsed_ms, database_ms) {
                    Some((offset_ms, drift_lower_bound_ms)) if drift_lower_bound_ms > DRIFT_MS => {
                        tracing::warn!(offset_ms, round_trip_ms = elapsed_ms, drift_lower_bound_ms,
                            "ci_database_clock_drift");
                    }
                    Some((offset_ms, drift_lower_bound_ms)) => {
                        tracing::info!(offset_ms, round_trip_ms = elapsed_ms, drift_lower_bound_ms,
                            "ci_database_clock_observed");
                    }
                    None => tracing::warn!("ci_database_clock_sample_discarded"),
                },
                _ => tracing::warn!("ci_database_clock_unavailable"),
            }
            // Release the connection before the independent native observation.
            drop(connection);
            // Lease expiry is database-relative and records the real native
            // producer: busy agents renew every 30s but do not poll. Historical
            // idle registrations must not be mistaken for dead active runners.
            let result = tokio::time::timeout(TIMEOUT, sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM ci_native_job n JOIN ci_job j ON j.id=n.job_id JOIN ci_run r ON r.id=n.run_id WHERE n.state='leased' AND n.lease_expires_at < now() - interval '60 seconds' AND j.status='running' AND r.status NOT IN ('success','failure','cancelled')",
            ).fetch_one(store.pool())).await;
            match result {
                Ok(Ok(expired_leases)) if expired_leases > 0 => {
                    tracing::warn!(expired_leases, "ci_native_runner_heartbeat_expired");
                }
                Ok(Ok(_)) => tracing::info!("ci_native_runner_heartbeat_observed"),
                _ => tracing::warn!("ci_native_runner_heartbeat_unavailable"),
            }
        }
    });
}
