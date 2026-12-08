//! Scheduled wakes: `scaling.schedules` turned into demand leases.
//!
//! A schedule says "at these cron times, hold the pool awake for this long".
//! The hold itself is the demand lease the admin API already offers
//! (`PUT /deployments/:id/demand/:key`): one unit of demand, so the autoscaler
//! wakes the pool exactly as a request would (a memory restore under
//! `idle_action: suspend`, a boot otherwise) and lets it go back to sleep
//! through `scale_to_zero_after_secs` once the lease ends.
//!
//! Two halves, so the fleet fires each wake once and every host acts on it:
//!
//! - **planning** ([`plan`]): one host — the `schedules` fleet-lease holder,
//!   or the only host — evaluates every deployment's schedules each tick and
//!   emits a [`Wake`] for each hold that should be in force now.
//! - **holding** ([`apply`]): every host takes a wake for a deployment it
//!   runs and sets the lease `schedule-<name>` to expire at the wake's
//!   absolute `hold_until`.
//!
//! Between them sits NATS JetStream ([`crate::wake_bus`]) when it is
//! configured. A wake is published with `Nats-Msg-Id` set to its
//! deployment, schedule and fire time, so a second planner after a lease
//! handover, or the next tick of the same one, collapses into the first. Every
//! hold is absolute, so a duplicate that does get through changes nothing.
//! Without NATS, the planner applies wakes to its own registry directly, which
//! is right on a single server.
//!
//! A wake can also come from `POST /deployments/:id/wake` or from any NATS
//! publisher on the same subject: something that needs a deployment awake
//! names it and a duration, and whichever host runs it holds it.

use std::str::FromStr as _;

use chrono::{DateTime, TimeZone as _, Utc};
use serde::{Deserialize, Serialize};

use crate::config::ScheduleSpec;

/// The demand-lease key prefix a scheduled hold uses.
pub const LEASE_PREFIX: &str = "schedule-";
/// The demand-lease key of a manual wake (`POST /deployments/:id/wake`).
pub const MANUAL_LEASE: &str = "wake";
/// How often the planner runs. Also the slack it allows a hold to be late by.
pub const TICK: std::time::Duration = std::time::Duration::from_secs(15);
/// The longest a manual wake may hold a deployment.
pub const MAX_MANUAL_SECS: u64 = 86_400;

/// One instruction: hold `deployment` awake until `hold_until`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wake {
    pub deployment: String,
    /// The namespace the deployment was in when the wake was planned. A host
    /// whose copy of the deployment is in another namespace ignores it, so a
    /// deployment id reused elsewhere is not woken by its predecessor's wake.
    pub namespace: String,
    /// The demand-lease key: `schedule-<name>` or `wake`.
    pub lease: String,
    /// The cron time this wake is for (seconds since the epoch), or when a
    /// manual wake was asked for. With `deployment` and `lease`, what makes a
    /// wake unique.
    pub fire_at: i64,
    /// When the hold ends, seconds since the epoch.
    pub hold_until: i64,
}

impl Wake {
    /// JetStream's deduplication key: the same wake from two planners is one.
    pub fn msg_id(&self) -> String {
        format!("{}/{}/{}/{}", self.namespace, self.deployment, self.lease, self.fire_at)
    }
}

/// A schedule's cron expression and zone, parsed.
pub fn parse(schedule: &ScheduleSpec) -> Result<(croner::Cron, chrono_tz::Tz), String> {
    let name = &schedule.name;
    let expr = schedule.cron.trim();
    // Five fields or a nickname: a seconds field would let a schedule fire
    // faster than the planner looks.
    if !expr.starts_with('@') && expr.split_whitespace().count() != 5 {
        return Err(format!(
            "schedule {name:?}: cron {expr:?} must have five fields (minute hour day-of-month month day-of-week) or be a nickname like @hourly"
        ));
    }
    let cron = croner::Cron::from_str(expr).map_err(|e| format!("schedule {name:?}: cron {expr:?}: {e}"))?;
    let tz = match schedule.timezone.as_deref().map(str::trim) {
        None | Some("") => chrono_tz::UTC,
        Some(zone) => chrono_tz::Tz::from_str(zone)
            .map_err(|_| format!("schedule {name:?}: {zone:?} is not an IANA time zone (e.g. America/Denver)"))?,
    };
    Ok((cron, tz))
}

/// The hold `schedule` wants in force at `now`: `(fire_at, hold_until)` for
/// the cron time whose window `[fire_at - lead_secs, fire_at + awake_for_secs)`
/// contains `now`, the later one when two overlap. `None` between windows.
pub fn active_hold(schedule: &ScheduleSpec, now: i64) -> Option<(i64, i64)> {
    let (cron, tz) = parse(schedule).ok()?;
    let at = tz.timestamp_opt(now, 0).single()?;
    let awake = schedule.awake_for_secs as i64;
    let lead = schedule.lead_secs as i64;
    // The next cron time, if waking `lead` early means now.
    if let Ok(next) = cron.find_next_occurrence(&at, true) {
        let t = next.timestamp();
        if t - lead <= now {
            return Some((t, t + awake));
        }
    }
    // The last one, if its hold has not run out.
    let previous = cron.find_previous_occurrence(&at, true).ok()?.timestamp();
    (previous + awake > now).then_some((previous, previous + awake))
}

/// When `schedule` next wakes the pool after `now` (seconds since the epoch):
/// its next cron time less `lead_secs`.
pub fn next_wake(schedule: &ScheduleSpec, now: i64) -> Option<i64> {
    let (cron, tz) = parse(schedule).ok()?;
    let at = tz.timestamp_opt(now + schedule.lead_secs as i64, 0).single()?;
    let next = cron.find_next_occurrence(&at, false).ok()?;
    Some(next.timestamp() - schedule.lead_secs as i64)
}

/// Every wake the deployments in `specs` should have in force at `now`.
pub fn plan<'a>(specs: impl IntoIterator<Item = &'a crate::config::DeploymentSpec>, now: i64) -> Vec<Wake> {
    let mut wakes = Vec::new();
    for spec in specs {
        for schedule in &spec.scaling.schedules {
            if let Some((fire_at, hold_until)) = active_hold(schedule, now) {
                wakes.push(Wake {
                    deployment: spec.id.clone(),
                    namespace: spec.namespace.clone(),
                    lease: format!("{LEASE_PREFIX}{}", schedule.name),
                    fire_at,
                    hold_until,
                });
            }
        }
    }
    wakes
}

/// What [`apply`] did with one wake.
#[derive(Debug, PartialEq, Eq)]
pub enum Applied {
    /// The lease now runs to `hold_until` (or already ran at least that long).
    Held,
    /// Not this host's to hold: unknown here, placed elsewhere, another
    /// namespace's, or not a managed VM pool.
    NotHere,
    /// Already over.
    Expired,
}

/// Hold `wake.deployment` on this host, if it runs it.
pub fn apply(registry: &crate::registry::Registry, wake: &Wake, now: i64) -> Applied {
    if wake.hold_until <= now {
        return Applied::Expired;
    }
    let Some(deployment) = registry.get(&wake.deployment) else {
        return Applied::NotHere;
    };
    let spec = &deployment.spec;
    if spec.namespace != wake.namespace || !spec.is_managed() || !registry.placed_here(spec) {
        return Applied::NotHere;
    }
    if deployment.hold_demand_until(&wake.lease, wake.hold_until.max(0) as u64) {
        tracing::info!(
            deployment = %wake.deployment,
            lease = %wake.lease,
            until = %fmt_time(wake.hold_until),
            "scheduled wake: holding the pool awake"
        );
        if let Err(e) = registry.persist_one(&wake.deployment) {
            tracing::warn!(deployment = %wake.deployment, error = %e, "scheduled wake held but not saved");
        }
    }
    Applied::Held
}

/// RFC 3339, for logs and status.
pub fn fmt_time(secs: i64) -> String {
    Utc.timestamp_opt(secs, 0)
        .single()
        .map(|t: DateTime<Utc>| t.to_rfc3339())
        .unwrap_or_else(|| secs.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule(cron: &str, tz: Option<&str>, awake: u64, lead: u64) -> ScheduleSpec {
        ScheduleSpec {
            name: "agents".into(),
            cron: cron.into(),
            timezone: tz.map(str::to_owned),
            awake_for_secs: awake,
            lead_secs: lead,
        }
    }

    fn ts(s: &str) -> i64 {
        DateTime::parse_from_rfc3339(s).unwrap().timestamp()
    }

    #[test]
    fn a_hold_runs_from_the_cron_time_for_awake_for_secs() {
        let s = schedule("0 9 * * *", None, 1800, 0);
        let nine = ts("2026-12-08T09:00:00Z");
        assert_eq!(active_hold(&s, ts("2026-12-08T08:59:59Z")), None);
        assert_eq!(active_hold(&s, nine), Some((nine, nine + 1800)));
        assert_eq!(active_hold(&s, ts("2026-12-08T09:29:59Z")), Some((nine, nine + 1800)));
        assert_eq!(active_hold(&s, ts("2026-12-08T09:30:00Z")), None);
    }

    #[test]
    fn lead_secs_wakes_early_and_the_hold_still_ends_after_the_cron_time() {
        let s = schedule("0 9 * * *", None, 600, 120);
        let nine = ts("2026-12-08T09:00:00Z");
        assert_eq!(active_hold(&s, nine - 121), None);
        assert_eq!(active_hold(&s, nine - 120), Some((nine, nine + 600)));
        assert_eq!(next_wake(&s, nine - 600), Some(nine - 120));
    }

    #[test]
    fn the_cron_is_read_in_its_time_zone() {
        // 09:00 in Denver is 16:00 UTC in December (MST, UTC-7).
        let s = schedule("0 9 * * *", Some("America/Denver"), 600, 0);
        let nine_mst = ts("2026-12-08T16:00:00Z");
        assert_eq!(active_hold(&s, nine_mst), Some((nine_mst, nine_mst + 600)));
        assert_eq!(active_hold(&s, ts("2026-12-08T09:00:00Z")), None);
    }

    #[test]
    fn overlapping_windows_take_the_later_hold() {
        // Every 10 minutes, held for 15: from :10 to :15 both windows apply.
        let s = schedule("*/10 * * * *", None, 900, 0);
        let ten = ts("2026-12-08T09:10:00Z");
        assert_eq!(active_hold(&s, ten + 60), Some((ten, ten + 900)));
    }

    #[test]
    fn bad_expressions_and_zones_are_refused_with_the_schedule_named() {
        for (cron, tz) in [("0 9 * *", None), ("0 0 9 * * *", None), ("61 * * * *", None), ("0 9 * * *", Some("Mars/Olympus"))] {
            let err = parse(&schedule(cron, tz, 600, 0)).unwrap_err();
            assert!(err.contains("\"agents\""), "{err}");
        }
        assert!(parse(&schedule("@hourly", None, 600, 0)).is_ok());
        assert!(parse(&schedule("30 8 * * 1-5", Some("Europe/Berlin"), 600, 0)).is_ok());
    }

    #[test]
    fn the_message_id_names_the_wake_not_the_planner() {
        let w = Wake {
            deployment: "agent".into(),
            namespace: "acme".into(),
            lease: "schedule-agents".into(),
            fire_at: 100,
            hold_until: 700,
        };
        assert_eq!(w.msg_id(), "acme/agent/schedule-agents/100");
    }
}
