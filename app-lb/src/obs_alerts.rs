//! app-obs alert rules as fleet state.
//!
//! With one app-obs per fleet member (`APP_OBS_SCOPE=host`), no member's disk
//! can own the alert rules, and no member may evaluate them alone without
//! the others also doing it. So app-obs keeps its rules here, through
//! `/fleet/obs-alerts`, and app-lb provides the two things a single fleet-wide
//! evaluator needs:
//!
//! - **A lease** (`POST /fleet/obs-alerts-lease`) that app-obs itself takes
//!   and renews. It is not one of app-lb's own leases (`fleet_sync::Lease`),
//!   which app-lb renews for as long as it runs: a host whose app-obs died
//!   would then hold the evaluator's lease forever and nothing would be
//!   evaluated. Here the lease lapses `LEASE_TTL` after its app-obs stops
//!   asking.
//! - **A send record** (`POST /fleet/obs-alerts/{id}/fired`), one per rule,
//!   holding the last minute a notification was sent for. Claiming a minute
//!   is a compare-and-swap on that record, so however many evaluators run at
//!   once (an old holder that has not yet noticed it lost the lease, say), a
//!   rule's notification for one minute is sent once at most.
//!
//! Rule bodies are app-obs's: app-lb checks only that each is a JSON object
//! of bounded size whose `id` matches its key, and never interprets the rest.

use crate::fleet_store::{Collection, Expect, StoreError};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// The lease the evaluating app-obs holds, in the fleet store's lease table.
pub const LEASE: &str = "obs-alerts";

/// The largest rule body accepted. A rule is a handful of short fields.
pub const MAX_RULE_BYTES: usize = 16 * 1024;

pub struct ObsAlerts {
    rules: Arc<dyn Collection>,
    fired: Arc<dyn Collection>,
}

impl std::fmt::Debug for ObsAlerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObsAlerts").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum RuleError {
    /// The id is not a short run of letters, digits, `-` and `_`.
    BadId,
    /// The body is not a JSON object of bounded size naming its own id.
    BadBody(String),
    /// Asked to create only, and a rule with that id is there.
    Exists,
    Store(StoreError),
}

impl From<StoreError> for RuleError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict { .. } => Self::Exists,
            e => Self::Store(e),
        }
    }
}

impl From<std::io::Error> for RuleError {
    fn from(e: std::io::Error) -> Self {
        Self::Store(StoreError::Io(e))
    }
}

/// How a claim on a rule's minute went.
#[derive(Debug, PartialEq, Eq)]
pub enum Claim {
    /// This caller sends the notification.
    Claimed,
    /// A notification for this minute, or a later one, was already claimed.
    AlreadySent,
    /// The rule is gone, so nothing is sent.
    NoRule,
}

#[derive(Debug, Serialize, Deserialize)]
struct Fired {
    /// Start of the last minute a notification was claimed for, epoch ms.
    minute: i64,
}

/// A rule id: what app-obs mints, and nothing that could leave the
/// collection's directory or need escaping.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

impl ObsAlerts {
    pub fn new(rules: Arc<dyn Collection>, fired: Arc<dyn Collection>) -> Self {
        Self { rules, fired }
    }

    /// Every rule, in id order. A record that is not JSON (written by hand,
    /// say) is left out with a warning rather than failing the list.
    pub fn list(&self) -> std::io::Result<Vec<serde_json::Value>> {
        let mut entries = self.rules.list()?;
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(entries
            .into_iter()
            .filter_map(|e| {
                let parsed = e
                    .body
                    .as_deref()
                    .map_err(|err| err.to_string())
                    .and_then(|b| serde_json::from_slice(b).map_err(|err| err.to_string()));
                match parsed {
                    Ok(v) => Some(v),
                    Err(err) => {
                        tracing::warn!(key = %e.key, error = %err, "unreadable app-obs alert rule left out");
                        None
                    }
                }
            })
            .collect())
    }

    /// Store rule `id`. With `create_only`, an existing rule is left alone and
    /// [`RuleError::Exists`] says so.
    pub fn put(&self, id: &str, body: &[u8], create_only: bool) -> Result<(), RuleError> {
        if !valid_id(id) {
            return Err(RuleError::BadId);
        }
        if body.len() > MAX_RULE_BYTES {
            return Err(RuleError::BadBody(format!(
                "a rule is at most {MAX_RULE_BYTES} bytes"
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| RuleError::BadBody(format!("not JSON: {e}")))?;
        let Some(object) = value.as_object() else {
            return Err(RuleError::BadBody("a rule is a JSON object".into()));
        };
        if object.get("id").and_then(|v| v.as_str()) != Some(id) {
            return Err(RuleError::BadBody(
                "the rule's \"id\" must match the path".into(),
            ));
        }
        let expect = if create_only {
            Expect::Absent
        } else {
            Expect::Any
        };
        self.rules.put(id, body, expect)?;
        Ok(())
    }

    /// Remove rule `id` and its send record. Whether the rule was there.
    pub fn delete(&self, id: &str) -> Result<bool, RuleError> {
        if !valid_id(id) {
            return Err(RuleError::BadId);
        }
        let existed = self.rules.get(id)?.is_some();
        if existed {
            self.rules.delete(id, Expect::Any)?;
        }
        if self.fired.get(id)?.is_some() {
            self.fired.delete(id, Expect::Any)?;
        }
        Ok(existed)
    }

    /// Claim the notification for rule `id` and the minute starting at
    /// `minute` (epoch ms). Only one caller ever gets [`Claim::Claimed`] for
    /// a rule and minute, and none for a minute older than one claimed.
    pub fn claim(&self, id: &str, minute: i64) -> Result<Claim, RuleError> {
        if !valid_id(id) {
            return Err(RuleError::BadId);
        }
        if self.rules.get(id)?.is_none() {
            return Ok(Claim::NoRule);
        }
        let current = self.fired.get(id)?;
        let expect = match &current {
            Some((body, revision)) => {
                let last = serde_json::from_slice::<Fired>(body)
                    .map(|f| f.minute)
                    .unwrap_or(i64::MIN);
                if last >= minute {
                    return Ok(Claim::AlreadySent);
                }
                Expect::Revision(*revision)
            }
            None => Expect::Absent,
        };
        let body = serde_json::to_vec(&Fired { minute }).expect("a number serialises");
        match self.fired.put(id, &body, expect) {
            Ok(_) => Ok(Claim::Claimed),
            // Another evaluator claimed between the read and the write.
            Err(StoreError::Conflict { .. }) => Ok(Claim::AlreadySent),
            Err(e) => Err(RuleError::Store(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet_store::{FileCollection, FileOptions};

    fn alerts(tag: &str) -> (ObsAlerts, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("app-lb-obs-alerts-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rules = Arc::new(FileCollection::new(
            dir.join("rules"),
            ".json",
            FileOptions::PLAIN,
        ));
        let fired = Arc::new(FileCollection::new(
            dir.join("fired"),
            ".json",
            FileOptions::PLAIN,
        ));
        (ObsAlerts::new(rules, fired), dir)
    }

    fn rule(id: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"id": id, "deployment": "web", "threshold": 0}))
            .unwrap()
    }

    #[test]
    fn rules_are_stored_listed_and_deleted() {
        let (a, dir) = alerts("crud");
        a.put("b2", &rule("b2"), false).unwrap();
        a.put("a1", &rule("a1"), false).unwrap();
        let ids: Vec<_> = a
            .list()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids, ["a1", "b2"]);
        assert!(a.delete("a1").unwrap());
        assert!(!a.delete("a1").unwrap(), "deleting twice is not an error");
        assert_eq!(a.list().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn create_only_never_overwrites() {
        let (a, dir) = alerts("create");
        a.put("r1", &rule("r1"), true).unwrap();
        assert!(matches!(
            a.put("r1", &rule("r1"), true),
            Err(RuleError::Exists)
        ));
        a.put("r1", &rule("r1"), false).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_body_must_be_a_bounded_object_naming_its_id() {
        let (a, dir) = alerts("body");
        assert!(matches!(
            a.put("r1", &rule("r2"), false),
            Err(RuleError::BadBody(_))
        ));
        assert!(matches!(
            a.put("r1", b"[1]", false),
            Err(RuleError::BadBody(_))
        ));
        assert!(matches!(
            a.put("r1", b"nope", false),
            Err(RuleError::BadBody(_))
        ));
        let big =
            serde_json::to_vec(&serde_json::json!({"id": "r1", "pad": "x".repeat(MAX_RULE_BYTES)}))
                .unwrap();
        assert!(matches!(
            a.put("r1", &big, false),
            Err(RuleError::BadBody(_))
        ));
        for bad in ["", "../x", "a/b", "a.b", &"x".repeat(65)] {
            assert!(
                matches!(a.put(bad, &rule(bad), false), Err(RuleError::BadId)),
                "{bad:?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_minute_is_claimed_once_and_never_after_a_later_one() {
        let (a, dir) = alerts("claim");
        assert_eq!(a.claim("r1", 60_000).unwrap(), Claim::NoRule);
        a.put("r1", &rule("r1"), false).unwrap();
        assert_eq!(a.claim("r1", 60_000).unwrap(), Claim::Claimed);
        assert_eq!(a.claim("r1", 60_000).unwrap(), Claim::AlreadySent);
        assert_eq!(a.claim("r1", 120_000).unwrap(), Claim::Claimed);
        assert_eq!(
            a.claim("r1", 60_000).unwrap(),
            Claim::AlreadySent,
            "never back in time"
        );
        // Deleting the rule takes its send record with it.
        a.delete("r1").unwrap();
        a.put("r1", &rule("r1"), false).unwrap();
        assert_eq!(a.claim("r1", 60_000).unwrap(), Claim::Claimed);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Two hosts on one fleet store (`APP_LB_FLEET_TEST_DATABASE_URL`), each
    /// with its own snapshot: however their views lag, a rule's minute is
    /// claimed by one of them.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_hosts_claiming_one_minute_have_one_winner() {
        use crate::fleet_sync::{Fleet, KindOptions};
        let Some(pg_a) = crate::fleet_pg::tests::test_store("obsclaim", "host-a") else {
            eprintln!("skipped: no test database");
            return;
        };
        let pg_b = crate::fleet_pg::tests::peer(&pg_a, "host-b");
        let base = std::env::temp_dir().join(format!("app-lb-obs-claim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let host = |name: &str, pg| {
            let dir = base.join(name);
            let fleet = Fleet::new(pg, dir.join("meta.json"), vec![0; 32]);
            let rules = fleet.collection(
                "obs-alerts",
                FileCollection::new(dir.join("rules"), ".json", FileOptions::PLAIN),
                KindOptions::default(),
            );
            let fired = fleet.collection(
                "obs-alert-fired",
                FileCollection::new(dir.join("fired"), ".json", FileOptions::PLAIN),
                KindOptions::default(),
            );
            fleet.start().unwrap();
            (fleet, ObsAlerts::new(rules, fired))
        };
        let (_fa, a) = host("a", pg_a);
        let (fb, b) = host("b", pg_b);
        a.put("r1", &rule("r1"), false).unwrap();
        // host-b learns of the rule the way a member does, from the feed.
        fb.start().unwrap();
        assert!(
            b.list().unwrap().iter().any(|r| r["id"] == "r1"),
            "host-b sees the rule"
        );

        let (ra, rb) = std::thread::scope(|s| {
            let ta = s.spawn(|| a.claim("r1", 60_000).unwrap());
            let tb = s.spawn(|| b.claim("r1", 60_000).unwrap());
            (ta.join().unwrap(), tb.join().unwrap())
        });
        let wins = [&ra, &rb].iter().filter(|c| ***c == Claim::Claimed).count();
        assert_eq!(wins, 1, "a: {ra:?}, b: {rb:?}");
        // Neither claims that minute again.
        assert_eq!(a.claim("r1", 60_000).unwrap(), Claim::AlreadySent);
        assert_eq!(b.claim("r1", 60_000).unwrap(), Claim::AlreadySent);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_claims_on_one_minute_have_one_winner() {
        let (a, dir) = alerts("race");
        a.put("r1", &rule("r1"), false).unwrap();
        let a = Arc::new(a);
        let wins: usize = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let a = a.clone();
                    s.spawn(move || a.claim("r1", 60_000).unwrap() == Claim::Claimed)
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap() as usize)
                .sum()
        });
        assert_eq!(wins, 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
