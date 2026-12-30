//! Immutable admission journal, shared by fleet controllers. A record is a permanent exclusion,
//! including when the native POST outcome is unknown. Never backup authority.
use crate::{config::DeploymentSpec, fleet_store::{Collection, Expect, FileCollection, FileOptions}, registry::Registry};
use serde::{Deserialize, Serialize};

pub const SCOPE: &str = "native sandbox files and recorded owned backups; published images are separate resources";
pub const LIMITATION: &str = "exact native host identity required; uncertain or shared ownership is blocked";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub host: String,
    pub sandbox_id: String,
    pub account_id: String,
    pub namespace: String,
    pub metadata_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation_id: String,
    pub target: Target,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub immediate: bool,
}

impl Request {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::disks::valid_sandbox_id(&self.operation_id)
            || !crate::disks::valid_sandbox_id(&self.target.sandbox_id)
            || self.target.host.is_empty() || self.target.account_id.is_empty() || self.target.namespace.is_empty()
            || self.target.metadata_sha256.len() != 64
            || !self.target.metadata_sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("invalid immutable disk tombstone request".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub deployment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_host: Option<String>,
    pub request: Request,
}

pub(crate) const KIND: &str = "disk-tombstones";

fn store(registry: &Registry) -> FileCollection {
    FileCollection::new(registry.state_dir().join(KIND), ".json",
        FileOptions { private: true, ..FileOptions::SYNCED })
}

pub fn get(registry: &Registry, sandbox: &str) -> Result<Option<Record>, String> {
    if !crate::disks::valid_sandbox_id(sandbox) { return Err("invalid sandbox identity".into()); }
    let local = store(registry).get(sandbox).map_err(|_| "disk tombstone journal unavailable")?;
    let row = if let Some(pg) = &registry.lifecycle_pg {
        let shared = pg.get(KIND, sandbox).map_err(|_| "shared disk tombstone journal unavailable")?;
        if local.as_ref().is_some_and(|(bytes, _)| shared.as_ref().is_none_or(|(remote, _)| remote != bytes)) {
            return Err("local disk tombstone requires reconciliation with the shared journal".into());
        }
        shared
    } else { local };
    row
        .map(|(bytes, _)| {
            let record: Record = serde_json::from_slice(&bytes).map_err(|_| "invalid disk tombstone journal")?;
            record.request.validate()?;
            if record.request.target.sandbox_id != sandbox || record.deployment.is_empty() {
                return Err("disk tombstone journal identity mismatch".into());
            }
            Ok(record)
        }).transpose()
}

pub fn excluded(registry: &Registry, sandbox: &str) -> bool {
    // Corruption or inaccessible state must not reopen an uncertain request.
    !matches!(get(registry, sandbox), Ok(None))
}

/// [`excluded`] when the shared journal is already known to hold no record:
/// one that exists only here is unreconciled, and still excludes.
pub(crate) fn excluded_locally(registry: &Registry, sandbox: &str) -> bool {
    !crate::disks::valid_sandbox_id(sandbox) || !matches!(store(registry).get(sandbox), Ok(None))
}

pub fn matches(record: &Record, spec: &DeploymentSpec) -> bool {
    record.deployment == spec.id && record.request.target.namespace == spec.namespace
        && spec.account_id.as_deref() == Some(record.request.target.account_id.as_str())
}

/// Caller holds exclusive retirement gate, registry writer and create permits.
pub fn begin(registry: &Registry, spec: &DeploymentSpec, request: Request) -> Result<Record, String> {
    request.validate()?;
    if let Some(old) = get(registry, &request.target.sandbox_id)? {
        return if matches(&old, spec) && old.request == request { Ok(old) }
            else { Err("disk tombstone operation or ownership conflicts".into()) };
    }
    let record = Record { deployment: spec.id.clone(), controller_host:registry.fleet_host().map(str::to_owned), request };
    if !matches(&record, spec) { return Err("native target ownership does not match persisted deployment".into()); }
    let bytes = serde_json::to_vec(&record).map_err(|_| "cannot encode disk tombstone")?;
    if let Some(pg) = &registry.lifecycle_pg {
        if pg.put(KIND, &record.request.target.sandbox_id, &bytes, Expect::Absent, None).is_err() {
            // A concurrent controller can admit the identical request. An
            // unavailable authority or a different target remains a blocker.
            return match get(registry, &record.request.target.sandbox_id)? {
                Some(old) if old.deployment == record.deployment && old.request == record.request => Ok(old),
                _ => Err("shared disk tombstone admission unresolved or conflicts".into()),
            };
        }
    }
    store(registry).put(&record.request.target.sandbox_id, &bytes, Expect::Absent)
        .map_err(|_| "disk tombstone persistence unresolved; retry the same request")?;
    Ok(record)
}

/// Do not translate a missing response or an unrelated receipt into success.
pub fn validate_receipt(value: &serde_json::Value, request: &Request) -> Result<(), String> {
    let saved: Request = serde_json::from_value(value["request"].clone())
        .map_err(|_| "native receipt has no exact request")?;
    let requested = value["requested_at"].as_u64().ok_or("native receipt has no admission time")?;
    let parts = value["parts"].as_array().ok_or("native receipt has no retained parts")?;
    let mut roots = std::collections::BTreeSet::new();
    if parts.is_empty() || parts.len() > 3 || parts.iter().any(|part| {
        let root = part["root"].as_str().unwrap_or_default();
        !matches!(root, "sandboxes" | "run" | "kvm") || !roots.insert(root)
            || part["device"].as_u64().is_none() || part["inode"].as_u64().is_none()
    }) {
        return Err("native receipt has invalid retained parts".into());
    }
    let retention = if request.immediate { 0 } else { 7 * 24 * 60 * 60 };
    if saved != *request || requested.checked_add(retention) != value["purge_after"].as_u64()
        || !matches!(value["state"].as_str(), Some("retaining" | "tombstoned" | "erased"))
        || (value["state"] != "erased" && !value["erased_at"].is_null())
        || (value["state"] == "erased" && !value["erased_at"].as_u64().is_some_and(|t| t >= value["purge_after"].as_u64().unwrap_or(u64::MAX))) {
        return Err("native receipt identity, retention or state is invalid".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    fn shared_admission_survives_controller_change_and_conflicting_requests() {
        let pg = crate::fleet_pg::tests::test_store("disk_tombstone", "host-a")
            .expect("disposable PostgreSQL required");
        let peer = crate::fleet_pg::tests::peer(&pg,"host-b");
        let root = tempfile::tempdir().unwrap();
        let first = Registry::new(root.path().join("a.json")).with_company_deletion_store(pg.clone());
        let second = Registry::new(root.path().join("b.json")).with_company_deletion_store(peer);
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"web","account_id":"account","namespace":"team","routes":[],
            "vm":{"driver":"kvm","port":8080}})).unwrap();
        let request = Request { operation_id:"delete-1".into(), immediate: false, target:Target {
            host:"native-a".into(),sandbox_id:"sb-one".into(),account_id:"account".into(),
            namespace:"team".into(),metadata_sha256:"a".repeat(64),
        }};
        begin(&first,&spec,request.clone()).unwrap();
        assert_eq!(get(&second,"sb-one").unwrap().unwrap().request,request);
        assert!(excluded(&second,"sb-one"));
        assert_eq!(begin(&second,&spec,request.clone()).unwrap().request,request);
        let mut changed = request.clone(); changed.target.host = "native-b".into();
        assert!(begin(&second,&spec,changed).is_err());
        let mut one = request.clone(); one.target.sandbox_id = "sb-race".into();
        let mut two = one.clone(); two.operation_id = "delete-2".into();
        let barrier = std::sync::Barrier::new(2);
        let successes = std::thread::scope(|scope| {
            let a = scope.spawn(|| {barrier.wait(); begin(&first,&spec,one).is_ok()});
            let b = scope.spawn(|| {barrier.wait(); begin(&second,&spec,two).is_ok()});
            usize::from(a.join().unwrap()) + usize::from(b.join().unwrap())
        });
        assert_eq!(successes,1);
        assert_eq!(get(&first,"sb-race").unwrap().unwrap().request,
            get(&second,"sb-race").unwrap().unwrap().request);
        // A fleet authority that lost the record must not make the local
        // permanent exclusion disappear or become a new admissible request.
        pg.delete("disk-tombstones","sb-one",Expect::Any,None).unwrap();
        assert!(get(&first,"sb-one").is_err());
        assert!(excluded(&first,"sb-one"));
    }
}
