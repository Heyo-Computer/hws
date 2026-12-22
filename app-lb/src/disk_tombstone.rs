//! Host-local immutable admission journal. A record is a permanent exclusion,
//! including when the native POST outcome is unknown. Never backup authority.
use crate::{config::DeploymentSpec, fleet_store::{Collection, Expect, FileCollection, FileOptions}, registry::Registry};
use serde::{Deserialize, Serialize};

pub const SCOPE: &str = "local sandbox files only; backups and published images are not deleted";
pub const LIMITATION: &str = "single-controller, non-fleet deployments only; uncertain or shared ownership is blocked";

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
    pub request: Request,
}

fn store(registry: &Registry) -> FileCollection {
    FileCollection::new(registry.state_dir().join("disk-tombstones"), ".json",
        FileOptions { private: true, ..FileOptions::SYNCED })
}

pub fn get(registry: &Registry, sandbox: &str) -> Result<Option<Record>, String> {
    if !crate::disks::valid_sandbox_id(sandbox) { return Err("invalid sandbox identity".into()); }
    store(registry).get(sandbox).map_err(|_| "disk tombstone journal unavailable")?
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
    let record = Record { deployment: spec.id.clone(), request };
    if !matches(&record, spec) { return Err("native target ownership does not match persisted deployment".into()); }
    let bytes = serde_json::to_vec(&record).map_err(|_| "cannot encode disk tombstone")?;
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
    if saved != *request || requested.checked_add(7 * 24 * 60 * 60) != value["purge_after"].as_u64()
        || !matches!(value["state"].as_str(), Some("retaining" | "tombstoned" | "erased"))
        || (value["state"] != "erased" && !value["erased_at"].is_null())
        || (value["state"] == "erased" && !value["erased_at"].as_u64().is_some_and(|t| t >= value["purge_after"].as_u64().unwrap_or(u64::MAX))) {
        return Err("native receipt identity, retention or state is invalid".into());
    }
    Ok(())
}
