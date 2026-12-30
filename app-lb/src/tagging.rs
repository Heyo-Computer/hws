//! Durable creation-time selection metadata, independent of lifecycle ownership.
//! Cloud pulls this inventory using its existing authenticated service paths.
use crate::{config::DeploymentSpec, fleet_store::{Collection, Expect, FileCollection, FileOptions}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeSet, HashMap, HashSet}, path::Path, sync::Arc};

const KIND: &str = "generated-resource-tags";

pub fn validate(tags: &[String]) -> Result<(), String> {
    if tags.len() > 64 || tags.iter().any(|s| s.is_empty() || s.len() > 256 || s == "." || s == ".."
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:@".contains(&b)))
        || tags.iter().collect::<BTreeSet<_>>().len() != tags.len() {
        return Err("expected at most 64 unique resource tags of 1..256 safe characters".into());
    }
    Ok(())
}

pub fn deserialize_tags<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let tags = Vec::<String>::deserialize(d)?;
    validate(&tags).map_err(serde::de::Error::custom)?;
    Ok(tags)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resource {
    pub resource_type: String,
    pub resource_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub account_id: String,
    pub namespace: String,
    pub deployment: String,
    pub resource: Resource,
    pub tags: Vec<String>,
    #[serde(default)]
    pub allocation_resolved: bool,
}

#[derive(Debug)]
pub struct Store {
    local: FileCollection,
    shared: Option<Arc<crate::fleet_pg::PgStore>>,
}

type Owner = (String, String);

/// What [`Store::known`] read. It only says which work is already done:
/// anything else goes through the store, which reads again before writing.
#[derive(Default)]
pub(crate) struct Known {
    /// Allocation name to its deployment, and whether it is resolved.
    allocations: HashMap<Owner, HashMap<String, (String, bool)>>,
    disks: HashMap<Owner, HashSet<String>>,
}

impl Known {
    fn owner(spec: &DeploymentSpec) -> Option<Owner> {
        Some((spec.account_id.clone()?, spec.namespace.clone()))
    }

    /// Whether `name` is an allocation of this deployment.
    pub fn allocated(&self, spec: &DeploymentSpec, name: &str) -> bool {
        Self::owner(spec).and_then(|o| self.allocations.get(&o)).and_then(|a| a.get(name))
            .is_some_and(|(deployment, _)| *deployment == spec.id)
    }

    /// Whether [`Store::settle_allocation`] would change nothing.
    pub fn settled(&self, spec: &DeploymentSpec, name: &str, sandbox: &str) -> bool {
        let Some(owner) = Self::owner(spec) else { return true };
        match self.allocations.get(&owner).and_then(|a| a.get(name)) {
            Some((deployment, resolved)) => *resolved
                && self.disks.get(&owner).is_some_and(|d| d.contains(&format!("{deployment}:{sandbox}"))),
            None => spec.resource_tags.is_empty(),
        }
    }

    /// Whether [`Store::cancel_allocation`] would change nothing.
    pub fn cancelled(&self, spec: &DeploymentSpec, name: &str) -> bool {
        Self::owner(spec).and_then(|o| self.allocations.get(&o)).and_then(|a| a.get(name))
            .is_none_or(|(_, resolved)| *resolved)
    }
}

impl Store {
    pub fn new(state: &Path) -> Self {
        Self { local: FileCollection::new(state.with_extension(KIND), ".json",
            FileOptions { private: true, ..FileOptions::SYNCED }), shared: None }
    }

    pub fn with_shared(mut self, pg: Arc<crate::fleet_pg::PgStore>) -> Self {
        self.shared = Some(pg);
        self
    }

    /// The lifecycle caller serializes creates under a name. Reusing a name
    /// after proven cancellation must block inventory again before submission,
    /// while retaining that name's original generation-time tag snapshot.
    pub fn begin_allocation(&self, spec: &DeploymentSpec, name: &str) -> Result<(), String> {
        self.record(spec, "allocation", name)?;
        let Some(account) = &spec.account_id else { return Ok(()); };
        let snapshot = self.list(account, &spec.namespace)?.into_iter()
            .find(|r| r.resource.resource_type == "allocation" && r.resource.resource_id == name)
            .ok_or("allocation tag snapshot missing")?;
        self.set_allocation_resolution(&snapshot, false)
    }

    /// Resolve a durable allocation snapshot to the runtime's eventual IDs.
    /// Recovery must not use defaults from a later deployment revision.
    pub fn settle_allocation(&self, spec: &DeploymentSpec, name: &str, sandbox: &str) -> Result<(), String> {
        let Some(account) = &spec.account_id else { return Ok(()); };
        let snapshot = self.list(account, &spec.namespace)?.into_iter()
            .find(|r| r.resource.resource_type == "allocation" && r.resource.resource_id == name);
        let Some(snapshot) = snapshot else {
            return if spec.resource_tags.is_empty() { Ok(()) } else { Err("allocation tag snapshot missing".into()) };
        };
        let mut original = spec.clone();
        original.resource_tags = snapshot.tags.clone();
        // The disk owner API addresses deployment + sandbox, not a bare VM ID.
        self.record(&original, "disk", &format!("{}:{sandbox}", snapshot.deployment))?;
        self.set_allocation_resolution(&snapshot, true)
    }

    /// Only call when the lifecycle owner has established no runtime resource
    /// was created. This changes selection completeness, never runtime state.
    pub fn cancel_allocation(&self, spec: &DeploymentSpec, name: &str) -> Result<(), String> {
        let Some(account) = &spec.account_id else { return Ok(()); };
        if let Some(snapshot) = self.list(account, &spec.namespace)?.into_iter()
            .find(|r| r.resource.resource_type == "allocation" && r.resource.resource_id == name) {
            self.set_allocation_resolution(&snapshot, true)?;
        }
        Ok(())
    }

    fn set_allocation_resolution(&self, snapshot: &Record, resolved: bool) -> Result<(), String> {
        if snapshot.allocation_resolved != resolved {
            let key = Self::key(snapshot)?;
            let current = match &self.shared {
                Some(pg) => pg.get(KIND, &key).map_err(|e| e.to_string())?,
                None => self.local.get(&key).map_err(|e| e.to_string())?,
            }.ok_or("allocation tag snapshot disappeared")?;
            let mut saved: Record = serde_json::from_slice(&current.0).map_err(|e| e.to_string())?;
            saved.allocation_resolved = resolved;
            let bytes = serde_json::to_vec(&saved).map_err(|e| e.to_string())?;
            match &self.shared {
                Some(pg) => { pg.put(KIND, &key, &bytes, Expect::Revision(current.1), None).map_err(|e| e.to_string())?; }
                None => { self.local.put(&key, &bytes, Expect::Revision(current.1)).map_err(|e| e.to_string())?; }
            }
        }
        Ok(())
    }

    /// Every allocation and disk on record, read once for a pass that asks
    /// about many of them.
    pub(crate) fn known(&self) -> Result<Known, String> {
        let mut known = Known::default();
        for r in self.records()? {
            let owner = (r.account_id, r.namespace);
            match r.resource.resource_type.as_str() {
                "allocation" => { known.allocations.entry(owner).or_default().insert(r.resource.resource_id, (r.deployment, r.allocation_resolved)); }
                "disk" => { known.disks.entry(owner).or_default().insert(r.resource.resource_id); }
                _ => {}
            }
        }
        Ok(known)
    }

    fn key(record: &Record) -> Result<String, String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(&(&record.account_id, &record.namespace, &record.resource)).map_err(|e| e.to_string())?)))
    }

    /// Never import internal intents into Cloud: their eventual resolution
    /// must not leave a permanent, unsupported cleanup member in its catalogue.
    /// Unresolved allocations instead block selection until owner recovery.
    pub fn inventory(&self, account: &str, namespace: &str) -> Result<Vec<Record>, String> {
        let records = self.list(account, namespace)?;
        if records.iter().any(|r| r.resource.resource_type == "allocation" && !r.allocation_resolved) {
            return Err("generated resource inventory has unresolved allocations; retry after owner reconciliation".into());
        }
        Ok(records.into_iter().filter(|r| r.resource.resource_type != "allocation").collect())
    }

    /// Call before creation when the ID is known. Replays never overwrite the
    /// snapshot (including an empty snapshot), even after defaults are edited.
    /// Records deliberately outlive deployment removal and job-history pruning.
    pub fn record(&self, spec: &DeploymentSpec, kind: &str, id: &str) -> Result<(), String> {
        validate(&spec.resource_tags)?;
        let Some(account) = &spec.account_id else {
            return if spec.resource_tags.is_empty() { Ok(()) } else { Err("resource tagging requires an account-owned deployment".into()) };
        };
        validate(&[kind.into()])?;
        validate(&[id.into()])?;
        let record = Record { account_id: account.clone(), namespace: spec.namespace.clone(),
            deployment: spec.id.clone(), resource: Resource { resource_type: kind.into(), resource_id: id.into() },
            tags: spec.resource_tags.clone(), allocation_resolved: false };
        let key = Self::key(&record)?;
        let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
        // Create-only compare-and-swap gives concurrent retries the same first
        // snapshot, rather than letting a delayed retry restore older defaults.
        match &self.shared {
            Some(pg) => {
                if !self.local.list().map_err(|e| e.to_string())?.is_empty() {
                    return Err("generated resource tags require migration before enabling fleet mode".into());
                }
                if pg.get(KIND, &key).map_err(|e| e.to_string())?.is_some() { return Ok(()); }
                if let Err(e) = pg.put(KIND, &key, &bytes, Expect::Absent, None) {
                    if pg.get(KIND, &key).map_err(|e| e.to_string())?.is_none() { return Err(e.to_string()); }
                }
            }
            None => {
                if self.local.get(&key).map_err(|e| e.to_string())?.is_some() { return Ok(()); }
                if let Err(e) = self.local.put(&key, &bytes, Expect::Absent) {
                    if self.local.get(&key).map_err(|e| e.to_string())?.is_none() { return Err(e.to_string()); }
                }
            }
        }
        Ok(())
    }

    /// Authorization belongs to the admin handler. Both authoritative account
    /// and namespace must match; tags themselves never authorize this read.
    pub fn list(&self, account: &str, namespace: &str) -> Result<Vec<Record>, String> {
        Ok(self.records()?.into_iter().filter(|r| r.account_id == account && r.namespace == namespace).collect())
    }

    /// A gateway without a namespace owner may acknowledge an empty inventory
    /// only after checking all durable records, including unresolved intents.
    pub fn namespace_is_empty(&self, namespace: &str) -> Result<bool, String> {
        Ok(!self.records()?.iter().any(|r| r.namespace == namespace))
    }

    fn records(&self) -> Result<Vec<Record>, String> {
        let bytes = match &self.shared {
            Some(pg) => {
                if !self.local.list().map_err(|e| e.to_string())?.is_empty() {
                    return Err("generated resource tags require migration before enabling fleet mode".into());
                }
                pg.list(KIND).map_err(|e| e.to_string())?.into_iter().map(|(_, bytes, _)| bytes).collect::<Vec<_>>()
            }
            None => self.local.list().map_err(|e| e.to_string())?.into_iter()
                .map(|entry| entry.body.map_err(|e| e.to_string())).collect::<Result<Vec<_>, _>>()?,
        };
        let mut records = Vec::new();
        for bytes in bytes {
            let record: Record = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            validate(&record.tags)?;
            records.push(record);
        }
        records.sort_by(|a, b| (&a.resource.resource_type, &a.resource.resource_id).cmp(&(&b.resource.resource_type, &b.resource.resource_id)));
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_survive_restart_and_do_not_follow_parent_edits() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let mut spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"web", "namespace":"team", "account_id":"owner", "routes":[],
            "resource_tags":["customer:a"]
        })).unwrap();
        let store = Store::new(&state);
        store.record(&spec, "image", "image-1").unwrap();
        spec.resource_tags = vec!["customer:b".into()];
        store.record(&spec, "image", "image-1").unwrap();
        store.record(&spec, "workspace", "workspace-1").unwrap();
        let restarted = Store::new(&state);
        let rows = restarted.list("owner", "team").unwrap();
        assert_eq!(rows[0].tags, ["customer:a"]);
        assert_eq!(rows[1].tags, ["customer:b"]);
        assert!(restarted.list("other", "team").unwrap().is_empty());
        assert!(restarted.list("owner", "other").unwrap().is_empty());
        assert!(validate(&["duplicate".into(), "duplicate".into()]).is_err());
        assert!(validate(&["bad/tag".into()]).is_err());
        store.record(&spec, "allocation", "replica-1").unwrap();
        assert!(store.inventory("owner", "team").is_err());
        spec.resource_tags = vec!["later".into()];
        restarted.settle_allocation(&spec, "replica-1", "sb-1").unwrap();
        assert_eq!(restarted.list("owner", "team").unwrap().into_iter()
            .find(|r| r.resource.resource_type == "disk").unwrap().tags, ["customer:b"]);
        assert!(restarted.inventory("owner", "team").unwrap().iter()
            .all(|r| r.resource.resource_type != "allocation"));
        restarted.record(&spec, "allocation", "never-created").unwrap();
        restarted.cancel_allocation(&spec, "never-created").unwrap();
        assert!(restarted.inventory("owner", "team").is_ok());
        spec.resource_tags = vec!["changed-after-cancellation".into()];
        restarted.begin_allocation(&spec, "never-created").unwrap();
        assert!(restarted.inventory("owner", "team").is_err());
        restarted.settle_allocation(&spec, "never-created", "sb-retry").unwrap();
        let retry = restarted.inventory("owner", "team").unwrap().into_iter()
            .find(|r| r.resource.resource_id == "web:sb-retry").unwrap();
        assert_eq!(retry.tags, ["later"]);
    }

    #[test]
    fn known_tags_say_only_which_work_is_already_done() {
        let dir = tempfile::tempdir().unwrap();
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"web", "namespace":"team", "account_id":"owner", "routes":[], "resource_tags":["customer:a"]})).unwrap();
        let mut other = spec.clone();
        other.account_id = Some("other".into());
        let store = Store::new(&dir.path().join("state.json"));
        store.begin_allocation(&spec, "replica-1").unwrap();
        let known = store.known().unwrap();
        assert!(known.allocated(&spec, "replica-1") && !known.allocated(&other, "replica-1"));
        assert!(!known.settled(&spec, "replica-1", "sb-1") && !known.cancelled(&spec, "replica-1"));
        store.settle_allocation(&spec, "replica-1", "sb-1").unwrap();
        let known = store.known().unwrap();
        assert!(known.settled(&spec, "replica-1", "sb-1"));
        assert!(!known.settled(&spec, "replica-1", "sb-2"), "that VM's disk was never recorded");
        // Without its snapshot a tagged allocation is an error to report, and
        // an untagged one is nothing to do: as `settle_allocation` has it.
        assert!(!known.settled(&spec, "unknown", "sb-1") && store.settle_allocation(&spec, "unknown", "sb-1").is_err());
        let untagged = DeploymentSpec { resource_tags: Vec::new(), ..spec.clone() };
        assert!(known.settled(&untagged, "unknown", "sb-1") && store.settle_allocation(&untagged, "unknown", "sb-1").is_ok());
        // Resolved by cancelling is not resolved by a VM.
        store.begin_allocation(&spec, "replica-2").unwrap();
        store.cancel_allocation(&spec, "replica-2").unwrap();
        let known = store.known().unwrap();
        assert!(known.cancelled(&spec, "replica-2") && !known.settled(&spec, "replica-2", "sb-3"));
    }
}
