//! One workspace's permanent exclusion and copy receipts. The journal is
//! outside the workspace directory so erasure cannot erase its own authority.
use super::*;
use crate::fleet_store::{Collection, Expect, FileCollection, FileOptions};

pub const RETENTION_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub account_id: String,
    pub namespace: String,
    pub resource: String,
}

impl Owner {
    fn token(&self) -> String {
        hex(&Sha256::digest(serde_json::to_vec(&("workspace-resource-v1", self)).expect("owner serializes")))
    }

    fn of(spec: &DeploymentSpec) -> Result<Self, String> {
        if !crate::config::is_valid_namespace(&spec.id) { return Err("invalid workspace resource ID".into()); }
        let account_id = spec.account_id.clone().filter(|s| !s.is_empty()).ok_or("workspace requires account ownership")?;
        Ok(Self { account_id, namespace: spec.namespace.clone(), resource: spec.id.clone() })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Inventory {
    owner: Owner,
    #[serde(default)]
    host: String,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    directory_owned: bool,
    legacy_company: Option<crate::erasure::CompanyIdentity>,
    seeds: BTreeMap<String, bool>,
    publications: Vec<Publication>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Publication {
    store: String,
    auth: Option<crate::secrets::SecretRef>,
    location: String,
    digest: String,
    endpoint: Option<String>,
    finished: bool,
    #[serde(default)]
    owner_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation_id: String,
    pub owner: Owner,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub immediate: bool,
}

impl Request {
    fn retention_seconds(&self) -> u64 {
        if self.immediate { 0 } else { RETENTION_SECS }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub request: Request,
    pub requested_at: u64,
    pub purge_after: u64,
    pub erased_at: Option<u64>,
    pub erased_copies: Vec<String>,
    pub blockers: Vec<String>,
    pub directory_erasing: Option<(u64, u64)>,
    /// None is the aggregated result. A host receipt never claims global success.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub required_hosts: Vec<String>,
    #[serde(default)]
    pub drained: bool,
    #[serde(default)]
    pub publications_revoked: bool,
    #[serde(default)]
    pub inventory_generation: u64,
}

const REVOCATION_PENDING: &str = "publication revocation pending";
const HOST_PENDING: &str = "inventory/drain acknowledgement pending";
const PEERS_PENDING: &str = "workspace is waiting for all host drain and revocation acknowledgements";

impl Receipt {
    /// Whether all it waits for is steps the workers have yet to take, with
    /// nothing gone wrong. An aggregated receipt puts the host before each.
    pub fn in_progress(&self) -> bool {
        !self.blockers.is_empty() && self.blockers.iter().all(|b|
            [REVOCATION_PENDING, HOST_PENDING, PEERS_PENDING].iter().any(|step| b.ends_with(step)))
    }
}

/// The publications one tombstone has to revoke, as planned under the locks.
pub(crate) struct Revocation {
    receipt: Receipt,
    inventory: Inventory,
}

#[derive(Clone, Serialize, Deserialize)]
struct Authority {
    owner: Owner,
    inventories: BTreeMap<String, Inventory>,
    admission: Option<Receipt>,
    receipts: BTreeMap<String, Receipt>,
    spec: Option<DeploymentSpec>,
    #[serde(default)]
    head: Option<(String, String)>,
}

pub(crate) const KIND: &str = "workspace-lifecycle";

fn journal(registry: &Registry) -> FileCollection {
    FileCollection::new(registry.state_dir().join("workspace-tombstones"), ".json",
        FileOptions { private: true, ..FileOptions::SYNCED })
}

fn host(registry: &Registry) -> &str {
    registry.lifecycle_pg.as_ref().map(|pg| pg.host()).or_else(|| registry.fleet_host()).unwrap_or("local")
}

fn authority(registry: &Registry, id: &str) -> Result<Option<(Authority, u64)>, String> {
    let pg = registry.lifecycle_pg.as_ref().ok_or("shared workspace authority not configured")?;
    pg.get(KIND, id).map_err(|e| e.to_string())?.map(|(bytes, revision)| {
        let row: Authority = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if row.owner.resource != id || row.inventories.iter().any(|(host, i)| i.owner != row.owner || i.host != *host) {
            return Err("shared workspace owner/host identity mismatch".into());
        }
        if let Some(admission) = &row.admission {
            if admission.request.owner != row.owner || admission.purge_after != admission.requested_at.saturating_add(admission.request.retention_seconds())
                || admission.required_hosts.is_empty() || row.inventories.keys().any(|h| !admission.required_hosts.contains(h))
                || row.receipts.iter().any(|(host, r)| r.host.as_deref() != Some(host.as_str()) || r.request != admission.request
                    || r.requested_at != admission.requested_at || r.purge_after != admission.purge_after || r.required_hosts != admission.required_hosts) {
                return Err("invalid shared workspace admission or host receipt".into());
            }
        }
        Ok((row, revision))
    }).transpose()
}

fn update_authority(registry: &Registry, owner: &Owner, change: impl Fn(&mut Authority) -> Result<(), String>) -> Result<Authority, String> {
    let pg = registry.lifecycle_pg.as_ref().ok_or("shared workspace authority not configured")?;
    for _ in 0..16 {
        let (mut row, expected) = match authority(registry, &owner.resource)? {
            Some((row, revision)) => (row, Expect::Revision(revision)),
            None => (Authority { owner: owner.clone(), inventories: BTreeMap::new(), admission: None, receipts: BTreeMap::new(), spec: None, head: None }, Expect::Absent),
        };
        if row.owner != *owner { return Err("shared workspace account/namespace/resource ownership conflict".into()); }
        change(&mut row)?;
        match pg.put(KIND, &owner.resource, &serde_json::to_vec(&row).map_err(|e| e.to_string())?, expected, None) {
            Ok(_) => return Ok(row),
            Err(crate::fleet_pg::PgFailure::Store(crate::fleet_store::StoreError::Conflict { .. })) => continue,
            Err(error) => return Err(format!("shared workspace write outcome unresolved: {error}")),
        }
    }
    Err("shared workspace authority changed repeatedly; retry exact operation".into())
}

fn aggregate(row: &Authority) -> Option<Receipt> {
    let mut result = row.admission.clone()?;
    result.host = None;
    result.erased_copies.clear();
    result.blockers.clear();
    result.erased_at = None;
    result.drained = true;
    result.publications_revoked = true;
    let mut erased_at = 0;
    let mut complete = !result.required_hosts.is_empty();
    for target in &result.required_hosts {
        match row.receipts.get(target) {
            Some(receipt) if receipt.request == result.request && receipt.host.as_deref() == Some(target.as_str())
                && row.inventories.get(target).is_none_or(|i| i.generation == receipt.inventory_generation) => {
                result.drained &= receipt.drained;
                result.publications_revoked &= receipt.publications_revoked;
                result.erased_copies.extend(receipt.erased_copies.iter().map(|copy| format!("{target}:{copy}")));
                result.blockers.extend(receipt.blockers.iter().map(|error| format!("{target}: {error}")));
                if let Some(at) = receipt.erased_at.filter(|_| receipt.blockers.is_empty() && receipt.drained && receipt.publications_revoked) { erased_at = erased_at.max(at); }
                else { complete = false; }
            }
            _ => { complete = false; result.drained = false; result.publications_revoked = false;
                result.blockers.push(format!("{target}: {HOST_PENDING}")); }
        }
    }
    if complete { result.erased_at = Some(erased_at); }
    Some(result)
}

/// Registry-side permanent fence without holding an Arc back to Workspaces.
pub fn get(registry: &Registry, id: &str) -> Result<Option<Receipt>, String> {
    // Registry calls this for non-workspace deployments too. Legacy registry
    // IDs may not be journal keys; they have no workspace tombstone, and must
    // never be passed to a filesystem or shared-journal lookup. Admission and
    // creation still reject these IDs through Owner::of / ensure_directory.
    if !crate::config::is_valid_namespace(id) { return Ok(None); }
    let store = journal(registry);
    if registry.lifecycle_pg.is_some() {
        let shared = authority(registry, id)?.and_then(|(row, _)| aggregate(&row));
        if let Some((bytes, _)) = store.get(id).map_err(|e| e.to_string())? {
            let local: Receipt = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if shared.as_ref().is_none_or(|r| r.request != local.request || r.requested_at != local.requested_at || r.purge_after != local.purge_after) {
                return Err("local workspace tombstone is not reconciled with shared authority".into());
            }
        }
        return Ok(shared);
    }
    store.get(id).map_err(|e| e.to_string())?.map(|(bytes, _)| {
        let receipt: Receipt = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if receipt.request.owner.resource != id || receipt.purge_after != receipt.requested_at.saturating_add(receipt.request.retention_seconds()) {
            return Err("invalid workspace tombstone identity or retention".into());
        }
        Ok(receipt)
    }).transpose()
}

pub fn excluded(registry: &Registry, id: &str) -> bool {
    !matches!(get(registry, id), Ok(None))
}

/// [`excluded`] when the shared journal is already known to hold no record.
pub(crate) fn excluded_locally(registry: &Registry, id: &str) -> bool {
    crate::config::is_valid_namespace(id) && !matches!(journal(registry).get(id), Ok(None))
}

impl Workspaces {
    pub(super) fn workspace_journal(&self, kind: &str) -> FileCollection {
        FileCollection::new(self.registry.state_dir().join(kind), ".json", FileOptions { private: true, ..FileOptions::SYNCED })
    }

    fn inventory(&self, id: &str) -> Result<Option<Inventory>, String> {
        let local = self.workspace_journal("workspace-owners").get(id).map_err(|e| e.to_string())?
            .map(|(bytes, _)| -> Result<Inventory, String> {
                let mut inventory: Inventory = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if inventory.host.is_empty() { inventory.host = host(&self.registry).into(); }
                if inventory.owner.resource != id || inventory.host != host(&self.registry) {
                    return Err("workspace creation journal resource/host identity mismatch".into());
                }
                Ok(inventory)
            }).transpose()?;
        if self.registry.lifecycle_pg.is_some() {
            let shared = authority(&self.registry, id)?.and_then(|(row, _)| row.inventories.get(host(&self.registry)).cloned());
            if shared.is_none() && local.is_some() {
                return Err("local workspace inventory must be enrolled before fleet admission".into());
            }
            return Ok(shared);
        }
        Ok(local)
    }

    fn save_inventory(&self, inventory: &mut Inventory) -> Result<(), String> {
        self.save_inventory_inner(inventory, false)
    }

    fn save_inventory_inner(&self, inventory: &mut Inventory, reconcile: bool) -> Result<(), String> {
        if inventory.host != host(&self.registry) { return Err("cannot write another host's workspace inventory".into()); }
        let mut next = inventory.clone();
        next.generation += 1;
        if self.registry.lifecycle_pg.is_some() {
            update_authority(&self.registry, &inventory.owner, |row| {
                let current = row.inventories.get(&inventory.host);
                if current.map_or(0, |i| i.generation) != inventory.generation {
                    return Err("workspace copy inventory changed; reload before retry".into());
                }
                if let Some(admission) = &row.admission {
                    if !admission.required_hosts.contains(&inventory.host) { return Err("host is outside frozen workspace census".into()); }
                    if !reconcile && row.receipts.contains_key(&inventory.host) {
                        return Err("workspace host already acknowledged writer drain".into());
                    }
                    if !reconcile && !current.is_some_and(|old| {
                        inventory.seeds.keys().all(|id| old.seeds.contains_key(id))
                            && inventory.publications.iter().all(|p| old.publications.iter().any(|o| o.location == p.location && o.digest == p.digest))
                    }) { return Err("workspace tombstone forbids new copy reservations".into()); }
                }
                row.inventories.insert(inventory.host.clone(), next.clone());
                row.receipts.remove(&inventory.host);
                Ok(())
            })?;
        }
        self.workspace_journal("workspace-owners").put(&inventory.owner.resource,
            &serde_json::to_vec(&next).map_err(|e| e.to_string())?, Expect::Any).map_err(|e| e.to_string())?;
        *inventory = next;
        Ok(())
    }

    /// Enroll already-created local provenance under this controller's identity.
    /// This is also the explicit no-local-copies acknowledgement path for a
    /// census host which never ran the deployment. Caller holds lifecycle locks.
    pub fn enroll_workspace_inventory(&self, spec: &DeploymentSpec) -> Result<(), String> {
        if self.registry.lifecycle_pg.is_none() { return Ok(()); }
        if authority(&self.registry, &spec.id)?.is_some_and(|(row, _)| row.inventories.contains_key(host(&self.registry))) {
            return Ok(());
        }
        let owner = Owner::of(spec)?;
        let local = self.workspace_journal("workspace-owners").get(&spec.id).map_err(|e| e.to_string())?;
        let mut inventory = if let Some((bytes, _)) = local {
            let mut old: Inventory = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if old.owner != owner || !old.host.is_empty() && old.host != host(&self.registry) {
                return Err("local workspace provenance belongs to another account or host".into());
            }
            old.host = host(&self.registry).into(); old.generation = 0;
            old
        } else {
            match std::fs::symlink_metadata(self.dir(&spec.id)) {
                Ok(_) => return Ok(()), // legacy provenance is imported separately
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.to_string()),
            }
            if self.record(&spec.id) != WorkspaceRecord::default() { return Err("workspace state exists without its directory".into()); }
            Inventory { owner, host: host(&self.registry).into(), generation: 0, directory_owned: false,
                legacy_company: None, seeds: BTreeMap::new(), publications: Vec::new() }
        };
        self.save_inventory_inner(&mut inventory, true)
    }

    pub(super) fn resource_owner(&self, id: &str) -> Result<Option<Owner>, String> {
        Ok(self.inventory(id)?.map(|i| i.owner))
    }

    pub(super) fn ensure_resource_owner(&self, spec: &DeploymentSpec, created: bool) -> Result<(), String> {
        // Legacy directories are never attributed merely by their current name.
        if spec.account_id.is_none() { return Ok(()); }
        let owner = Owner::of(spec)?;
        if let Some(old) = self.inventory(&spec.id)? {
            if old.owner != owner { return Err("workspace account/namespace/resource ownership changed".into()); }
            return Ok(());
        }
        if !created { return Ok(()); }
        let mut inventory = Inventory { owner: owner.clone(), host: host(&self.registry).into(), generation: 0,
            directory_owned: true, legacy_company: None, seeds: BTreeMap::new(), publications: Vec::new() };
        self.save_inventory(&mut inventory)?;
        use std::io::Write;
        let mut marker = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(self.dir(&spec.id).join(".resource-owner.json")).map_err(|e| e.to_string())?;
        marker.write_all(&serde_json::to_vec(&owner).map_err(|e| e.to_string())?)
            .and_then(|_| marker.sync_all()).map_err(|e| e.to_string())?;
        std::fs::File::open(self.dir(&spec.id)).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn workspace_tombstone(&self, id: &str) -> Result<Option<Receipt>, String> {
        get(&self.registry, id)
    }

    pub fn workspace_excluded(&self, id: &str) -> bool {
        excluded(&self.registry, id)
    }

    /// Registry admission must call this while holding its writer and the
    /// retirement gate. Also used by seed admission to fence new references.
    pub fn check_workspace_references(&self, spec: &DeploymentSpec) -> Result<(), String> {
        self.check_workspace_live(&spec.id)?;
        let Some(ws) = spec.vm.as_ref().and_then(|vm| vm.workspace.as_ref()) else { return Ok(()); };
        for id in self.tombstone_ids()? {
            let receipt = self.workspace_tombstone(&id)?.ok_or("workspace tombstone disappeared")?;
            for inventory in self.workspace_inventories(&id)? {
                if inventory.publications.iter().any(|p| p.store == ws.store && ws.artifact_ref.as_ref().is_some_and(|reference|
                    reference == &p.digest || reference == &p.location || reference == &format!("workspace-{}", receipt.request.owner.resource))) {
                    return Err("new reference targets a tombstoned workspace publication".into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn check_publication_live(&self, ws: &WorkspaceSpec, digest: &str) -> Result<(), String> {
        if !matches!(ws.backend(), Some(WorkspaceStore::Remote(_))) { return Ok(()); }
        for id in self.tombstone_ids()? {
            if self.workspace_inventories(&id)?.iter().any(|i| i.publications.iter().any(|p|
                p.store.trim_end_matches('/') == ws.store.trim_end_matches('/') && p.digest == digest)) {
                return Err("new publication targets a tombstoned workspace digest".into());
            }
        }
        Ok(())
    }

    fn workspace_inventories(&self, id: &str) -> Result<Vec<Inventory>, String> {
        if self.registry.lifecycle_pg.is_some() {
            return Ok(authority(&self.registry, id)?.map(|(row, _)| row.inventories.into_values().collect()).unwrap_or_default());
        }
        Ok(self.inventory(id)?.into_iter().collect())
    }

    pub(super) fn check_workspace_live(&self, id: &str) -> Result<(), String> {
        if self.workspace_excluded(id) { return Err("workspace tombstone permanently excludes reads, writes and new references".into()); }
        Ok(())
    }

    /// Caller holds exclusive retirement gate, registry writer, every create
    /// permit, and lifecycle_guard, in that order. This is deliberately not a
    /// company deletion and does not delete the deployment or sandbox disks.
    pub fn tombstone_workspace(&self, spec: &DeploymentSpec, request: Request) -> Result<Receipt, String> {
        self.tombstone_workspace_on_hosts(spec, request, &[])
    }

    /// Fleet callers supply the complete controller census, including offline
    /// hosts. Inventory and legacy provenance hosts are added atomically. Retry
    /// returns the frozen census, never a newly discovered smaller host set.
    pub fn tombstone_workspace_on_hosts(&self, spec: &DeploymentSpec, request: Request, hosts: &[String]) -> Result<Receipt, String> {
        if request.owner != Owner::of(spec)? || !crate::disks::valid_sandbox_id(&request.operation_id) {
            return Err("workspace tombstone owner or operation ID mismatch".into());
        }
        if let Some(old) = self.workspace_tombstone(&spec.id)? {
            if old.request != request { return Err("workspace tombstone operation conflicts".into()); }
            if self.registry.lifecycle_pg.is_some() && old.required_hosts.iter().any(|h| h == host(&self.registry)) {
                self.acknowledge_workspace_tombstone(spec, &request)?;
                return self.workspace_tombstone(&spec.id)?.ok_or("workspace admission disappeared".into());
            }
            return Ok(old);
        }
        if self.recovery_active(&spec.id) || self.persist_failed(&spec.id) {
            return Err("workspace recovery or uncertain writer must drain before deletion".into());
        }
        let requested_at = now_secs();
        let mut receipt = Receipt { request: request.clone(), requested_at, purge_after: requested_at.saturating_add(request.retention_seconds()),
            erased_at: None, erased_copies: Vec::new(), blockers: Vec::new(), directory_erasing: None,
            host: Some(host(&self.registry).into()), required_hosts: vec![host(&self.registry).into()], drained: true, publications_revoked: false,
            inventory_generation: 0 };
        if self.registry.lifecycle_pg.is_some() {
            if hosts.is_empty() || hosts.iter().any(|h| h.is_empty()) { return Err("fleet workspace admission requires the complete controller census".into()); }
            let mut required: std::collections::BTreeSet<String> = hosts.iter().cloned().collect();
            required.insert(host(&self.registry).into());
            if let Some(identity) = crate::company_deletion::Store::identity(spec) {
                required.extend(self.registry.company_deletions.resources(&identity)?.values()
                    .filter(|r| r.deployment == spec.id && !r.erased && r.kind.contains("workspace")).map(|r| r.host.clone()));
            }
            let row = update_authority(&self.registry, &request.owner, |row| {
                if let Some(old) = &row.admission {
                    return if old.request == request { Ok(()) } else { Err("workspace tombstone operation conflicts".into()) };
                }
                let mut admission = receipt.clone();
                admission.host = None; admission.drained = false;
                admission.required_hosts = required.iter().cloned().chain(row.inventories.keys().cloned())
                    .collect::<std::collections::BTreeSet<_>>().into_iter().collect();
                row.spec = Some(spec.clone());
                row.admission = Some(admission);
                Ok(())
            })?;
            self.acknowledge_workspace_tombstone(spec, &request)?;
            self.wake.notify_one();
            return self.workspace_tombstone(&spec.id)?.or_else(|| aggregate(&row)).ok_or("workspace admission disappeared".into());
        }
        receipt.blockers = self.local_workspace_blockers(spec, &request)?;
        self.initialize_revocation(&mut receipt)?;
        self.workspace_journal("workspace-tombstones").put(&spec.id,
            &serde_json::to_vec(&receipt).map_err(|e| e.to_string())?, Expect::Absent).map_err(|e| e.to_string())?;
        self.wake.notify_one();
        Ok(receipt)
    }

    fn local_workspace_blockers(&self, spec: &DeploymentSpec, request: &Request) -> Result<Vec<String>, String> {
        let mut blockers = self.import_legacy_workspace_copies(spec)?;
        match self.inventory(&spec.id)? {
            Some(inventory) if inventory.owner == request.owner => {}
            Some(_) => return Err("workspace belongs to another owner".into()),
            None => blockers.push("legacy workspace copies require creation ownership reconciliation".into()),
        }
        let record = self.record(&spec.id);
        if record.pushed.is_some() && self.inventory(&spec.id)?.is_none_or(|i| i.publications.is_empty()) {
            blockers.push("legacy published snapshots require exclusive ownership reconciliation".into());
        }
        Ok(blockers)
    }

    fn initialize_revocation(&self, receipt: &mut Receipt) -> Result<(), String> {
        let inventory = self.inventory(&receipt.request.owner.resource)?;
        receipt.inventory_generation = inventory.as_ref().map_or(0, |i| i.generation);
        let remote = inventory.is_some_and(|i| i.publications.iter().any(|p|
            p.store.starts_with("http://") || p.store.starts_with("https://")))
            || receipt.blockers.iter().any(|b| b.starts_with("legacy remote publication") || b.starts_with("legacy published snapshots"));
        receipt.publications_revoked = !remote;
        if remote { receipt.blockers.push(REVOCATION_PENDING.into()); }
        Ok(())
    }

    /// Each target host calls under its exclusive retirement gate, registry
    /// writer, create permits and lifecycle guard. Never acknowledge a peer.
    pub fn acknowledge_workspace_tombstone(&self, spec: &DeploymentSpec, request: &Request) -> Result<Receipt, String> {
        if request.owner != Owner::of(spec)? { return Err("workspace acknowledgement owner mismatch".into()); }
        if let Some(receipt) = self.workspace_host_tombstone(&spec.id)? {
            return if receipt.request == *request { Ok(receipt) } else { Err("workspace acknowledgement operation mismatch".into()) };
        }
        let (row, _) = authority(&self.registry, &spec.id)?.ok_or("workspace admission missing")?;
        let mut receipt = row.admission.ok_or("workspace admission missing")?;
        if receipt.request != *request || !receipt.required_hosts.iter().any(|h| h == host(&self.registry)) {
            return Err("workspace acknowledgement operation/host mismatch".into());
        }
        if self.recovery_active(&spec.id) || self.persist_failed(&spec.id) {
            return Err("workspace writer/recovery has not drained".into());
        }
        self.enroll_workspace_inventory(spec)?;
        receipt.host = Some(host(&self.registry).into());
        receipt.drained = true;
        receipt.blockers = self.local_workspace_blockers(spec, request)?;
        self.initialize_revocation(&mut receipt)?;
        self.save_workspace_receipt(&receipt)?;
        self.wake.notify_one();
        Ok(receipt)
    }

    pub fn workspace_host_tombstone(&self, id: &str) -> Result<Option<Receipt>, String> {
        if self.registry.lifecycle_pg.is_some() {
            return Ok(authority(&self.registry, id)?.and_then(|(row, _)| row.receipts.get(host(&self.registry)).cloned()));
        }
        self.workspace_tombstone(id)
    }

    /// Fanout endpoints use the spec captured by the shared admission, not a
    /// caller-provided spec or a possibly detached local deployment.
    pub fn acknowledge_workspace_tombstone_request(&self, id: &str, request: &Request) -> Result<Receipt, String> {
        if request.owner.resource != id { return Err("workspace acknowledgement resource mismatch".into()); }
        if self.registry.lifecycle_pg.is_none() {
            let receipt = self.workspace_host_tombstone(id)?.ok_or("workspace admission missing")?;
            return if receipt.request == *request { Ok(receipt) } else { Err("workspace acknowledgement operation mismatch".into()) };
        }
        let (row, _) = authority(&self.registry, id)?.ok_or("workspace admission missing")?;
        let spec = row.spec.ok_or("workspace admission spec missing")?;
        self.acknowledge_workspace_tombstone(&spec, request)
    }

    /// Reconciliation does not need the initiating caller's credentials. Each
    /// controller acknowledges only its own required copy inventory under the
    /// same retirement and lifecycle locks as initial admission.
    pub fn admitted_workspace_tombstone_requests(&self) -> Result<Vec<Request>, String> {
        let mut requests = Vec::new();
        for id in self.tombstone_ids()? {
            if let Some(receipt) = self.workspace_tombstone(&id)? {
                if receipt.required_hosts.iter().any(|h| h == host(&self.registry)) {
                    requests.push(receipt.request);
                }
            }
        }
        Ok(requests)
    }

    fn tombstone_ids(&self) -> Result<Vec<String>, String> {
        if let Some(pg) = &self.registry.lifecycle_pg {
            let mut ids = Vec::new();
            for (id, bytes, _) in pg.list("workspace-lifecycle").map_err(|e| e.to_string())? {
                let row: Authority = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if row.owner.resource != id { return Err("shared workspace inventory identity mismatch".into()); }
                if row.admission.is_some() { ids.push(id); }
            }
            return Ok(ids);
        }
        Ok(self.workspace_journal("workspace-tombstones").list().map_err(|e| e.to_string())?.into_iter().map(|e| e.key).collect())
    }

    pub(super) async fn prepare_resource_seed(&self, spec: &DeploymentSpec, seed: &crate::vm::WorkspaceSeed)
        -> Result<crate::vm::WorkspaceSeed, String> {
        let _guard = self.lifecycle_guard().await;
        self.check_workspace_live(&spec.id)?;
        let mut inventory = self.inventory(&spec.id)?.ok_or("workspace has no creation owner")?;
        if inventory.owner != Owner::of(spec)? { return Err("workspace seed owner mismatch".into()); }
        let identity = serde_json::to_vec(&(&inventory.owner, &seed.tree_id)).map_err(|e| e.to_string())?;
        let id = format!("ws-resource-{}", hex(&Sha256::digest(identity)));
        let present = self.vms.list_trees().await.map_err(|e| e.to_string())?.iter().any(|t| t.id == id);
        if present && !inventory.seeds.contains_key(&id) { return Err("pre-existing runtime seed has no exclusive ownership".into()); }
        inventory.seeds.insert(id.clone(), false);
        self.save_inventory(&mut inventory)?;
        self.vms.ensure_tree(&id, &seed.tree).await.map_err(|e| e.to_string())?;
        inventory.seeds.insert(id.clone(), true);
        self.save_inventory(&mut inventory)?;
        Ok(crate::vm::WorkspaceSeed { tree_id: id, tree: seed.tree.clone() })
    }

    /// The admitted deletions this host still has a part in, and with `verify`
    /// the ones it has finished, to notice a copy that reappeared.
    pub(crate) fn outstanding_workspace_tombstones(&self, verify: bool) -> Result<Vec<Request>, String> {
        let mut requests = self.admitted_workspace_tombstone_requests()?;
        if verify { return Ok(requests); }
        requests.retain(|request| match self.workspace_host_tombstone(&request.owner.resource) {
            Ok(Some(r)) => !r.publications_revoked || !r.blockers.is_empty()
                || r.erased_at.is_none() && now_secs() >= r.purge_after,
            // Unreadable is not finished: the worker reports it for this one.
            Ok(None) | Err(_) => true,
        });
        Ok(requests)
    }

    /// Keep the reason a revocation failed where a status read shows it.
    pub(crate) fn record_revocation_failure(&self, id: &str, error: &str) -> Result<(), String> {
        let mut receipt = self.workspace_host_tombstone(id)?.ok_or("workspace local drain acknowledgement is missing")?;
        receipt.blockers.retain(|s| !s.starts_with("remote revocation pending:"));
        receipt.blockers.push(format!("remote revocation pending: {error}"));
        self.save_workspace_receipt(&receipt)
    }

    /// This host's receipt, once its copies may be erased.
    pub(crate) fn erasable(&self, id: &str) -> Result<Option<Receipt>, String> {
        Ok(self.workspace_host_tombstone(id)?.filter(|r| r.drained && r.publications_revoked && now_secs() >= r.purge_after
            // Admission blockers cannot be silently forgotten on restart.
            && !r.blockers.iter().any(|s| s.starts_with("legacy "))))
    }

    pub(crate) fn record_erasure(&self, mut receipt: Receipt, result: Result<(), String>) -> Result<(), String> {
        receipt.blockers = result.as_ref().err().cloned().into_iter().collect();
        if result.is_ok() { receipt.erased_at.get_or_insert(now_secs()); }
        else { receipt.erased_at = None; }
        self.save_workspace_receipt(&receipt)?;
        result
    }

    /// One pass over every deletion, as the tombstone worker makes it but
    /// without the control-plane locks.
    #[cfg(test)]
    pub(super) async fn sweep_workspace_tombstones(&self) {
        for request in self.outstanding_workspace_tombstones(true).unwrap() {
            let id = &request.owner.resource;
            if self.revoke_workspace_publications(id).await.is_err() { continue; }
            let Some(mut receipt) = self.erasable(id).unwrap() else { continue; };
            let result = self.erase_workspace_copies(&mut receipt).await;
            let _ = self.record_erasure(receipt, result);
        }
    }

    #[cfg(test)]
    async fn erase_workspace_copies(&self, receipt: &mut Receipt) -> Result<(), String> {
        let inventory = self.check_erasure(receipt).await?;
        self.erase_checked(receipt, &inventory).await
    }

    fn save_workspace_receipt(&self, receipt: &Receipt) -> Result<(), String> {
        if receipt.host.as_deref() != Some(host(&self.registry)) { return Err("cannot acknowledge another host's workspace copies".into()); }
        if receipt.erased_at.is_some_and(|at| at < receipt.purge_after || now_secs() < receipt.purge_after) {
            return Err("workspace erasure acknowledgement precedes retention".into());
        }
        if self.registry.lifecycle_pg.is_some() {
            update_authority(&self.registry, &receipt.request.owner, |row| {
                let admission = row.admission.as_ref().ok_or("workspace admission missing")?;
                if admission.request != receipt.request || admission.requested_at != receipt.requested_at
                    || admission.purge_after != receipt.purge_after || admission.required_hosts != receipt.required_hosts
                    || !admission.required_hosts.iter().any(|h| h == host(&self.registry)) {
                    return Err("workspace host receipt differs from immutable admission".into());
                }
                if row.inventories.get(host(&self.registry)).map_or(0, |i| i.generation) != receipt.inventory_generation {
                    return Err("workspace host inventory changed after acknowledgement".into());
                }
                row.receipts.insert(host(&self.registry).into(), receipt.clone());
                Ok(())
            })?;
        }
        self.workspace_journal("workspace-tombstones").put(&receipt.request.owner.resource,
            &serde_json::to_vec(receipt).map_err(|e| e.to_string())?, Expect::Any).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// That nothing uses the workspace or its copies. The caller holds
    /// `lifecycle_guard`. The tombstone refuses every new use, so what holds
    /// here still holds when [`Self::erase_checked`] acts on it.
    pub(crate) async fn check_erasure(&self, receipt: &Receipt) -> Result<Inventory, String> {
        let id = receipt.request.owner.resource.clone();
        if !receipt.drained || !receipt.publications_revoked || receipt.host.as_deref() != Some(host(&self.registry)) {
            return Err("workspace host drain/revocation is incomplete".into());
        }
        if self.registry.lifecycle_pg.is_some() {
            let (row, _) = authority(&self.registry, &id)?.ok_or("shared workspace authority missing")?;
            let admission = row.admission.as_ref().ok_or("shared workspace admission missing")?;
            if admission.required_hosts.iter().any(|h| !row.receipts.get(h).is_some_and(|r|
                r.request == receipt.request && r.drained && r.publications_revoked
                && row.inventories.get(h).is_none_or(|i| i.generation == r.inventory_generation))) {
                return Err(PEERS_PENDING.into());
            }
            if row.inventories.values().any(|i| i.seeds.values().any(|finished| !finished) || i.publications.iter().any(|p| !p.finished)) {
                return Err("a fleet workspace copy writer remains unconfirmed".into());
            }
        }
        let inventory = self.inventory(&id)?.ok_or("workspace ownership inventory unavailable")?;
        if inventory.owner != receipt.request.owner { return Err("workspace ownership changed".into()); }
        if inventory.seeds.values().any(|finished| !finished) || inventory.publications.iter().any(|p| !p.finished) {
            return Err("workspace copy writer remains unconfirmed; reconciliation required".into());
        }
        if let Some(identity) = &inventory.legacy_company {
            let resources = self.registry.company_deletions.resources(identity)?;
            for resource in resources.values().filter(|r| r.deployment == id && r.host == host(&self.registry) && r.kind.starts_with("workspace")) {
                if !resource.writer_finished || !resource.shared_with.is_empty() {
                    return Err("legacy workspace still has shared or unfinished ownership".into());
                }
            }
            if resources.values().any(|r| r.deployment != id && r.host == host(&self.registry) && r.locations.iter().any(|p| inventory.seeds.contains_key(p))) {
                return Err("legacy runtime seed is shared with another workspace".into());
            }
        }
        // A live or resumable consumer prevents erasure, not just capture.
        let active = self.vms.list().await.map_err(|e| e.to_string())?;
        let inactive = self.vms.list_inactive().await.map_err(|e| e.to_string())?;
        if active.iter().chain(inactive.iter()).any(|vm| crate::vm::owner_of(&vm.name) == Some(id.as_str())) {
            return Err("workspace still has sandbox consumers; erase or detach those references first".into());
        }
        let own_seeds = self.record(&id).seeds;
        if self.records.lock().unwrap().iter().any(|(other, record)| other != &id && record.seeds.keys().any(|s| own_seeds.contains_key(s))) {
            return Err("workspace has shared sandbox lineage".into());
        }
        for spec in self.registry.all_specs().iter().filter(|s| s.id != id) {
            if let Some(ws) = spec.vm.as_ref().and_then(|vm| vm.workspace.as_ref())
                && inventory.publications.iter().any(|p| p.store == ws.store && ws.artifact_ref.as_ref().is_some_and(|r|
                    r == &p.digest || r == &p.location || r == &format!("workspace-{id}"))) {
                return Err("workspace publication has a shared deployment reference".into());
            }
        }
        Ok(inventory)
    }

    /// Erase this host's copies. Holds no lock: this deletes gigabytes and
    /// calls artifact stores.
    pub(crate) async fn erase_checked(&self, receipt: &mut Receipt, inventory: &Inventory) -> Result<(), String> {
        let id = receipt.request.owner.resource.clone();
        for tree in inventory.seeds.keys() {
            let present = self.vms.list_trees().await.map_err(|e| e.to_string())?.iter().any(|t| &t.id == tree);
            if present && receipt.erased_copies.contains(tree) { return Err("erased runtime seed reappeared".into()); }
            if present { self.vms.delete_tree(tree).await.map_err(|e| e.to_string())?; }
            if self.vms.list_trees().await.map_err(|e| e.to_string())?.iter().any(|t| &t.id == tree) { return Err("runtime seed deletion unconfirmed".into()); }
            self.ack_workspace_copy(receipt, tree)?;
        }
        for publication in &inventory.publications {
            self.erase_resource_publication(receipt, publication).await?;
            self.ack_workspace_copy(receipt, &publication.location)?;
        }
        let directory = self.dir(&id);
        match std::fs::symlink_metadata(&directory) {
            Ok(meta) => {
                if !inventory.directory_owned || receipt.erased_copies.iter().any(|s| s == "directory") || !meta.is_dir() || meta.file_type().is_symlink() {
                    return Err("workspace directory changed or reappeared".into());
                }
                use std::os::unix::fs::MetadataExt;
                let identity = (meta.dev(), meta.ino());
                if let Some(expected) = receipt.directory_erasing {
                    if expected != identity { return Err("workspace directory inode changed during erasure".into()); }
                } else {
                    if let Some(legacy) = &inventory.legacy_company {
                        let owner: DirectoryOwner = serde_json::from_slice(&std::fs::read(directory.join(".company-owner.json")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                        let resources = self.registry.company_deletions.resources(legacy)?;
                        if owner.identity != *legacy || !resources.get(&owner.reservation).is_some_and(|r| r.deployment == id && r.kind == "workspace_directory" && !r.erased && r.shared_with.is_empty()) {
                            return Err("legacy directory ownership marker mismatch".into());
                        }
                    } else {
                        let owner: Owner = serde_json::from_slice(&std::fs::read(directory.join(".resource-owner.json")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                        if owner != inventory.owner { return Err("workspace directory ownership marker mismatch".into()); }
                    }
                    receipt.directory_erasing = Some(identity);
                    self.save_workspace_receipt(receipt)?;
                }
                std::fs::remove_dir_all(&directory).map_err(|e| e.to_string())?;
                std::fs::File::open(&self.cfg.root).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        self.ack_workspace_copy(receipt, "directory")?;
        self.records.lock().unwrap().remove(&id);
        self.runtime.lock().unwrap().remove(&id);
        Ok(())
    }

    fn ack_workspace_copy(&self, receipt: &mut Receipt, copy: &str) -> Result<(), String> {
        if !receipt.erased_copies.iter().any(|s| s == copy) { receipt.erased_copies.push(copy.into()); }
        self.save_workspace_receipt(receipt)
    }

    fn import_legacy_workspace_copies(&self, spec: &DeploymentSpec) -> Result<Vec<String>, String> {
        let Some(identity) = crate::company_deletion::Store::identity(spec) else { return Ok(Vec::new()); };
        let resources = self.registry.company_deletions.resources(&identity)?;
        let directory = self.dir(&spec.id).to_string_lossy().into_owned();
        let directories: Vec<_> = resources.values().filter(|r| r.deployment == spec.id && r.kind == "workspace_directory"
            && r.host == host(&self.registry) && r.locations == [directory.as_str()] && !r.erased).collect();
        let directory_exists = match std::fs::symlink_metadata(self.dir(&spec.id)) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.to_string()),
        };
        let mut inventory = self.inventory(&spec.id)?.unwrap_or(Inventory {
            owner: Owner::of(spec)?, host: host(&self.registry).into(), generation: 0,
            directory_owned: directories.len() == 1, legacy_company: None, seeds: BTreeMap::new(), publications: Vec::new(),
        });
        if inventory.owner != Owner::of(spec)? { return Err("legacy workspace owner mismatch".into()); }
        inventory.legacy_company = Some(identity);
        let mut blockers = Vec::new();
        if directory_exists && directories.len() != 1 { blockers.push("legacy workspace directory has no unique creation provenance".into()); }
        for resource in resources.values().filter(|r| r.deployment == spec.id && r.host == host(&self.registry) && !r.erased) {
            if resource.kind.starts_with("workspace") && (!resource.writer_finished || !resource.shared_with.is_empty()) {
                blockers.push("legacy workspace has shared or unfinished creation ownership".into());
            }
            if resource.kind == "workspace_seed" {
                for tree in &resource.locations {
                    if resources.values().any(|r| r.deployment != spec.id && r.host == host(&self.registry) && r.locations.contains(tree)) {
                        blockers.push("legacy runtime seed has shared workspace owners".into());
                    }
                    inventory.seeds.insert(tree.clone(), resource.writer_finished);
                }
            }
            if let Some(p) = &resource.workspace {
                if !inventory.publications.iter().any(|old| old.location == p.location) {
                    inventory.publications.push(Publication { store: p.store.clone(), auth: p.auth.clone(), location: p.location.clone(), digest: p.digest.clone(), endpoint: p.endpoint.clone(), finished: resource.writer_finished,
                        owner_token: crate::company_deletion::Store::key(inventory.legacy_company.as_ref().expect("legacy owner")) });
                }
            }
        }
        self.save_inventory_inner(&mut inventory, true)?;
        Ok(blockers)
    }

    pub(super) async fn push_resource(&self, spec: &DeploymentSpec, ws: &WorkspaceSpec, digest: &str, bundle: &Path) -> Result<(), String> {
        self.check_workspace_live(&spec.id)?;
        self.check_publication_live(ws, digest)?;
        self.registry.generated_tags.record(spec, "workspace", &spec.id)?;
        let mut inventory = self.inventory(&spec.id)?.ok_or("workspace creation inventory missing")?;
        if inventory.owner != Owner::of(spec)? || !verify_file(bundle, digest)? { return Err("workspace publication ownership or digest mismatch".into()); }
        let key = if self.registry.lifecycle_pg.is_some() {
            hex(&Sha256::digest(serde_json::to_vec(&("workspace-host-v1", &inventory.owner, &inventory.host)).map_err(|e| e.to_string())?))
        } else { inventory.owner.token() };
        let name = format!("{key}/{digest}.tar.gz");
        let location = match ws.backend().ok_or("invalid workspace store")? {
            WorkspaceStore::Local(root) => Path::new(&root).join(".resource-workspaces").join(&name).to_string_lossy().into_owned(),
            WorkspaceStore::S3 { bucket, prefix } => format!("s3://{bucket}/{}", s3_key(&prefix, ".resource-workspaces", &name)),
            WorkspaceStore::Remote(base) => format!("{base}/blobs/{digest}"),
        };
        if inventory.publications.iter().any(|p| p.location == location && p.finished) {
            return self.commit_resource_head(&inventory.owner, digest);
        }
        if !inventory.publications.iter().any(|p| p.location == location) {
            match ws.backend().unwrap() {
                WorkspaceStore::Local(_) => {
                    match std::fs::symlink_metadata(&location) {
                        Ok(_) => return Err("publication destination already exists without ownership".into()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.to_string()),
                    }
                }
                WorkspaceStore::S3 { .. } => crate::erasure::verify_object_absent(&self.publication_disk_config(), &location).await?,
                WorkspaceStore::Remote(_) => {}
            }
            inventory.publications.push(Publication { store: ws.store.clone(), auth: ws.auth.clone(), location: location.clone(), digest: digest.into(), endpoint: self.cfg.s3_endpoint.clone(), finished: false, owner_token: key.clone() });
            self.save_inventory(&mut inventory)?;
        }
        match ws.backend().unwrap() {
            WorkspaceStore::Local(_) => {
                let parent = Path::new(&location).parent().ok_or("invalid publication destination")?;
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                if std::fs::symlink_metadata(parent).map_err(|e| e.to_string())?.file_type().is_symlink() { return Err("publication parent is a symlink".into()); }
                if !Path::new(&location).exists() {
                    let mut source = std::fs::File::open(bundle).map_err(|e| e.to_string())?;
                    let mut dest = std::fs::OpenOptions::new().write(true).create_new(true).open(&location).map_err(|e| e.to_string())?;
                    std::io::copy(&mut source, &mut dest).map_err(|e| e.to_string())?;
                    dest.sync_all().map_err(|e| e.to_string())?;
                }
                if !verify_file(Path::new(&location), digest)? { return Err("unfinished publication requires reconciliation".into()); }
                std::fs::File::open(parent).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
            }
            WorkspaceStore::S3 { .. } => {
                self.aws(&["s3", "cp", &bundle.to_string_lossy(), &location, "--only-show-errors"], None).await?;
            }
            WorkspaceStore::Remote(_) => {
                // The wire protocol's historical "company" name denotes an
                // opaque owner token. This token represents ONLY this resource,
                // never a company identity, and cannot revoke sibling resources.
                let api_key = self.api_key(ws)?.ok_or("resource publication requires store credentials")?;
                let file = tokio::fs::File::open(bundle).await.map_err(|e| e.to_string())?;
                let response = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(self.cfg.timeout)
                    .build().map_err(|e| e.to_string())?.put(&location).header("x-api-key", api_key)
                    .header("x-art-company-owner", &key).body(reqwest::Body::from(file)).send().await.map_err(|e| e.to_string())?;
                if !response.status().is_success() { return Err(format!("resource publication answered {}", response.status())); }
                let receipt: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
                if receipt["digest"] != digest || receipt["company_owner"] != key || !receipt["company_exclusive"].is_boolean() {
                    return Err("store did not acknowledge resource ownership".into());
                }
            }
        }
        for p in &mut inventory.publications { if p.location == location { p.finished = true; } }
        self.save_inventory(&mut inventory)?;
        self.commit_resource_head(&inventory.owner, digest)
    }

    fn commit_resource_head(&self, owner: &Owner, digest: &str) -> Result<(), String> {
        if self.registry.lifecycle_pg.is_none() { return Ok(()); }
        let previous = self.record(&owner.resource).pushed;
        update_authority(&self.registry, owner, |row| {
            if row.admission.is_some() { return Err("workspace tombstone forbids publication head changes".into()); }
            if row.head.as_ref().is_some_and(|(host_id, head)| host_id == host(&self.registry) && head == digest) { return Ok(()); }
            if row.head.as_ref().is_some_and(|(_, head)| Some(head) != previous.as_ref()) {
                return Err("workspace publication head changed on another host".into());
            }
            row.head = Some((host(&self.registry).into(), digest.into()));
            Ok(())
        })?;
        Ok(())
    }

    pub(super) fn resource_head(&self, id: &str) -> Result<Option<String>, String> {
        self.check_workspace_live(id)?;
        if self.registry.lifecycle_pg.is_some() {
            return Ok(authority(&self.registry, id)?.and_then(|(row, _)| row.head.map(|(_, digest)| digest)));
        }
        Ok(self.inventory(id)?.and_then(|i| i.publications.into_iter().rev().find(|p| p.finished)).map(|p| p.digest))
    }

    pub(super) async fn fetch_resource_publication(&self, id: &str, digest: &str, target: &Path) -> Result<bool, String> {
        self.check_workspace_live(id)?;
        let mut inventories = self.workspace_inventories(id)?;
        inventories.sort_by_key(|i| i.host != host(&self.registry));
        let Some((publisher, publication)) = inventories.into_iter().find_map(|i|
            i.publications.into_iter().find(|p| p.finished && p.digest == digest).map(|p| (i.host, p))) else { return Ok(false); };
        let ws = WorkspaceSpec { path: None, store: publication.store, artifact_ref: None, auth: publication.auth, snapshot_interval_secs: None };
        match ws.backend().ok_or("invalid publication store")? {
            WorkspaceStore::Local(_) => {
                if publisher != host(&self.registry) { return Err(format!("workspace snapshot is a local file on {publisher}; transfer from its owning host is required")); }
                std::fs::copy(&publication.location, target).map_err(|e| e.to_string())?;
            }
            WorkspaceStore::S3 { .. } => {
                if publication.endpoint != self.cfg.s3_endpoint { return Err("publication endpoint changed".into()); }
                self.aws(&["s3", "cp", &publication.location, &target.to_string_lossy(), "--only-show-errors"], None).await?;
            }
            WorkspaceStore::Remote(_) => {
                use futures::StreamExt;
                use tokio::io::AsyncWriteExt;
                let owner = if publication.owner_token.is_empty() { self.resource_owner(id)?.ok_or("resource owner missing")?.token() }
                    else { publication.owner_token.clone() };
                let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(self.cfg.timeout).build().map_err(|e| e.to_string())?;
                let response = self.authed(client.get(&publication.location), self.api_key(&ws)?.as_deref())
                    .header("x-art-company-owner", owner).send().await.map_err(|e| e.to_string())?;
                if !response.status().is_success() { return Err(format!("resource read answered {}", response.status())); }
                let mut file = tokio::fs::File::create(target).await.map_err(|e| e.to_string())?;
                let mut stream = response.bytes_stream();
                while let Some(chunk) = stream.next().await {
                    file.write_all(&chunk.map_err(|e| e.to_string())?).await.map_err(|e| e.to_string())?;
                }
                file.flush().await.map_err(|e| e.to_string())?;
            }
        }
        Ok(true)
    }

    async fn erase_resource_publication(&self, receipt: &Receipt, publication: &Publication) -> Result<(), String> {
        let ws = WorkspaceSpec { path: None, store: publication.store.clone(), artifact_ref: None, auth: publication.auth.clone(), snapshot_interval_secs: None };
        let erased = receipt.erased_copies.contains(&publication.location);
        match ws.backend().ok_or("invalid publication store")? {
            WorkspaceStore::Local(_) => {
                let path = Path::new(&publication.location);
                let parent = path.parent().ok_or("invalid publication destination")?;
                if std::fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) { return Err("publication parent changed".into()); }
                match std::fs::symlink_metadata(path) {
                    Ok(meta) => {
                        if erased || !meta.is_file() || meta.file_type().is_symlink() || !verify_file(path, &publication.digest)? {
                            return Err("workspace publication changed or reappeared".into());
                        }
                        std::fs::remove_file(path).map_err(|e| e.to_string())?;
                        std::fs::File::open(parent).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            WorkspaceStore::S3 { .. } => {
                if publication.endpoint != self.cfg.s3_endpoint { return Err("historical publication endpoint changed".into()); }
                if erased { crate::erasure::verify_object_absent(&self.publication_disk_config(), &publication.location).await?; }
                else { crate::erasure::erase_object(&self.publication_disk_config(), &publication.location).await?; }
            }
            WorkspaceStore::Remote(base) => {
                let owner = if publication.owner_token.is_empty() { receipt.request.owner.token() } else { publication.owner_token.clone() };
                self.remote_publication_lifecycle(&ws, &base, &owner, &publication.digest, true, receipt.request.immediate).await?;
            }
        }
        Ok(())
    }

    async fn remote_publication_lifecycle(&self, ws: &WorkspaceSpec, base: &str, owner: &str, digest: &str, erase: bool, immediate: bool) -> Result<(), String> {
        if owner.len() != 64 || digest.len() != 64 || !owner.bytes().chain(digest.bytes()).all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid publication ownership identity".into());
        }
        let action = if erase { "erasure" } else { "revocation" };
        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
            .timeout(self.cfg.timeout).build().map_err(|e| e.to_string())?;
        let mut response = self.authed(client.post(format!("{}/companies/{owner}/blobs/{digest}/{action}", base.trim_end_matches('/'))), self.api_key(ws)?.as_deref())
            .json(&serde_json::json!({"confirm_owner":owner,"immediate":immediate})).send().await.map_err(|e| e.to_string())?;
        if !response.status().is_success() { return Err(format!("resource publication {action} remains unconfirmed: {}", response.status())); }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if bytes.len() + chunk.len() > 1024 * 1024 { return Err("publication receipt exceeds limit".into()); }
            bytes.extend_from_slice(&chunk);
        }
        let receipt: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let requested = receipt["requested_at"].as_u64().ok_or("publication receipt lacks admission time")?;
        let deadline = receipt["purge_after"].as_u64().ok_or("publication receipt lacks retention deadline")?;
        if receipt["owner"] != owner || receipt["digest"] != digest || receipt["revoked"] != true
            || receipt["exclusive"] != true || !receipt["pending"].as_array().is_some_and(Vec::is_empty)
            || deadline < requested.saturating_add(if immediate {0}else{RETENTION_SECS})
            || receipt["immediate"].as_bool().unwrap_or(false)!=immediate
            || receipt["status"] != if erase { "erased" } else { "retained" } {
            return Err("publication ownership, retention or drain acknowledgement mismatch".into());
        }
        if erase {
            let caches = receipt["caches"].as_array().ok_or("publication receipt lacks caches")?;
            let cleared = receipt["cleared_caches"].as_array().ok_or("publication receipt lacks cache acknowledgements")?;
            if !receipt["conflicted_caches"].as_array().is_some_and(Vec::is_empty) || !caches.iter().all(|c| cleared.contains(c)) {
                return Err("publication regional cache erasure is unconfirmed".into());
            }
        }
        Ok(())
    }

    /// Call after durable admission, before acknowledging remote read hiding.
    /// The per-digest API also handles legacy owner tokens without revoking
    /// sibling publications belonging to the same company.
    #[cfg(test)]
    pub async fn revoke_workspace_publications(&self, id: &str) -> Result<(), String> {
        let Some(revocation) = self.plan_revocation(id)? else { return Ok(()); };
        self.send_revocation(&revocation).await?;
        self.finish_revocation(id, &revocation)
    }

    /// What has yet to be revoked, or `None` when nothing has. The caller
    /// holds `lifecycle_guard`.
    pub(crate) fn plan_revocation(&self, id: &str) -> Result<Option<Revocation>, String> {
        let receipt = self.workspace_host_tombstone(id)?.ok_or("workspace local drain acknowledgement is missing")?;
        if receipt.publications_revoked { return Ok(None); }
        if receipt.blockers.iter().any(|b| b.starts_with("legacy published snapshots")) {
            return Err("legacy publication inventory is missing".into());
        }
        let inventory = self.inventory(id)?.ok_or("workspace publication inventory is unavailable")?;
        if inventory.owner != receipt.request.owner { return Err("workspace owner changed".into()); }
        if let Some(identity) = &inventory.legacy_company {
            let resources = self.registry.company_deletions.resources(identity)?;
            // Legacy service tokens identify a company, not a workspace. The
            // controller's resource ledger must corroborate exclusive digest
            // ownership before even soft-revoking that legacy token/digest.
            for p in &inventory.publications {
                if resources.values().any(|r| r.deployment != id && !r.erased
                    && (r.workspace.as_ref().is_some_and(|other| other.store == p.store && other.digest == p.digest)
                        || r.artifacts.iter().any(|other| other.store == p.store && other.digest == p.digest)
                        || r.locations.contains(&p.location))) {
                    return Err("legacy publication digest is shared with another resource".into());
                }
            }
            if resources.values().any(|r| r.deployment == id && r.kind.starts_with("workspace")
                && (!r.writer_finished || !r.shared_with.is_empty())) {
                return Err("legacy publication ownership or writer remains unconfirmed".into());
            }
        }
        Ok(Some(Revocation { receipt, inventory }))
    }

    /// The network half. Holds no lock: the durable admission already refuses
    /// new publications of these digests.
    pub(crate) async fn send_revocation(&self, revocation: &Revocation) -> Result<(), String> {
        let Revocation { receipt, inventory } = revocation;
        let mut seen = std::collections::BTreeSet::new();
        for p in inventory.publications.iter().cloned() {
            let owner = if p.owner_token.is_empty() { inventory.owner.token() } else { p.owner_token };
            let ws = WorkspaceSpec { path: None, store: p.store, artifact_ref: None, auth: p.auth, snapshot_interval_secs: None };
            if let Some(WorkspaceStore::Remote(base)) = ws.backend() && seen.insert((base.clone(), owner.clone(), p.digest.clone())) {
                self.remote_publication_lifecycle(&ws, &base, &owner, &p.digest, false, receipt.request.immediate).await?;
            }
        }
        Ok(())
    }

    /// Record a sent revocation. The caller holds `lifecycle_guard`. The
    /// receipt is read again, because it may have moved on while the requests
    /// were out; what was revoked must still be all there is.
    pub(crate) fn finish_revocation(&self, id: &str, revocation: &Revocation) -> Result<(), String> {
        let mut receipt = self.workspace_host_tombstone(id)?.ok_or("workspace local drain acknowledgement is missing")?;
        if receipt.request != revocation.receipt.request { return Err("workspace tombstone changed during revocation".into()); }
        if receipt.publications_revoked { return Ok(()); }
        let publications = |i: &Inventory| i.publications.iter()
            .map(|p| (p.store.clone(), p.digest.clone(), p.owner_token.clone())).collect::<std::collections::BTreeSet<_>>();
        let inventory = self.inventory(id)?.ok_or("workspace publication inventory is unavailable")?;
        if inventory.owner != revocation.inventory.owner || publications(&inventory) != publications(&revocation.inventory) {
            return Err("workspace publications changed during revocation".into());
        }
        receipt.publications_revoked = true;
        receipt.blockers.retain(|b| b != REVOCATION_PENDING && !b.starts_with("remote revocation pending:") && !b.starts_with("legacy remote publication requires per-digest revocation:"));
        self.save_workspace_receipt(&receipt)
    }
}

#[cfg(test)]
mod fleet_tests {
    use super::*;

    #[test]
    fn registry_legacy_ids_are_not_workspace_tombstones_but_corrupt_supported_ids_are_fenced() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::new(root.path().join("deployments.json"));
        for id in ["../escape", "a/b"] {
            assert!(get(&registry, id).unwrap().is_none());
            assert!(!excluded(&registry, id));
        }
        let journal = registry.state_dir().join("workspace-tombstones");
        std::fs::create_dir_all(&journal).unwrap();
        std::fs::write(journal.join("demo.json"), b"corrupt receipt").unwrap();
        assert!(get(&registry, "demo").is_err());
        assert!(excluded(&registry, "demo"));
    }

    fn fixture(root: &Path, pg: Arc<crate::fleet_pg::PgStore>, spec: &DeploymentSpec) -> Workspaces {
        let registry = Arc::new(Registry::new(root.join("deployments.json")).with_company_deletion_store(pg));
        registry.upsert(spec.clone());
        Workspaces::new(WorkspaceConfig { root: root.join("workspaces"), tar_bin:"tar".into(), aws_bin:"aws".into(),
            art_bin:"art".into(), s3_endpoint:None, home:None, timeout:Duration::from_secs(2) },
            VmManager::new(Some("http://127.0.0.1:1".into()), None, crate::mounts::MountStore::new(root.join("mounts"), 0)).unwrap(),
            registry, Arc::new(SecretStore::new(root.join("secrets.json"), None)))
    }

    #[tokio::test]
    #[ignore = "requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    async fn shared_workspace_admission_requires_each_host_and_preserves_peer_inventory() {
        let pg = crate::fleet_pg::tests::test_store("workspace_tombstone", "host-a").expect("disposable PostgreSQL required");
        let peer = crate::fleet_pg::tests::peer(&pg, "host-b");
        let root = tempfile::tempdir().unwrap();
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({"id":"demo","account_id":"account-a","namespace":"team",
            "routes":[],"vm":{"driver":"firecracker","port":8080,"workspace":{"store":"s3://bucket/ws"}},
            "scaling":{"min_replicas":0,"max_replicas":0}})).unwrap();
        let a = fixture(&root.path().join("a"), pg.clone(), &spec);
        let b = fixture(&root.path().join("b"), peer, &spec);
        a.ensure_directory_for(&spec).unwrap(); b.ensure_directory_for(&spec).unwrap();
        let mut ia = a.inventory(&spec.id).unwrap().unwrap();
        let mut ib = b.inventory(&spec.id).unwrap().unwrap();
        ia.seeds.insert("seed-a".into(), true); a.save_inventory(&mut ia).unwrap();
        ib.seeds.insert("seed-b".into(), true); b.save_inventory(&mut ib).unwrap();
        let mut wrong = spec.clone(); wrong.account_id = Some("other-account".into());
        assert!(b.ensure_resource_owner(&wrong, false).is_err());
        // What a dashboard's list and an autoscaler pass ask about everything.
        a.with_record(&spec.id, |r| r.files = 1);
        let reads = |ask: &dyn Fn()| {
            let calls = || pg.calls.load(std::sync::atomic::Ordering::Relaxed);
            let before = calls(); ask(); calls() - before
        };
        let mut plain = spec.clone(); plain.id = "plain".into(); plain.vm.as_mut().unwrap().workspace = None;
        let (plain, demo) = (Deployment::new(plain), Deployment::new(spec.clone()));
        assert_eq!(reads(&|| assert!(a.status(&plain).is_none())), 0, "no workspace, nothing to read");
        assert_eq!(reads(&|| assert!(a.status(&demo).is_some())), 1);
        assert_eq!(reads(&|| assert!(!a.recovery_pinned("sb-unrelated") && a.recovery_pins().is_empty())), 0);

        let request = Request { operation_id:"delete-one".into(), owner:Owner::of(&spec).unwrap(), immediate:false };
        let first = a.tombstone_workspace_on_hosts(&spec, request.clone(), &["host-a".into(), "host-b".into()]).unwrap();
        assert!(!first.drained); assert!(first.erased_at.is_none());
        assert_eq!(b.admitted_workspace_tombstone_requests().unwrap(), vec![request.clone()]);
        assert!(b.workspace_excluded(&spec.id) && b.status(&demo).is_none() && b.blocked(&demo).is_some());
        assert!(b.check_workspace_references(&spec).is_err());
        assert!(a.has_retained_state(&spec.id), "peer acknowledgement is required before detaching deployment");
        let mut ar = a.workspace_host_tombstone(&spec.id).unwrap().unwrap();
        assert!(a.erase_workspace_copies(&mut ar).await.unwrap_err().contains("all host"));
        assert!(a.dir(&spec.id).exists() && b.dir(&spec.id).exists());
        let br = b.acknowledge_workspace_tombstone(&spec, &request).unwrap();
        assert!(a.save_workspace_receipt(&br).is_err(), "one host must never acknowledge another host");
        let status = a.workspace_tombstone(&spec.id).unwrap().unwrap();
        assert!(status.drained && status.publications_revoked); assert!(status.erased_at.is_none());
        let row = authority(&a.registry, &spec.id).unwrap().unwrap().0;
        assert!(row.inventories["host-a"].seeds.contains_key("seed-a"));
        assert!(!row.inventories["host-a"].seeds.contains_key("seed-b"));
        assert!(row.inventories["host-b"].seeds.contains_key("seed-b"));
        ib = b.inventory(&spec.id).unwrap().unwrap();
        ib.seeds.insert("late-copy".into(), false);
        assert!(b.save_inventory(&mut ib).is_err(), "shared exclusion fences new reservations on peers");
        let mut conflict = request.clone(); conflict.operation_id = "different-operation".into();
        assert!(b.tombstone_workspace(&spec, conflict).is_err());
        let restarted = fixture(&root.path().join("a"), pg, &spec);
        assert_eq!(restarted.tombstone_workspace(&spec, request).unwrap().requested_at, first.requested_at);
        assert!(restarted.workspace_host_tombstone(&spec.id).unwrap().unwrap().drained);
        let mut complete = row.clone();
        for receipt in complete.receipts.values_mut() { receipt.erased_at = Some(receipt.purge_after); }
        assert!(aggregate(&complete).unwrap().erased_at.is_some());
        complete.receipts.get_mut("host-b").unwrap().blockers.push("retained native consumer".into());
        assert!(aggregate(&complete).unwrap().erased_at.is_none());
    }
}
