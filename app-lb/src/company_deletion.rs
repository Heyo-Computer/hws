//! Durable company tombstones. Cloud drives reconciliation; HWS owns identity.
//! Records survive completed cleanup so a replay cannot resurrect the company.

use crate::{config::DeploymentSpec, erasure::CompanyIdentity, fleet_store::{Collection, Expect, FileCollection, FileOptions}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Arc};

const KIND: &str = "company-deletions";
pub const RETENTION_SECONDS: u64 = 7 * 24 * 60 * 60;
pub const ROLE_ACCESS_REQUIRED: &str = "company deletion requires admin access to historical company roles";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Operation {
    pub identity: CompanyIdentity,
    pub deployment: String,
    pub requested_at: u64,
    pub purge_after: u64,
}

/// Creation provenance is recorded before effects, independently of bounded job
/// history and live deployment records. It is not, by itself, a deletion receipt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Resource {
    pub deployment: String,
    pub kind: String,
    pub host: String,
    pub locations: Vec<String>,
    pub writer_finished: bool,
    #[serde(default)]
    pub shared_with: Vec<String>,
    #[serde(default)]
    pub erased: bool,
    #[serde(default)]
    pub artifacts: Vec<ArtifactResource>,
    #[serde(default)]
    pub workspace: Option<WorkspacePublication>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspacePublication {
    pub store: String,
    pub digest: String,
    /// Exact private object/file, or a remote artifact blob URL.
    pub location: String,
    pub auth: Option<crate::secrets::SecretRef>,
    pub endpoint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactResource {
    pub store: String,
    pub digest: String,
}

#[derive(Clone, Debug)]
pub struct Reservation {
    pub identity: CompanyIdentity,
    pub id: String,
}

#[derive(Serialize, Deserialize)]
struct Record {
    identity: CompanyIdentity,
    operation: Option<Operation>,
    #[serde(default)]
    resources: BTreeMap<String, Resource>,
    #[serde(default)]
    workspace_heads: BTreeMap<String, String>,
    #[serde(default)]
    archive_receipt: Option<serde_json::Value>,
}

impl Record {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        // Accept the original tombstone format without inferring ownership for
        // any historical resource. New records always contain `operation`.
        let record: Self = if value.get("operation").is_some() {
            serde_json::from_value(value).map_err(|e| e.to_string())?
        } else {
            let op: Operation = serde_json::from_value(value).map_err(|e| e.to_string())?;
            Self { identity: op.identity.clone(), operation: Some(op), resources: BTreeMap::new(), workspace_heads: BTreeMap::new(), archive_receipt: None }
        };
        if record.operation.as_ref().is_some_and(|op|
            op.identity != record.identity || op.purge_after < op.requested_at) {
            return Err("invalid company deletion record".into());
        }
        Ok(record)
    }
}

#[derive(Debug)]
pub struct Store {
    local: FileCollection,
    shared: Option<Arc<crate::fleet_pg::PgStore>>,
}

impl Store {
    pub fn new(state: &Path) -> Self {
        Self { local: FileCollection::new(state.with_extension("company-deletions"), ".json",
            FileOptions { private: true, ..FileOptions::SYNCED }), shared: None }
    }

    pub fn with_shared(mut self, pg: Arc<crate::fleet_pg::PgStore>) -> Self {
        self.shared = Some(pg);
        self
    }

    pub fn key(identity: &CompanyIdentity) -> String {
        format!("{:x}", Sha256::digest(serde_json::to_vec(identity).expect("company identity serializes")))
    }

    pub fn seed_id(identity: &CompanyIdentity, source: &str) -> String {
        format!("company-ws-{:x}", Sha256::digest(serde_json::to_vec(&(identity, source)).expect("seed identity serializes")))
    }

    pub fn identity(spec: &DeploymentSpec) -> Option<CompanyIdentity> {
        Some(CompanyIdentity { account_id: spec.account_id.clone()?, namespace: spec.namespace.clone(),
            company: spec.vm.as_ref()?.company_policy.as_ref()?.company.clone() })
    }

    fn read(&self, identity: &CompanyIdentity) -> Result<Option<(Record, u64)>, String> {
        let key = Self::key(identity);
        let record = match &self.shared {
            Some(pg) => {
                let remote = pg.get(KIND, &key).map_err(|e| e.to_string())?;
                if let Some((local, _)) = self.local.get(&key).map_err(|e| e.to_string())? {
                    if remote.as_ref().is_none_or(|(bytes, _)| *bytes != local) {
                        return Err("local company tombstone requires migration before enabling fleet mode".into());
                    }
                }
                remote
            }
            None => self.local.get(&key).map_err(|e| e.to_string())?,
        };
        record.map(|(bytes, revision)| {
            let record = Record::decode(&bytes)?;
            if record.identity != *identity {
                return Err("invalid company deletion record".into());
            }
            Ok((record, revision))
        }).transpose()
    }

    pub fn get(&self, identity: &CompanyIdentity) -> Result<Option<Operation>, String> {
        Ok(self.read(identity)?.and_then(|(record, _)| record.operation))
    }

    pub fn archive_receipt(&self, identity: &CompanyIdentity) -> Result<Option<serde_json::Value>, String> {
        Ok(self.read(identity)?.and_then(|(record, _)| record.archive_receipt))
    }

    /// Only the authenticated Cloud authority supplies these receipts. Bind
    /// them to an existing tombstone; a receipt can never create a deletion.
    pub fn record_archive_receipt(&self, identity: &CompanyIdentity, receipt: &serde_json::Value) -> Result<(), String> {
        self.update(identity, |record| {
            let op = record.operation.as_ref().ok_or("company deletion was not requested")?;
            if receipt["account_id"] != identity.account_id || receipt["namespace"] != identity.namespace
                || receipt["company"] != identity.company || receipt["requested_at"] != op.requested_at
                || receipt["purge_after"] != op.purge_after {
                return Err("archive receipt does not match the company deletion".into());
            }
            let resources = receipt["resources"].as_array().ok_or("archive receipt omitted resources")?;
            let blockers = receipt["blockers"].as_array().ok_or("archive receipt omitted blockers")?;
            let mut ids = std::collections::BTreeSet::new();
            if !receipt["archive_erasure_complete"].is_boolean()
                || !receipt["fleet_frozen"].is_boolean() || !receipt["storage_writers_quiesced"].is_boolean()
                || !blockers.iter().all(|value| value.is_string())
                || !resources.iter().all(|row| row["erased"].is_boolean()
                    && row["archive_id"].as_str().is_some_and(|id| !id.is_empty() && ids.insert(id))) {
                return Err("invalid archive receipt".into());
            }
            if receipt["archive_erasure_complete"] == true && (crate::deployment::now_secs() < op.purge_after
                || receipt["fleet_frozen"] != true || receipt["storage_writers_quiesced"] != true
                || !blockers.is_empty() || resources.iter().any(|row| row["erased"] != true)) {
                return Err("archive receipt claims completion with unresolved resources".into());
            }
            record.archive_receipt = Some(receipt.clone());
            Ok(())
        })
    }

    /// One CAS covers both admission and the tombstone. A check in one record
    /// followed by inserting an intent in another would admit a late writer.
    fn update<T>(&self, identity: &CompanyIdentity, change: impl Fn(&mut Record) -> Result<T, String>) -> Result<T, String> {
        let _local_lock = if self.shared.is_none() {
            let path = self.local.dir().with_extension("lock");
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
                .open(path).map_err(|e| e.to_string())?;
            file.lock().map_err(|e| e.to_string())?;
            Some(file)
        } else { None };
        for _ in 0..32 {
            let (mut record, expect) = match self.read(identity)? {
                Some((record, revision)) => (record, Expect::Revision(revision)),
                None => (Record { identity: identity.clone(), operation: None, resources: BTreeMap::new(), workspace_heads: BTreeMap::new(), archive_receipt: None }, Expect::Absent),
            };
            let result = change(&mut record)?;
            let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
            let key = Self::key(identity);
            let saved = match &self.shared {
                Some(pg) => pg.put(KIND, &key, &bytes, expect, None).map(|_| ()).map_err(|e| match e {
                    crate::fleet_pg::PgFailure::Store(crate::fleet_store::StoreError::Conflict { .. }) => None,
                    other => Some(other.to_string()),
                }),
                None => self.local.put(&key, &bytes, expect).map(|_| ()).map_err(|e| Some(e.to_string())),
            };
            match saved {
                Ok(()) => return Ok(result),
                Err(None) => continue,
                Err(Some(error)) => return Err(error),
            }
        }
        Err("company ownership changed repeatedly; retry admission".into())
    }

    pub fn reserve(&self, spec: &DeploymentSpec, kind: &str, host: &str, locations: Vec<String>)
        -> Result<Option<Reservation>, String> {
        let Some(identity) = Self::identity(spec) else {
            if spec.vm.as_ref().is_some_and(|vm| vm.company_policy.is_some()) {
                return Err("company resource creation requires account ownership".into());
            }
            return Ok(None); // Ordinary uploads remain outside company ownership.
        };
        if [&identity.account_id, &identity.namespace, &identity.company].iter().any(|v| v.trim().is_empty()) {
            return Err("company resource creation requires a complete identity".into());
        }
        let mut nonce = [0u8; 16];
        openssl::rand::rand_bytes(&mut nonce).map_err(|e| e.to_string())?;
        let id: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        self.update(&identity, |record| {
            if record.operation.is_some() { return Err("company deletion forbids new resources".into()); }
            record.resources.insert(id.clone(), Resource {
                deployment: spec.id.clone(), kind: kind.into(), host: host.into(), locations: locations.clone(), writer_finished: false,
                shared_with: Vec::new(), erased: false, artifacts: Vec::new(), workspace: None,
            });
            Ok(())
        })?;
        Ok(Some(Reservation { identity, id }))
    }

    /// A late completion is evidence to reconcile, not permission to reopen a
    /// deleted company. Failed or lost writers remain unconfirmed after restart.
    pub fn finish(&self, reservation: &Reservation, locations: &[String]) -> Result<(), String> {
        self.update(&reservation.identity, |record| {
            let resource = record.resources.get_mut(&reservation.id).ok_or("resource reservation missing")?;
            for location in locations {
                if !resource.locations.contains(location) { resource.locations.push(location.clone()); }
            }
            resource.writer_finished = true;
            Ok(())
        })
    }

    pub fn finish_artifact(&self, reservation: &Reservation, store: &str, digest: &str) -> Result<(), String> {
        if !crate::store_gateway::is_digest(digest) { return Err("invalid artifact ownership digest".into()); }
        let artifact = ArtifactResource { store: store.trim_end_matches('/').into(), digest: digest.into() };
        self.update(&reservation.identity, |record| {
            let resource = record.resources.get_mut(&reservation.id).ok_or("resource reservation missing")?;
            if !resource.artifacts.contains(&artifact) { resource.artifacts.push(artifact.clone()); }
            Ok(())
        })
    }

    /// Reserve before polling a copy future. Errors deliberately leave the
    /// writer unconfirmed, including cancellation after a remote write began.
    pub async fn copy<T>(&self, spec: &DeploymentSpec, kind: &str, host: &str, locations: Vec<String>,
        copy: impl std::future::Future<Output = Result<T, String>>) -> Result<T, String> {
        let reservation = self.reserve(spec, kind, host, locations)?;
        let value = copy.await?;
        if let Some(reservation) = reservation { self.finish(&reservation, &[])?; }
        Ok(value)
    }

    pub fn resources(&self, identity: &CompanyIdentity) -> Result<BTreeMap<String, Resource>, String> {
        Ok(self.read(identity)?.map(|(record, _)| record.resources).unwrap_or_default())
    }

    /// Allocate a private copy container before any customer bytes are written.
    /// The marker is outside `data`, so an archive or checkout cannot replace it.
    pub fn reserve_directory(&self, spec: &DeploymentSpec, host: &str, root: &Path)
        -> Result<Option<(Reservation, std::path::PathBuf)>, String> {
        if Self::identity(spec).is_none() {
            if spec.vm.as_ref().is_some_and(|vm| vm.company_policy.is_some()) {
                return Err("company copy requires account ownership".into());
            }
            return Ok(None);
        }
        crate::tls::create_dir_private(root).map_err(|e| e.to_string())?;
        let root = root.canonicalize().map_err(|e| e.to_string())?;
        let reservation = self.reserve(spec, "private_materialization", host, Vec::new())?
            .ok_or("company identity disappeared")?;
        let path = root.join(&reservation.id);
        self.update(&reservation.identity, |record| {
            record.resources.get_mut(&reservation.id).ok_or("copy intent missing")?.locations =
                vec![path.to_string_lossy().into_owned()];
            Ok(())
        })?;
        std::fs::create_dir(&path).map_err(|e| e.to_string())?;
        crate::tls::create_dir_private(&path).map_err(|e| e.to_string())?;
        let marker = serde_json::to_vec(&(reservation.identity.clone(), reservation.id.clone())).map_err(|e| e.to_string())?;
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path.join(".company-owner.json"))
            .map_err(|e| e.to_string())?;
        file.write_all(&marker).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
        std::fs::create_dir(path.join("data")).map_err(|e| e.to_string())?;
        std::fs::File::open(&path).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
        std::fs::File::open(&root).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
        Ok(Some((reservation, path.join("data"))))
    }

    pub fn erase_directory(&self, reservation: &Reservation, host: &str, root: &Path) -> Result<(), String> {
        let operation = self.get(&reservation.identity)?.ok_or("company deletion was not requested")?;
        let resources = self.resources(&reservation.identity)?;
        let resource = resources.get(&reservation.id).ok_or("copy reservation missing")?;
        if crate::deployment::now_secs() < operation.purge_after || resources.values().any(|r| !r.writer_finished)
            || resource.host != host || !matches!(resource.kind.as_str(), "private_materialization" | "mount_directory")
            || !resource.shared_with.is_empty() {
            return Err("copy retention, ownership or writer drain is incomplete".into());
        }
        let root = root.canonicalize().map_err(|e| e.to_string())?;
        let path = root.join(if resource.kind == "mount_directory" { Self::key(&reservation.identity) } else { reservation.id.clone() });
        if resource.locations != [path.to_string_lossy().as_ref()] { return Err("copy root changed".into()); }
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if resource.erased || !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err("copy changed identity or reappeared after erasure".into());
                }
                let marker: (CompanyIdentity, String) = serde_json::from_slice(&std::fs::read(path.join(".company-owner.json"))
                    .map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                if marker != (reservation.identity.clone(), reservation.id.clone()) { return Err("copy ownership marker differs".into()); }
                std::fs::remove_dir_all(&path).map_err(|e| e.to_string())?;
                std::fs::File::open(&root).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        self.record_erased(reservation)
    }

    pub fn workspace_head(&self, spec: &DeploymentSpec) -> Result<Option<WorkspacePublication>, String> {
        let Some(identity) = Self::identity(spec) else { return Ok(None); };
        let Some((record, _)) = self.read(&identity)? else { return Ok(None); };
        if record.operation.is_some() { return Err("company deletion forbids workspace reads".into()); }
        let Some(id) = record.workspace_heads.get(&spec.id) else { return Ok(None); };
        let resource = record.resources.get(id).ok_or("workspace publication receipt is missing")?;
        if !resource.writer_finished || resource.erased { return Err("workspace publication is unavailable".into()); }
        resource.workspace.clone().map(Some).ok_or_else(|| "workspace publication identity is missing".into())
    }

    /// Bind the unique destination before writing. The shared head is the only
    /// mutable pointer; no ordinary artifact tag can accidentally share the blob.
    pub fn prepare_workspace(&self, reservation: &Reservation, publication: WorkspacePublication,
        previous: Option<&str>) -> Result<(), String> {
        if !crate::store_gateway::is_digest(&publication.digest) { return Err("invalid workspace digest".into()); }
        self.update(&reservation.identity, |record| {
            if record.operation.is_some() { return Err("company deletion forbids workspace publication".into()); }
            let resource = record.resources.get(&reservation.id).ok_or("workspace reservation missing")?;
            if resource.kind != "workspace_publication_owned" { return Err("workspace publication requires an owned intent".into()); }
            let deployment = resource.deployment.clone();
            let head = record.workspace_heads.get(&deployment).and_then(|id| record.resources.get(id))
                .and_then(|resource| resource.workspace.as_ref()).map(|publication| publication.digest.as_str());
            if head.is_some() && head != previous { return Err("workspace head changed on another host".into()); }
            if record.resources.iter().any(|(id, resource)| id != &reservation.id
                && resource.deployment == deployment && resource.workspace.is_some() && !resource.writer_finished) {
                return Err("another workspace publisher remains unconfirmed".into());
            }
            let resource = record.resources.get_mut(&reservation.id).unwrap();
            if resource.writer_finished || resource.workspace.is_some() { return Err("workspace publication already prepared".into()); }
            resource.workspace = Some(publication.clone());
            Ok(())
        })
    }

    pub fn finish_workspace(&self, reservation: &Reservation) -> Result<(), String> {
        self.update(&reservation.identity, |record| {
            let resource = record.resources.get_mut(&reservation.id).ok_or("workspace reservation missing")?;
            if resource.workspace.is_none() { return Err("workspace publication was not prepared".into()); }
            if resource.writer_finished {
                return if record.workspace_heads.get(&resource.deployment) == Some(&reservation.id) { Ok(()) }
                    else { Err("workspace publication has been superseded".into()) };
            }
            resource.writer_finished = true;
            record.workspace_heads.insert(resource.deployment.clone(), reservation.id.clone());
            Ok(())
        })
    }

    /// The owned-publication protocol cannot write before `prepare_workspace`.
    /// Legacy publication intents lack that guarantee and must remain blocked.
    pub fn cancel_unprepared_workspace(&self, reservation: &Reservation) -> Result<(), String> {
        self.update(&reservation.identity, |record| {
            if record.resources.get(&reservation.id).is_some_and(|resource|
                resource.kind == "workspace_publication_owned" && resource.workspace.is_none()) {
                record.resources.remove(&reservation.id);
            }
            Ok(())
        })
    }

    /// Record reuse before a managed VM can boot from an existing image.
    /// Sharing remains recorded after the consuming deployment disappears.
    pub fn image_owned(&self, host: &str, image: &str) -> Result<bool, String> {
        Ok(self.records()?.iter().any(|record| record.resources.values().any(|resource|
            resource.kind == "local_image" && resource.host == host && resource.locations.first().is_some_and(|name| name == image))))
    }

    pub fn reference_image(&self, spec: &DeploymentSpec, host: &str, image: &str) -> Result<(), String> {
        let identity = Self::identity(spec);
        let consumer = identity.as_ref().map(Self::key).unwrap_or_else(|| "user-owned".into());
        for record in self.records()? {
            if !record.resources.values().any(|resource| resource.kind == "local_image"
                && resource.host == host && resource.locations.first().is_some_and(|name| name == image)) { continue; }
            let same = identity.as_ref() == Some(&record.identity);
            self.update(&record.identity, |current| {
                for resource in current.resources.values_mut().filter(|resource| resource.kind == "local_image"
                    && resource.host == host && resource.locations.first().is_some_and(|name| name == image)) {
                    if resource.erased || !resource.writer_finished
                        || current.operation.is_some() && (same || !resource.shared_with.contains(&consumer)) {
                        return Err("company image is frozen or its writer remains unconfirmed".into());
                    }
                    if !same && !resource.shared_with.contains(&consumer) { resource.shared_with.push(consumer.clone()); }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    pub fn reserve_image(&self, spec: &DeploymentSpec, host: &str, image: &str, preexisting: bool)
        -> Result<Option<Reservation>, String> {
        self.reference_image(spec, host, image)?;
        let identity = Self::identity(spec);
        let already_owned = match &identity {
            Some(identity) => self.resources(identity)?.values().any(|resource|
                resource.kind == "local_image" && resource.host == host && resource.locations == [image]),
            None => false,
        };
        let reservation = self.reserve(spec, "local_image", host, vec![image.into()])?;
        if preexisting && !already_owned && let Some(reservation) = &reservation {
            self.update(&reservation.identity, |record| {
                record.resources.get_mut(&reservation.id).ok_or("image reservation missing")?
                    .shared_with.push("pre-existing image without exclusive ownership".into());
                Ok(())
            })?;
        }
        Ok(reservation)
    }

    /// A name alone is never authority to delete. Every historical reservation
    /// for this host/name must agree, be finished, and have no other consumer.
    pub fn erasable_image(&self, identity: &CompanyIdentity, host: &str, image: &str, now: u64)
        -> Result<Vec<Reservation>, String> {
        let operation = self.get(identity)?.ok_or("company deletion was not requested")?;
        if now < operation.purge_after || self.resources(identity)?.values().any(|resource| !resource.writer_finished) {
            return Err("company retention or writer drain is incomplete".into());
        }
        let mut reservations = Vec::new();
        for record in self.records()? {
            for (id, resource) in record.resources.iter().filter(|(_, resource)| resource.kind == "local_image"
                && resource.host == host && resource.locations.first().is_some_and(|name| name == image)) {
                if record.identity != *identity || !resource.shared_with.is_empty() || !resource.writer_finished {
                    return Err("shared or unattributed local image must be preserved".into());
                }
                reservations.push(Reservation { identity: identity.clone(), id: id.clone() });
            }
        }
        if reservations.is_empty() { return Err("local image has no creation ownership record".into()); }
        Ok(reservations)
    }

    /// Register a consumer before a restore can read company-owned backup
    /// bytes. Legacy/user uploads have no ownership record and remain unchanged.
    /// Sharing is deliberately sticky: absence of a live consumer is not proof
    /// that its historical recovery copy disappeared.
    pub fn reference_backups(&self, spec: &DeploymentSpec) -> Result<(), String> {
        self.reference_backups_with(spec, false)
    }

    /// Upgrade inventory may discover consumers admitted by an older binary.
    /// Recording an existing consumer may only preserve bytes, never grant a
    /// new read or reopen admission after the owner was deleted.
    pub fn preserve_backup_references(&self, spec: &DeploymentSpec) -> Result<(), String> {
        self.reference_backups_with(spec, true)
    }

    fn reference_backups_with(&self, spec: &DeploymentSpec, existing: bool) -> Result<(), String> {
        let Some(key) = spec.vm.as_ref().and_then(|vm| vm.workspace_archive.as_ref()).and_then(|archive| archive.key()) else {
            return Ok(());
        };
        let matches = |resource: &Resource| {
            let same_key = |uri: &str| uri.strip_prefix("s3://").and_then(|value| value.split_once('/'))
                .is_some_and(|(_, object)| object == key);
            resource.kind == "disk_backup" && resource.locations.iter().any(|uri| same_key(uri))
                || resource.workspace.as_ref().is_some_and(|publication| same_key(&publication.location))
        };
        let consumer = format!("{:x}", Sha256::digest(serde_json::to_vec(&(
            &spec.account_id, &spec.namespace, Self::identity(spec), &spec.id)).map_err(|e| e.to_string())?));
        for record in self.records()? {
            if !record.resources.values().any(&matches) { continue; }
            let same_company = Self::identity(spec).as_ref() == Some(&record.identity);
            self.update(&record.identity, |current| {
                for resource in current.resources.values_mut().filter(|resource| matches(resource)) {
                    // Frozen owner specs remain in the deletion inventory after
                    // purge. They cannot reopen reads or invalidate its receipt.
                    if existing && same_company && current.operation.is_some() && resource.erased {
                        continue;
                    }
                    if resource.erased || !resource.writer_finished {
                        return Err("company backup is erased or its writer remains unconfirmed".into());
                    }
                    if current.operation.is_some() && !existing && !resource.shared_with.contains(&consumer) {
                        return Err("company deletion forbids a new backup consumer".into());
                    }
                    if !same_company && !resource.shared_with.contains(&consumer) {
                        resource.shared_with.push(consumer.clone());
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    pub fn erasable_backup(&self, identity: &CompanyIdentity, uri: &str, host: &str, now: u64)
        -> Result<Reservation, String> {
        let (record, _) = self.read(identity)?.ok_or("company ownership is not recorded")?;
        if !record.operation.as_ref().is_some_and(|op| now >= op.purge_after) {
            return Err("company retention has not elapsed".into());
        }
        if record.resources.values().any(|resource| !resource.writer_finished) {
            return Err("company resource writers remain unconfirmed".into());
        }
        let mut candidates = record.resources.iter().filter(|(_, resource)|
            resource.kind == "disk_backup" && resource.host == host && resource.locations == [uri]);
        let (id, resource) = candidates.next().ok_or("backup has no exact ownership reservation on this host")?;
        if candidates.next().is_some() || !resource.shared_with.is_empty() {
            return Err("shared backup must be preserved".into());
        }
        Ok(Reservation { identity: identity.clone(), id: id.clone() })
    }

    pub fn record_erased(&self, reservation: &Reservation) -> Result<(), String> {
        self.update(&reservation.identity, |record| {
            let resource = record.resources.get_mut(&reservation.id).ok_or("resource reservation missing")?;
            if record.operation.is_none() || !resource.writer_finished || !resource.shared_with.is_empty() {
                return Err("resource is not eligible for an erasure receipt".into());
            }
            resource.erased = true;
            Ok(())
        })
    }

    pub fn preserve(&self, reservation: &Reservation, reason: &str) -> Result<(), String> {
        self.update(&reservation.identity, |record| {
            let resource = record.resources.get_mut(&reservation.id).ok_or("resource reservation missing")?;
            if !resource.shared_with.iter().any(|existing| existing == reason) { resource.shared_with.push(reason.into()); }
            Ok(())
        })
    }

    /// Read errors fail closed for company-labelled deployments.
    pub fn blocks(&self, spec: &DeploymentSpec) -> bool {
        Self::identity(spec).is_some_and(|identity| self.get(&identity).map_or(true, |op| op.is_some()))
    }

    #[cfg(test)]
    pub fn begin(&self, identity: CompanyIdentity, deployment: String, now: u64) -> Result<Operation, String> {
        self.begin_authorized(identity, deployment, now, |_| true)
    }

    pub fn begin_authorized(&self, identity: CompanyIdentity, deployment: String, now: u64,
        may_touch: impl Fn(&str) -> bool) -> Result<Operation, String> {
        self.update(&identity, |record| {
            if record.resources.values().any(|resource| !may_touch(&resource.deployment)) {
                return Err(ROLE_ACCESS_REQUIRED.into());
            }
            // Atomically fence publication preflight. A live preflight can no
            // longer prepare its removed reservation or start storage effects.
            record.resources.retain(|_, resource| resource.kind != "workspace_publication_owned" || resource.workspace.is_some());
            if let Some(op) = &record.operation { return Ok(op.clone()); }
            let op = Operation { identity: identity.clone(), deployment: deployment.clone(), requested_at: now,
                purge_after: now.checked_add(RETENTION_SECONDS).ok_or("invalid deletion time")? };
            record.operation = Some(op.clone());
            Ok(op)
        })
    }

    fn records(&self) -> Result<Vec<Record>, String> {
        if self.shared.is_some() {
            for entry in self.local.list().map_err(|e| e.to_string())? {
                let record = Record::decode(&entry.body.map_err(|e| e.to_string())?)?;
                self.read(&record.identity)?;
            }
        }
        let rows = match &self.shared {
            Some(pg) => pg.list(KIND).map_err(|e| e.to_string())?,
            None => self.local.list().map_err(|e| e.to_string())?.into_iter()
                .map(|entry| Ok((entry.key, entry.body.map_err(|e| e.to_string())?, 0)))
                .collect::<Result<Vec<_>, String>>()?,
        };
        let mut records = Vec::new();
        for (key, bytes, _) in rows {
            let record = Record::decode(&bytes)?;
            if key != Self::key(&record.identity) {
                return Err("invalid company deletion record".into());
            }
            records.push(record);
        }
        Ok(records)
    }

    pub fn list(&self) -> Result<Vec<Operation>, String> {
        Ok(self.records()?.into_iter().filter_map(|record| record.operation).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn company_spec() -> DeploymentSpec {
        serde_json::from_value(serde_json::json!({
            "id":"web","namespace":"room-a","account_id":"account-a","routes":[],
            "vm":{"driver":"firecracker","port":8080,
                "company_policy":{"company":"company-a","role":"web","ingress":[]}}
        })).unwrap()
    }

    #[test]
    fn private_copies_are_scoped_drained_and_verified_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let root = dir.path().join("copies");
        let store = Store::new(&path);
        let spec = company_spec();
        let (reservation, copy) = store.reserve_directory(&spec, "us1", &root).unwrap().unwrap();
        std::fs::write(copy.join("secret"), b"first company").unwrap();
        let mut other = spec.clone(); other.account_id = Some("other-account".into());
        let (_, other_copy) = store.reserve_directory(&other, "us1", &root).unwrap().unwrap();
        std::fs::write(other_copy.join("secret"), b"other company").unwrap();
        store.begin(reservation.identity.clone(), spec.id.clone(), 0).unwrap();
        assert!(store.erase_directory(&reservation, "us1", &root).is_err(), "a live writer prevents erasure");
        store.finish(&reservation, &[]).unwrap();
        let restarted = Store::new(&path);
        assert!(restarted.erase_directory(&reservation, "us4", &root).is_err());
        restarted.erase_directory(&reservation, "us1", &root).unwrap();
        restarted.erase_directory(&reservation, "us1", &root).unwrap();
        assert!(!copy.exists());
        assert_eq!(std::fs::read(other_copy.join("secret")).unwrap(), b"other company");
        std::fs::create_dir_all(&copy).unwrap();
        assert!(restarted.erase_directory(&reservation, "us1", &root).is_err(), "reappeared bytes need reconciliation");
        assert!(restarted.reserve_directory(&spec, "us1", &root).is_err());
        other.vm.as_mut().unwrap().company_policy = None;
        assert!(restarted.reserve_directory(&other, "us1", &root).unwrap().is_none());
    }

    #[test]
    fn workspace_heads_serialize_publishers_and_cannot_be_rewound_by_replays() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(&dir.path().join("state.json"));
        let spec = company_spec();
        let reserve = || store.reserve(&spec, "workspace_publication_owned", "us1", vec![]).unwrap().unwrap();
        let publication = |digest: &str| WorkspacePublication { store: "s3://bucket/prefix".into(),
            digest: digest.into(), location: format!("s3://bucket/{digest}"), auth: None, endpoint: None };
        let a = reserve(); let b = reserve(); let c = reserve();
        let da = "a".repeat(64); let db = "b".repeat(64);
        store.prepare_workspace(&a, publication(&da), None).unwrap();
        assert!(store.prepare_workspace(&b, publication(&db), None).is_err());
        store.finish_workspace(&a).unwrap();
        store.finish_workspace(&a).unwrap();
        assert!(store.prepare_workspace(&b, publication(&db), None).is_err());
        store.prepare_workspace(&b, publication(&db), Some(&da)).unwrap();
        store.finish_workspace(&b).unwrap();
        assert!(store.finish_workspace(&a).is_err());
        assert_eq!(store.workspace_head(&spec).unwrap().unwrap().digest, db);
        store.begin(a.identity.clone(), spec.id.clone(), 0).unwrap();
        assert!(store.prepare_workspace(&c, publication(&da), Some(&db)).is_err());
        assert!(!store.resources(&a.identity).unwrap().contains_key(&c.id), "unprepared intent cannot write after deletion");
        assert!(store.workspace_head(&spec).is_err());
    }

    #[test]
    fn resource_admission_survives_restart_and_is_fenced_by_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let store = Store::new(&path);
        let mut spec = company_spec();
        let identity = Store::identity(&spec).unwrap();
        let reservation = store.reserve(&spec, "disk_backup", "us1", vec!["s3://bucket/object-a".into()]).unwrap().unwrap();
        assert!(store.get(&identity).unwrap().is_none());
        assert!(store.list().unwrap().is_empty(), "ownership admission is not a deletion request");
        drop(store);
        let store = Store::new(&path);
        assert!(!store.resources(&identity).unwrap()[&reservation.id].writer_finished);
        assert_eq!(store.begin_authorized(identity.clone(), "worker".into(), 100, |role| role == "worker").unwrap_err(), ROLE_ACCESS_REQUIRED);
        assert!(store.get(&identity).unwrap().is_none(), "refused deletion must not revoke the company");
        let op = store.begin(identity.clone(), "web".into(), 100).unwrap();
        assert!(store.reserve(&spec, "image", "us4", vec![]).is_err());
        store.finish(&reservation, &["receipt-a".into()]).unwrap();
        let resource = store.resources(&identity).unwrap().remove(&reservation.id).unwrap();
        assert!(resource.writer_finished);
        assert_eq!(resource.locations, ["s3://bucket/object-a", "receipt-a"]);
        assert_eq!(store.get(&identity).unwrap().unwrap().purge_after, op.purge_after);
        spec.vm.as_mut().unwrap().company_policy = None;
        assert!(store.reserve(&spec, "image", "us1", vec![]).unwrap().is_none(), "ordinary resources stay user-owned");
        spec = company_spec();
        spec.account_id = Some("account-b".into());
        assert!(store.reserve(&spec, "image", "us1", vec![]).unwrap().is_some());
    }

    #[test]
    fn concurrent_local_resource_writers_cannot_drop_each_others_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8).map(|_| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let store = Store::new(&path);
                barrier.wait();
                store.reserve(&company_spec(), "image", "local", vec![]).unwrap().unwrap()
            })
        }).collect();
        let reservations: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let resources = Store::new(&path).resources(&Store::identity(&company_spec()).unwrap()).unwrap();
        assert_eq!(resources.len(), 8);
        assert!(reservations.iter().all(|r| resources.contains_key(&r.id)));
    }

    #[test]
    fn backup_sharing_is_sticky_and_erasure_requires_a_closed_writer_and_elapsed_retention() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(&dir.path().join("state.json"));
        let spec = company_spec();
        let identity = Store::identity(&spec).unwrap();
        let exclusive = store.reserve(&spec, "disk_backup", "us1", vec!["s3://bucket/exclusive".into()]).unwrap().unwrap();
        let shared = store.reserve(&spec, "disk_backup", "us1", vec!["s3://bucket/shared".into()]).unwrap().unwrap();
        let mut consumer = spec.clone();
        consumer.id = "another-company".into();
        consumer.vm.as_mut().unwrap().company_policy.as_mut().unwrap().company = "company-b".into();
        consumer.vm.as_mut().unwrap().workspace_archive = Some(crate::config::WorkspaceArchive {
            archive_id: None, s3_key: Some("shared".into()), size_bytes: None,
        });
        assert!(store.reference_backups(&consumer).is_err(), "an active writer cannot become a restore source");
        store.finish(&shared, &[]).unwrap();
        store.reference_backups(&consumer).unwrap();
        let op = store.begin(identity.clone(), "web".into(), 100).unwrap();
        assert!(store.erasable_backup(&identity, "s3://bucket/exclusive", "us1", op.purge_after).is_err());
        store.finish(&exclusive, &[]).unwrap();
        assert!(store.erasable_backup(&identity, "s3://bucket/exclusive", "us1", op.purge_after - 1).is_err());
        assert!(store.erasable_backup(&identity, "s3://bucket/exclusive", "us4", op.purge_after).is_err());
        assert_eq!(store.erasable_backup(&identity, "s3://bucket/exclusive", "us1", op.purge_after).unwrap().id, exclusive.id);
        assert!(store.erasable_backup(&identity, "s3://bucket/shared", "us1", op.purge_after).is_err());
        store.reference_backups(&consumer).unwrap();
        consumer.id = "late-consumer".into();
        assert!(store.reference_backups(&consumer).is_err(), "deletion fences new sharing without cutting off existing consumers");
        store.record_erased(&exclusive).unwrap();
        consumer.vm.as_mut().unwrap().workspace_archive.as_mut().unwrap().s3_key = Some("exclusive".into());
        assert!(store.reference_backups(&consumer).is_err());
        assert!(store.preserve_backup_references(&consumer).is_err());
        let mut frozen_owner = spec.clone();
        frozen_owner.vm.as_mut().unwrap().workspace_archive = consumer.vm.as_ref().unwrap().workspace_archive.clone();
        store.preserve_backup_references(&frozen_owner).unwrap();
        assert!(store.reference_backups(&frozen_owner).is_err(), "inventory cannot grant a new read of erased bytes");
        consumer.vm.as_mut().unwrap().workspace_archive.as_mut().unwrap().s3_key = Some("ordinary-user-upload".into());
        store.reference_backups(&consumer).unwrap();
    }

    #[test]
    fn tombstones_survive_restart_without_extending_retention_or_crossing_company_scope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let store = Store::new(&path);
        let identity = CompanyIdentity { account_id: "account-a".into(), namespace: "room-a".into(), company: "company-a".into() };
        let first = store.begin(identity.clone(), "web".into(), 100).unwrap();
        let restarted = Store::new(&path);
        let replay = restarted.begin(identity.clone(), "worker".into(), 900).unwrap();
        assert_eq!(replay.purge_after, 100 + RETENTION_SECONDS);
        assert_eq!(first.deployment, replay.deployment);
        for other in [CompanyIdentity { account_id: "account-b".into(), ..identity.clone() },
            CompanyIdentity { namespace: "room-b".into(), ..identity.clone() },
            CompanyIdentity { company: "company-b".into(), ..identity.clone() }] {
            assert!(restarted.get(&other).unwrap().is_none());
        }
        assert_eq!(restarted.list().unwrap().len(), 1);
    }

    #[test]
    fn shared_tombstones_survive_coordinator_failure_and_refuse_database_fallback() {
        let Some(pg) = crate::fleet_pg::tests::test_store("company_tombstone", "us1") else { return; };
        let peer = crate::fleet_pg::tests::peer(&pg, "us4");
        let dir = tempfile::tempdir().unwrap();
        let first = Store::new(&dir.path().join("a.json")).with_shared(pg);
        let second = Store::new(&dir.path().join("b.json")).with_shared(peer);
        let spec = company_spec();
        let identity = Store::identity(&spec).unwrap();
        let reservation = first.reserve(&spec, "disk_backup", "us1", vec!["s3://bucket/a".into()]).unwrap().unwrap();
        let op = first.begin(identity.clone(), "web".into(), 101).unwrap();
        drop(first);
        assert!(second.reserve(&spec, "image", "us4", vec![]).is_err());
        second.finish(&reservation, &[]).unwrap();
        assert!(second.resources(&identity).unwrap()[&reservation.id].writer_finished);
        assert_eq!(second.begin(identity.clone(), "worker".into(), 999).unwrap().purge_after, op.purge_after);
        assert_eq!(second.list().unwrap().len(),1);
        let unavailable = crate::fleet_pg::PgStore::open_in("postgres://u@127.0.0.1:9/x", "us1",
            std::time::Duration::from_millis(100), "fleet").unwrap();
        let unavailable = Store::new(&dir.path().join("c.json")).with_shared(unavailable);
        assert!(unavailable.get(&identity).is_err());
        assert!(unavailable.begin(identity,"web".into(),1).is_err());
    }
}
