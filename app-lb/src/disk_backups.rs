//! Per-disk remote-copy authority. Tags and company-wide deletion are not authority.
//! A single CAS catalogue serializes restore references, upload intents and fences
//! across controllers. Unknown legacy copies remain blockers, never inferred owners.
use crate::{config::DeploymentSpec, disk_tombstone::Request,
    fleet_store::{Collection, Expect, FileCollection, FileOptions}, registry::Registry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const KIND: &str = "disk-backup-ownership";
// FileCollection revisions are process-local. Keep the read/change/write
// sequence exclusive even when callers construct separate collection handles.
static LOCAL_WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner { pub account_id: String, pub namespace: String, pub deployment: String, pub sandbox: String }
impl Owner {
    pub fn of(spec: &DeploymentSpec, sandbox: &str) -> Option<Self> {
        spec.account_id.as_ref().filter(|a| !a.is_empty()).map(|account_id| Self {
            account_id: account_id.clone(), namespace: spec.namespace.clone(),
            deployment: spec.id.clone(), sandbox: sandbox.into(),
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Copy {
    pub uri: String, pub host: String, pub endpoint: Option<String>,
    pub owner: Option<Owner>,
    pub writing: bool, pub erased_at: Option<u64>,
    #[serde(default)]
    pub verification_error: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Fence {
    pub request: Request, pub requested_at: u64, pub purge_after: u64,
    pub required_hosts: BTreeSet<String>, pub acknowledged_hosts: BTreeSet<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Disk {
    pub owner: Option<Owner>, pub unknown: bool, pub copies: BTreeMap<String, Copy>, pub fence: Option<Fence>,
    #[serde(default)]
    pub unattributed: BTreeSet<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Catalogue {
    disks: BTreeMap<String, Disk>,
    // Permanent historical references are deliberately conservative. Removing
    // a deployment does not prove its restore/recovery history was released.
    consumers: BTreeSet<String>,
    #[serde(default)]
    holds: BTreeMap<String, BTreeSet<String>>,
}
fn local(r: &Registry) -> FileCollection {
    FileCollection::new(r.state_dir().join(KIND), ".json", FileOptions { private: true, ..FileOptions::SYNCED })
}
fn read(r: &Registry) -> Result<(Catalogue, Expect), String> {
    let row = match &r.lifecycle_pg {
        Some(pg) => pg.get(KIND, "catalogue").map_err(|e| e.to_string())?,
        None => local(r).get("catalogue").map_err(|e| e.to_string())?,
    };
    match row {
        Some((bytes, revision)) => Ok((serde_json::from_slice(&bytes).map_err(|e| e.to_string())?, Expect::Revision(revision))),
        None => Ok((Catalogue::default(), Expect::Absent)),
    }
}
fn update(r: &Registry, change: impl Fn(&mut Catalogue) -> Result<(), String>) -> Result<Catalogue, String> {
    let _local = if r.lifecycle_pg.is_none() { Some(LOCAL_WRITER.lock().map_err(|_| "backup writer lock poisoned")?) } else { None };
    for _ in 0..32 {
        let (mut catalogue, expected) = read(r)?;
        let before = serde_json::to_vec(&catalogue).map_err(|e| e.to_string())?;
        change(&mut catalogue)?;
        let bytes = serde_json::to_vec(&catalogue).map_err(|e| e.to_string())?;
        if bytes == before { return Ok(catalogue); }
        let result = match &r.lifecycle_pg {
            Some(pg) => pg.put(KIND, "catalogue", &bytes, expected, None).map(|_| ()).map_err(|e| match e {
                crate::fleet_pg::PgFailure::Store(crate::fleet_store::StoreError::Conflict { .. }) => None,
                other => Some(other.to_string()),
            }),
            None => local(r).put("catalogue", &bytes, expected).map(|_| ()).map_err(|e| match e {
                crate::fleet_store::StoreError::Conflict { .. } => None, other => Some(other.to_string()),
            }),
        };
        match result { Ok(()) => return Ok(catalogue), Err(None) => continue, Err(Some(e)) => return Err(e) }
    }
    Err("backup catalogue is busy; retry unchanged operation".into())
}
// PostgreSQL's writer identity includes a PID; acknowledgements and backup
// ownership must use the durable fleet host registered in the hosts table.
fn host(r: &Registry) -> &str { r.fleet_host().unwrap_or_else(|| r.lifecycle_pg.as_ref().map(|pg| pg.host()).unwrap_or("local")) }
fn aliases(uri: &str, key: &str) -> bool {
    uri == key || uri.strip_prefix("s3://").and_then(|s| s.split_once('/')).is_some_and(|(_, k)| k == key)
}
fn referenced(c: &Catalogue, disk: &Disk) -> bool {
    disk.copies.keys().any(|uri| c.consumers.iter().any(|key| aliases(uri, key)))
}

fn held(c: &Catalogue, sandbox: &str) -> bool { c.holds.values().any(|ids| ids.contains(sandbox)) }

pub fn set_hold(r: &Registry, sandbox: &str, retain: bool) -> Result<(), String> {
    update(r, |c| {
        if retain && c.disks.get(sandbox).is_some_and(|d| d.fence.is_some()) {
            return Err("explicit disk backup tombstone cannot be reversed by retention policy".into());
        }
        let holds = c.holds.entry(host(r).into()).or_default();
        if retain { holds.insert(sandbox.into()); } else { holds.remove(sandbox); }
        Ok(())
    }).map(|_| ())
}

/// Must precede publishing/admitting any restore spec (including historical
/// prepared rollouts). The same CAS as begin prevents check/use races.
pub fn pin_restore(r: &Registry, spec: &DeploymentSpec) -> Result<(), String> {
    let Some(key) = spec.vm.as_ref().and_then(|v| v.workspace_archive.as_ref()).and_then(|a| a.key()) else { return Ok(()); };
    update(r, |c| {
        if c.disks.values().any(|d| d.fence.is_some() && d.copies.keys().any(|uri| aliases(uri, key))) {
            return Err("restore source is fenced by an explicit disk tombstone".into());
        }
        c.consumers.insert(key.into()); Ok(())
    }).map(|_| ())
}

/// URI is a new random per-attempt destination, never reused on retry.
pub fn reserve(r: &Registry, sandbox: &str, owner: Option<Owner>, uri: &str, endpoint: Option<String>) -> Result<(), String> {
    update(r, |c| {
        if c.disks.values().any(|d| d.copies.contains_key(uri)) { return Err("backup destination already reserved".into()); }
        let d = c.disks.entry(sandbox.into()).or_default();
        if d.fence.is_some() { return Err("disk backups are tombstoned".into()); }
        if d.owner.is_some() && d.owner != owner { d.unknown = true; }
        if d.owner.is_none() { d.owner = owner.clone(); }
        d.unknown |= owner.is_none();
        d.copies.insert(uri.into(), Copy { uri: uri.into(), host: host(r).into(), endpoint: endpoint.clone(),
            owner: owner.clone(), writing: true, erased_at: None, verification_error: None });
        Ok(())
    }).map(|_| ())
}
/// Idempotent because a URI identifies one writer and is never reused.
pub fn finish(r: &Registry, sandbox: &str, uri: &str) -> Result<(), String> {
    update(r, |c| {
        let copy = c.disks.get_mut(sandbox).and_then(|d| d.copies.get_mut(uri)).ok_or("backup intent missing")?;
        if copy.host != host(r) { return Err("backup writer host changed".into()); }
        copy.writing = false; Ok(())
    }).map(|_| ())
}

/// Import inventory, not authority. A historical URI with no write-ahead owner
/// is unknown even if today's deployment happens to use the same sandbox ID.
pub fn observe_inventory(r: &Registry, objects: &[(String, String)], retained: &BTreeSet<String>) -> Result<(), String> {
    let specs = r.backup_consumer_specs().map_err(|e| e.to_string())?;
    update(r, |c| {
        c.holds.insert(host(r).into(), retained.clone());
        for spec in &specs {
            if let Some(key) = spec.vm.as_ref().and_then(|v| v.workspace_archive.as_ref()).and_then(|a| a.key()) {
                c.consumers.insert(key.into());
            }
        }
        for (sandbox, uri) in objects {
            let mut alias = false;
            for (id, d) in &mut c.disks {
                if id != sandbox && d.copies.contains_key(uri) { d.unknown = true; alias = true; }
            }
            let d = c.disks.entry(sandbox.clone()).or_default();
            if alias || !d.copies.contains_key(uri) { d.unknown = true; }
            if !d.copies.contains_key(uri) { d.unattributed.insert(uri.clone()); }
        }
        let blocked: BTreeSet<_> = c.disks.iter().filter(|(id, d)| held(c, id) || d.unknown || d.copies.values().any(|v| v.writing) || referenced(c, d))
            .map(|(id, _)| id.clone()).collect();
        for (id, d) in &mut c.disks {
            if let Some(f) = &mut d.fence {
                if blocked.contains(id) { f.acknowledged_hosts.remove(host(r)); }
                else if f.required_hosts.contains(host(r)) { f.acknowledged_hosts.insert(host(r).into()); }
            }
        }
        Ok(())
    }).map(|_| ())
}

pub async fn begin(r: &Registry, owner: Owner, request: &Request, now: u64) -> Result<(), String> {
    request.validate()?;
    let mut hosts: BTreeSet<String> = match &r.lifecycle_pg {
        Some(pg) => pg.hosts().await.map_err(|e| e.to_string())?.into_iter().map(|h| h.host).collect(),
        None => BTreeSet::new(),
    };
    hosts.insert(host(r).into());
    if request.target.sandbox_id != owner.sandbox || request.target.account_id != owner.account_id || request.target.namespace != owner.namespace {
        return Err("backup tombstone owner does not match disk request".into());
    }
    update(r, |c| {
        let d = c.disks.entry(owner.sandbox.clone()).or_default();
        if d.owner.as_ref().is_some_and(|old| old != &owner) { return Err("backup owner conflict".into()); }
        if let Some(f) = &d.fence {
            return if &f.request == request { Ok(()) } else { Err("backup operation changed".into()) };
        }
        d.owner = Some(owner.clone());
        let mut required_hosts = hosts.clone();
        required_hosts.extend(d.copies.values().map(|copy| copy.host.clone()));
        d.fence = Some(Fence { request: request.clone(), requested_at: now,
            purge_after: now.checked_add(if request.immediate {0}else{super::DEFAULT_TTL_SECS}).ok_or("backup retention overflow")?,
            required_hosts, acknowledged_hosts: BTreeSet::new() });
        Ok(())
    }).map(|_| ())
}

pub fn aggregate(r: &Registry, sandbox: &str, mut native: serde_json::Value) -> Result<serde_json::Value, String> {
    let (c, _) = read(r)?;
    let d = c.disks.get(sandbox).ok_or("backup tombstone inventory not admitted")?;
    let f = d.fence.as_ref().ok_or("backup exclusion not admitted")?;
    crate::disk_tombstone::validate_receipt(&native, &f.request)?;
    let acknowledged = !held(&c, sandbox) && !d.unknown && !referenced(&c, d) && d.copies.values().all(|v| !v.writing && v.verification_error.is_none())
        && f.required_hosts == f.acknowledged_hosts;
    let erased = acknowledged && d.copies.values().all(|v| v.erased_at.is_some());
    let state = if !acknowledged || native["state"] == "retaining" { "retaining" }
        else if erased && native["state"] == "erased" { "erased" } else { "tombstoned" };
    native["state"] = state.into();
    if state != "erased" { native["erased_at"] = serde_json::Value::Null; }
    native["backups"] = serde_json::json!({"request":f.request,"requested_at":f.requested_at,"purge_after":f.purge_after,
        "state":if !acknowledged {"retaining"} else if erased {"erased"} else {"tombstoned"},
        "unknown_ownership":d.unknown,"retained":held(&c,sandbox),"unattributed":d.unattributed,"restore_references":referenced(&c,d),
        "pending_hosts":f.required_hosts.difference(&f.acknowledged_hosts).collect::<Vec<_>>(),"copies":d.copies});
    Ok(native)
}

/// Hourly verification also checks that previously erased copies stay absent.
pub async fn sweep(r: &Registry, cfg: &super::DiskConfig, now: u64) -> Result<(), String> {
    sweep_inner(r, cfg, now, true).await
}

/// Promptly finish admitted deletions without rechecking every erased object
/// in S3 on every acknowledgement tick.
pub async fn sweep_pending(r: &Registry, cfg: &super::DiskConfig, now: u64) -> Result<(), String> {
    sweep_inner(r, cfg, now, false).await
}

async fn sweep_inner(r: &Registry, cfg: &super::DiskConfig, now: u64, verify_erased: bool) -> Result<(), String> {
    let (c, _) = read(r)?;
    for (sandbox, d) in &c.disks {
        let Some(f) = &d.fence else { continue; };
        if now < f.purge_after || f.required_hosts != f.acknowledged_hosts || held(&c, sandbox) || d.unknown || referenced(&c, d)
            || d.copies.values().any(|v| v.writing) { continue; }
        for copy in d.copies.values().filter(|v| v.host == host(r)) {
            if !verify_erased && copy.erased_at.is_some() && copy.verification_error.is_none() { continue; }
            if copy.endpoint != cfg.endpoint { return Err("backup endpoint changed; refusing erasure".into()); }
            let result = if copy.erased_at.is_some() { crate::erasure::verify_object_absent(cfg, &copy.uri).await }
                else { crate::erasure::erase_object(cfg, &copy.uri).await };
            update(r, |current| {
                let d = current.disks.get_mut(sandbox).ok_or("backup disk disappeared")?;
                let v = d.copies.get_mut(&copy.uri).ok_or("backup copy disappeared")?;
                v.verification_error = result.as_ref().err().cloned();
                if result.is_ok() && v.erased_at.is_none() { v.erased_at = Some(now); }
                Ok(())
            })?;
            result?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn observe(r: &Registry, objects: &[(String, String)]) -> Result<(), String> {
        observe_inventory(r, objects, &BTreeSet::new())
    }
    fn spec() -> DeploymentSpec {
        serde_json::from_value(serde_json::json!({"id":"web","account_id":"account","namespace":"team",
            "routes":[],"vm":{"driver":"kvm","port":8080}})).unwrap()
    }
    fn request() -> Request {
        serde_json::from_value(serde_json::json!({"operation_id":"delete-1","target":{"host":"native",
            "sandbox_id":"sb-one","account_id":"account","namespace":"team","metadata_sha256":"a".repeat(64)}})).unwrap()
    }
    fn native() -> serde_json::Value {
        serde_json::json!({"state":"tombstoned","request":request(),"requested_at":10,"purge_after":604810,
            "erased_at":null,"parts":[{"root":"run","device":1,"inode":2}]})
    }
    #[tokio::test]
    async fn writer_and_historic_alias_block_completion_and_fences_survive_restart() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.json");
        let r = Registry::new(&path); r.load().unwrap();
        let uri = "s3://bucket/backup/one";
        reserve(&r,"sb-one",Owner::of(&spec(),"sb-one"),uri,None).unwrap();
        begin(&r,Owner::of(&spec(),"sb-one").unwrap(),&request(),10).await.unwrap();
        observe(&r,&[("sb-one".into(),uri.into())]).unwrap();
        assert_eq!(aggregate(&r,"sb-one",native()).unwrap()["state"],"retaining");
        finish(&r,"sb-one",uri).unwrap();
        finish(&r,"sb-one",uri).unwrap();
        observe(&r,&[("sb-one".into(),uri.into())]).unwrap();
        assert_eq!(aggregate(&r,"sb-one",native()).unwrap()["state"],"tombstoned");
        let restarted = Registry::new(&path); restarted.load().unwrap();
        assert!(reserve(&restarted,"sb-one",Owner::of(&spec(),"sb-one"),"s3://bucket/new",None).is_err());
        let mut changed = request(); changed.operation_id = "different".into();
        assert!(begin(&restarted,Owner::of(&spec(),"sb-one").unwrap(),&changed,20).await.is_err());
        observe(&restarted,&[("historic-other-disk".into(),uri.into())]).unwrap();
        assert_eq!(aggregate(&restarted,"sb-one",native()).unwrap()["state"],"retaining");
        assert!(read(&restarted).unwrap().0.disks["sb-one"].unknown);
    }
    #[tokio::test]
    async fn unknown_historical_copy_is_not_attributed_by_current_owner() {
        let root = tempfile::tempdir().unwrap(); let r = Registry::new(root.path().join("state.json")); r.load().unwrap();
        observe(&r,&[("sb-one".into(),"s3://bucket/legacy".into())]).unwrap();
        begin(&r,Owner::of(&spec(),"sb-one").unwrap(),&request(),10).await.unwrap();
        observe(&r,&[]).unwrap();
        assert_eq!(aggregate(&r,"sb-one",native()).unwrap()["state"],"retaining");
        assert_eq!(read(&r).unwrap().0.disks["sb-one"].fence.as_ref().unwrap().purge_after,604810);
    }
    #[tokio::test]
    async fn restore_reference_and_fence_use_the_same_catalogue() {
        let root = tempfile::tempdir().unwrap(); let r = Registry::new(root.path().join("state.json")); r.load().unwrap();
        let mut consumer = spec();
        consumer.vm.as_mut().unwrap().workspace_archive = Some(serde_json::from_value(serde_json::json!({"s3_key":"backup/one"})).unwrap());
        reserve(&r,"sb-one",Owner::of(&spec(),"sb-one"),"s3://bucket/backup/one",None).unwrap();
        finish(&r,"sb-one","s3://bucket/backup/one").unwrap();
        pin_restore(&r,&consumer).unwrap();
        begin(&r,Owner::of(&spec(),"sb-one").unwrap(),&request(),10).await.unwrap();
        assert!(pin_restore(&r,&consumer).is_err());
        observe(&r,&[]).unwrap();
        assert_eq!(aggregate(&r,"sb-one",native()).unwrap()["state"],"retaining");
    }
    #[tokio::test]
    async fn explicit_retention_does_not_depend_on_ordinary_ttl_and_failure_is_not_erased() {
        let root = tempfile::tempdir().unwrap(); let r = Registry::new(root.path().join("state.json")); r.load().unwrap();
        let mut cfg = super::super::DiskConfig {
            state_path: root.path().join("disks.json"), ttl_secs: 0, sweep_secs: 0,
            aws_bin: root.path().join("not-installed").to_string_lossy().into(), bucket: None,
            prefix: String::new(), endpoint: None, archive_on_expire: false,
            archive_timeout: std::time::Duration::from_secs(1), orphan_ttl_secs: 0,
        };
        reserve(&r,"sb-one",Owner::of(&spec(),"sb-one"),"s3://bucket/one",None).unwrap();
        finish(&r,"sb-one","s3://bucket/one").unwrap();
        begin(&r,Owner::of(&spec(),"sb-one").unwrap(),&request(),10).await.unwrap();
        observe(&r,&[]).unwrap();
        sweep(&r,&cfg,604809).await.unwrap();
        assert!(sweep(&r,&cfg,604810).await.is_err());
        assert_eq!(aggregate(&r,"sb-one",native()).unwrap()["state"],"retaining");
        let c = read(&r).unwrap().0;
        let copy = &c.disks["sb-one"].copies["s3://bucket/one"];
        assert!(copy.erased_at.is_none());
        assert!(copy.verification_error.is_some());
        // Storage recovers; retry verifies absence before reporting erasure.
        // A later reappearing object invalidates success, without deleting it.
        use std::os::unix::fs::PermissionsExt;
        let aws = root.path().join("aws");
        std::fs::write(&aws, r#"#!/bin/sh
case "$2" in
list-object-versions|list-multipart-uploads) echo '{"IsTruncated":false}' ;;
list-objects-v2)
  if [ -f "$(dirname "$0")/reappeared" ]; then
    echo '{"IsTruncated":false,"Contents":[{"Key":"one"}]}'
  else echo '{"IsTruncated":false,"Contents":[]}'; fi ;;
*) exit 1 ;;
esac
"#).unwrap();
        std::fs::set_permissions(&aws,std::fs::Permissions::from_mode(0o755)).unwrap();
        cfg.aws_bin=aws.to_string_lossy().into();
        let mut native_erased=native();
        native_erased["state"]="erased".into(); native_erased["erased_at"]=604810.into();
        sweep(&r,&cfg,604811).await.unwrap();
        assert_eq!(aggregate(&r,"sb-one",native_erased.clone()).unwrap()["state"],"erased");
        std::fs::write(root.path().join("reappeared"),b"unexpected replacement").unwrap();
        assert!(sweep(&r,&cfg,604812).await.is_err());
        assert_eq!(aggregate(&r,"sb-one",native_erased).unwrap()["state"],"retaining");
        assert!(root.path().join("reappeared").exists());
    }
    #[tokio::test]
    #[ignore = "requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    async fn shared_catalogue_waits_for_second_host_and_preserves_operation() {
        let pg = crate::fleet_pg::tests::test_store("disk_backups", "host-a/100").unwrap();
        let peer = crate::fleet_pg::tests::peer(&pg,"host-b/200");
        pg.heartbeat("host-a",None,"boot-a",None,None).await.unwrap();
        peer.heartbeat("host-b",None,"boot-b",None,None).await.unwrap();
        let root = tempfile::tempdir().unwrap();
        let registry = |name: &str, host: &str, pg| Registry::new(root.path().join(format!("{name}.json")))
            .with_fleet(std::sync::Arc::new(FileCollection::new(root.path().join(name),".json",FileOptions::SYNCED)),host)
            .with_company_deletion_store(pg);
        let a = registry("a","host-a",pg.clone());
        let b = registry("b","host-b",peer);
        a.load().unwrap(); b.load().unwrap();
        for (r,uri) in [(&a,"s3://bucket/a"),(&b,"s3://bucket/b")] {
            reserve(r,"sb-one",Owner::of(&spec(),"sb-one"),uri,None).unwrap(); finish(r,"sb-one",uri).unwrap();
        }
        begin(&a,Owner::of(&spec(),"sb-one").unwrap(),&request(),10).await.unwrap();
        observe(&a,&[]).unwrap();
        assert_eq!(aggregate(&a,"sb-one",native()).unwrap()["state"],"retaining");
        assert!(reserve(&b,"sb-one",Owner::of(&spec(),"sb-one"),"s3://bucket/new",None).is_err());
        observe(&b,&[]).unwrap();
        assert_eq!(aggregate(&a,"sb-one",native()).unwrap()["state"],"tombstoned");
        begin(&b,Owner::of(&spec(),"sb-one").unwrap(),&request(),20).await.unwrap();
        assert_eq!(read(&b).unwrap().0.disks["sb-one"].fence.as_ref().unwrap().purge_after,604810);
        let restarted = registry("restarted","host-a",crate::fleet_pg::tests::peer(&pg,"host-a/300"));
        restarted.load().unwrap();
        observe(&restarted,&[]).unwrap();
        assert_eq!(aggregate(&restarted,"sb-one",native()).unwrap()["state"],"tombstoned");
        assert!(aggregate(&restarted,"sb-one",native()).unwrap()["backups"]["pending_hosts"].as_array().unwrap().is_empty());
    }
}
