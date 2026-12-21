//! Permanent erasure of recorded backup objects, only for explicit company deletion.
//! Ordinary disk cleanup, tag deletion and expiry must never call this path.

use crate::disks::DiskConfig;
use crate::fleet_store::{Document, Expect, FileDocument, FileOptions, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompanyIdentity {
    pub account_id: String,
    pub namespace: String,
    pub company: String,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct HostReceipt {
    /// False until this attempt receives a receipt. A saved older receipt is
    /// historical evidence, never confirmation that an unreachable host is empty.
    pub confirmed: bool,
    pub receipt: Option<Value>,
}

#[derive(Serialize, Deserialize)]
struct StoredOperation {
    version: u32,
    identity: CompanyIdentity,
    hosts: BTreeMap<String, HostReceipt>,
}

/// The coordinator's dispatch intent and last verified replies. The caller
/// holds DiskStore::coordination_gate; shards use a different gate, so peers
/// coordinating simultaneously cannot deadlock each other.
pub(crate) struct Journal {
    backend: JournalBackend,
    operation: StoredOperation,
}

enum JournalBackend {
    Local(FileDocument),
    Shared { pg: Arc<crate::fleet_pg::PgStore>, key: String },
}

impl Journal {
    pub fn inspect(cfg: &DiskConfig, identity: &CompanyIdentity,
        shared: Option<Arc<crate::fleet_pg::PgStore>>) -> Result<BTreeMap<String, HostReceipt>, String> {
        let key = format!("{:x}", Sha256::digest(serde_json::to_vec(identity).map_err(|e| e.to_string())?));
        let record = match shared {
            Some(pg) => pg.get("company-erasure", &key).map_err(|e| e.to_string())?,
            None => FileDocument::new(cfg.state_path.with_extension("erasures").join(format!("{key}.json")),
                FileOptions { private: true, ..FileOptions::SYNCED }).read().map_err(|e| e.to_string())?,
        };
        let Some((bytes, _)) = record else { return Ok(BTreeMap::new()); };
        let op: StoredOperation = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if op.version != 1 || op.identity != *identity { return Err("company erasure journal identity or version mismatch".into()); }
        Ok(op.hosts)
    }

    pub fn begin(cfg: &DiskConfig, identity: CompanyIdentity, hosts: Vec<String>,
        shared: Option<Arc<crate::fleet_pg::PgStore>>) -> Result<Self, String> {
        let key = format!("{:x}", Sha256::digest(serde_json::to_vec(&identity).map_err(|e| e.to_string())?));
        let local = FileDocument::new(cfg.state_path.with_extension("erasures").join(format!("{key}.json")),
            FileOptions { private: true, ..FileOptions::SYNCED });
        // Carry previously attempted hosts into shared coordination. A failed
        // database read/write must not silently fall back to a local journal.
        let legacy = match local.read().map_err(|e| e.to_string())? {
            Some((bytes, _)) => {
                let operation: StoredOperation = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if operation.version != 1 || operation.identity != identity {
                    return Err("company erasure journal identity or version mismatch".into());
                }
                operation.hosts
            }
            None => BTreeMap::new(),
        };
        let backend = match shared {
            Some(pg) => JournalBackend::Shared { pg, key },
            None => JournalBackend::Local(local),
        };
        let mut journal = Self { backend,
            operation: StoredOperation { version: 1, identity, hosts: BTreeMap::new() } };
        journal.update(|operation| {
            for (host, receipt) in &legacy {
                operation.hosts.entry(host.clone()).or_insert_with(|| HostReceipt {
                    confirmed: false, receipt: receipt.receipt.clone(),
                });
            }
            for host in &hosts { operation.hosts.entry(host.clone()).or_default(); }
            for receipt in operation.hosts.values_mut() { receipt.confirmed = false; }
        })?;
        Ok(journal)
    }

    pub fn hosts(&self) -> &BTreeMap<String, HostReceipt> { &self.operation.hosts }

    pub fn record(&mut self, host: &str, receipt: Value) -> Result<(), String> {
        self.update(|operation| {
            operation.hosts.insert(host.into(), HostReceipt { confirmed: true, receipt: Some(receipt.clone()) });
        })
    }

    fn update(&mut self, update: impl Fn(&mut StoredOperation)) -> Result<(), String> {
        for _ in 0..32 {
            let loaded = match &self.backend {
                JournalBackend::Local(document) => document.read().map_err(|e| e.to_string())?,
                JournalBackend::Shared { pg, key } => pg.get("company-erasure", key).map_err(|e| e.to_string())?,
            };
            let (mut operation, expect) = match loaded {
                Some((bytes, revision)) => (serde_json::from_slice::<StoredOperation>(&bytes)
                    .map_err(|e| e.to_string())?, Expect::Revision(revision)),
                None => (StoredOperation { version: 1, identity: self.operation.identity.clone(), hosts: BTreeMap::new() }, Expect::Absent),
            };
            if operation.version != 1 || operation.identity != self.operation.identity {
                return Err("company erasure journal identity or version mismatch".into());
            }
            update(&mut operation);
            let bytes = serde_json::to_vec(&operation).map_err(|e| e.to_string())?;
            let saved = match &self.backend {
                JournalBackend::Local(document) => document.write(&bytes, expect).map(|_| ()).map_err(|e| match e {
                    StoreError::Conflict { .. } => None,
                    other => Some(other.to_string()),
                }),
                JournalBackend::Shared { pg, key } => pg.put("company-erasure", key, &bytes, expect, None)
                    .map(|_| ()).map_err(|e| match e {
                        crate::fleet_pg::PgFailure::Store(StoreError::Conflict { .. }) => None,
                        other => Some(other.to_string()),
                    }),
            };
            match saved {
                Ok(()) => { self.operation = operation; return Ok(()); }
                Err(None) => continue,
                Err(Some(error)) => return Err(error),
            }
        }
        Err("company erasure journal changed repeatedly; retry without dropping previous targets".into())
    }
}

/// An exact object, not a bucket or a prefix. The caller establishes exclusive
/// ownership and holds off uploads for the whole operation.
pub async fn erase_object(cfg: &DiskConfig, uri: &str) -> Result<(), String> {
    let (bucket, key) = uri.strip_prefix("s3://").and_then(|s| s.split_once('/'))
        .filter(|(bucket, key)| !bucket.is_empty() && !key.is_empty())
        .ok_or("invalid recorded archive destination")?;
    // Abort incomplete uploads as well: otherwise a later CompleteMultipartUpload
    // could bring back an object after its versions had been removed.
    for upload in list(cfg, bucket, key, true).await? {
        aws(cfg, &["abort-multipart-upload", "--bucket", bucket, "--key", key,
            "--upload-id", &upload]).await?;
    }
    if !list(cfg, bucket, key, false).await?.is_empty() {
        // Hide the current object before removing older versions. Otherwise
        // deleting the latest version can temporarily expose an older copy.
        aws(cfg, &["delete-object", "--bucket", bucket, "--key", key]).await?;
    }
    for version in list(cfg, bucket, key, false).await? {
        aws(cfg, &["delete-object", "--bucket", bucket, "--key", key,
            "--version-id", &version]).await?;
    }
    verify_object_absent(cfg, uri).await
}

/// A retry of a recorded success must inspect, never delete a reappeared copy.
pub async fn verify_object_absent(cfg: &DiskConfig, uri: &str) -> Result<(), String> {
    let (bucket, key) = uri.strip_prefix("s3://").and_then(|s| s.split_once('/'))
        .filter(|(bucket, key)| !bucket.is_empty() && !key.is_empty())
        .ok_or("invalid recorded archive destination")?;
    if !list(cfg, bucket, key, false).await?.is_empty()
        || !list(cfg, bucket, key, true).await?.is_empty() {
        return Err("backup versions or uploads remain after erasure".into());
    }
    // Also check current objects. Some S3-compatible services do not implement
    // version listing fully; an empty version listing alone is insufficient.
    let mut token: Option<String> = None;
    let mut seen = HashSet::new();
    loop {
        let mut args = vec!["list-objects-v2", "--bucket", bucket, "--prefix", key, "--no-paginate"];
        if let Some(t) = &token { args.extend(["--continuation-token", t]); }
        let current = aws(cfg, &args).await?;
        for row in array(&current, "Contents")? {
            if row["Key"].as_str().ok_or("current backup inventory omitted key")? == key {
                return Err("current backup object remains after erasure".into());
            }
        }
        if !current["IsTruncated"].as_bool().ok_or("incomplete current backup inventory")? { break; }
        let next = current["NextContinuationToken"].as_str().filter(|s| !s.is_empty())
            .ok_or("current backup inventory omitted pagination token")?;
        if !seen.insert(next.to_string()) { return Err("current backup inventory pagination did not advance".into()); }
        token = Some(next.to_string());
    }
    Ok(())
}

fn array<'a>(value: &'a Value, field: &str) -> Result<&'a [Value], String> {
    match value.get(field) {
        None => Ok(&[]),
        Some(Value::Array(rows)) => Ok(rows),
        _ => Err(format!("invalid backup inventory field {field}")),
    }
}

async fn list(cfg: &DiskConfig, bucket: &str, key: &str, uploads: bool) -> Result<Vec<String>, String> {
    let (command, field, id, marker, next) = if uploads {
        ("list-multipart-uploads", "Uploads", "UploadId", "--upload-id-marker", "NextUploadIdMarker")
    } else {
        ("list-object-versions", "Versions", "VersionId", "--version-id-marker", "NextVersionIdMarker")
    };
    let mut cursor: Option<(String, String)> = None;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut markers = Vec::new();
    loop {
        let mut args = vec![command, "--bucket", bucket, "--prefix", key, "--no-paginate"];
        if let Some((k, v)) = &cursor {
            args.extend(["--key-marker", k, marker, v]);
        }
        let page = aws(cfg, &args).await?;
        let truncated = page["IsTruncated"].as_bool().ok_or("incomplete backup inventory response")?;
        for (rows, target) in [(array(&page, field)?, &mut out),
            (if uploads { &[][..] } else { array(&page, "DeleteMarkers")? }, &mut markers)] {
            for row in rows {
                let object_key = row["Key"].as_str().ok_or("backup inventory omitted object key")?;
                let object_id = row[id].as_str().filter(|s| !s.is_empty()).ok_or("backup inventory omitted version/upload id")?;
                // Prefix listings also include neighbouring keys: never erase those.
                if object_key == key { target.push(object_id.to_string()); }
            }
        }
        if !truncated { out.extend(markers); return Ok(out); }
        let k = page["NextKeyMarker"].as_str().filter(|s| !s.is_empty()).ok_or("backup pagination omitted key marker")?;
        let v = page[next].as_str().filter(|s| !s.is_empty()).ok_or("backup pagination omitted version/upload marker")?;
        if !seen.insert((k.to_string(), v.to_string())) {
            return Err("backup inventory pagination did not advance".into());
        }
        cursor = Some((k.to_string(), v.to_string()));
    }
}

async fn aws(cfg: &DiskConfig, args: &[&str]) -> Result<Value, String> {
    let mut command = tokio::process::Command::new(&cfg.aws_bin);
    command.arg("s3api").args(args).args(["--output", "json", "--no-cli-pager"])
        .env("AWS_PAGER", "").kill_on_drop(true);
    if let Some(endpoint) = &cfg.endpoint { command.args(["--endpoint-url", endpoint]); }
    let output = tokio::time::timeout(cfg.archive_timeout, command.output()).await
        .map_err(|_| "backup erasure request timed out")?
        .map_err(|_| "could not start backup erasure client")?;
    if !output.status.success() {
        // Do not expose bucket locations or credential-related stderr to tenants.
        return Err("backup erasure request failed; access, retention lock or service failure requires operator review".into());
    }
    if output.stdout.iter().all(u8::is_ascii_whitespace) { return Ok(Value::Null); }
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid backup service response".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, time::Duration};

    #[test]
    fn journal_retains_missing_hosts_and_receipts_without_confirming_them_on_retry() {
        let root = tempfile::tempdir().unwrap();
        let cfg = DiskConfig {
            state_path:root.path().join("disks.json"), ttl_secs:0, sweep_secs:0,
            aws_bin:"unused".into(), bucket:None, prefix:String::new(), endpoint:None,
            archive_on_expire:false, archive_timeout:Duration::from_secs(1), orphan_ttl_secs:0,
        };
        let identity = CompanyIdentity { account_id:"a".into(), namespace:"team".into(), company:"alpha".into() };
        let receipt = serde_json::json!({"resources":[{"sandbox_id":"sb-a","status":"erased"}]});
        {
            let mut journal = Journal::begin(&cfg,identity.clone(),vec!["us1".into(),"us4".into()],None).unwrap();
            journal.record("us4",receipt.clone()).unwrap();
            assert!(journal.hosts()["us4"].confirmed);
        }
        let restarted = Journal::begin(&cfg,identity.clone(),vec!["us1".into()],None).unwrap();
        assert_eq!(restarted.hosts().keys().cloned().collect::<Vec<_>>(),vec!["us1","us4"]);
        assert!(!restarted.hosts()["us4"].confirmed);
        assert_eq!(restarted.hosts()["us4"].receipt,Some(receipt));
        let mut other = identity.clone(); other.account_id = "b".into();
        assert!(Journal::begin(&cfg,other,vec![],None).unwrap().hosts().is_empty());
        let mut other = identity.clone(); other.namespace = "other".into();
        assert!(Journal::begin(&cfg,other,vec![],None).unwrap().hosts().is_empty());
        let mut other = identity.clone(); other.company = "beta".into();
        assert!(Journal::begin(&cfg,other,vec![],None).unwrap().hosts().is_empty());
        let mut broken = cfg.clone(); broken.state_path = root.path().join("blocked.json");
        std::fs::write(broken.state_path.with_extension("erasures"),b"not a directory").unwrap();
        assert!(Journal::begin(&broken,identity,vec!["us4".into()],None).is_err());
    }

    #[test]
    fn shared_journal_preserves_receipts_across_coordinator_failover_and_concurrent_writes() {
        let Some(pg) = crate::fleet_pg::tests::test_store("erasure_journal", "us1") else {
            eprintln!("skipped: APP_LB_FLEET_TEST_DATABASE_URL is not set");
            return;
        };
        let peer = crate::fleet_pg::tests::peer(&pg, "us4");
        let root = tempfile::tempdir().unwrap();
        let cfg = DiskConfig {
            state_path:root.path().join("us1/disks.json"), ttl_secs:0, sweep_secs:0,
            aws_bin:"unused".into(), bucket:None, prefix:String::new(), endpoint:None,
            archive_on_expire:false, archive_timeout:Duration::from_secs(1), orphan_ttl_secs:0,
        };
        let mut other_cfg = cfg.clone(); other_cfg.state_path = root.path().join("us4/disks.json");
        let identity = CompanyIdentity { account_id:"a".into(), namespace:"team".into(), company:"alpha".into() };
        let receipt = serde_json::json!({"resources":[{"sandbox_id":"sb-old","status":"erased"}]});
        let mut local = Journal::begin(&cfg, identity.clone(), vec!["retired-host".into()], None).unwrap();
        local.record("retired-host", receipt.clone()).unwrap();
        let mut first = Journal::begin(&cfg, identity.clone(), vec!["us1".into()], Some(pg.clone())).unwrap();
        let mut second = Journal::begin(&other_cfg, identity.clone(), vec!["us4".into()], Some(peer)).unwrap();
        assert_eq!(second.hosts()["retired-host"].receipt, Some(receipt.clone()));
        assert!(!second.hosts()["retired-host"].confirmed);
        // Each coordinator started from a different snapshot. Neither may
        // overwrite the other coordinator's targets or completed receipts.
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| { barrier.wait(); first.record("us1", serde_json::json!({"source":"us1"})).unwrap(); });
            scope.spawn(|| { barrier.wait(); second.record("us4", serde_json::json!({"source":"us4"})).unwrap(); });
        });
        let recovered = Journal::begin(&other_cfg, identity.clone(), vec![], Some(pg.clone())).unwrap();
        assert_eq!(recovered.hosts().keys().cloned().collect::<Vec<_>>(), vec!["retired-host", "us1", "us4"]);
        assert_eq!(recovered.hosts()["retired-host"].receipt, Some(receipt));
        assert_eq!(recovered.hosts()["us1"].receipt.as_ref().unwrap()["source"], "us1");
        assert_eq!(recovered.hosts()["us4"].receipt.as_ref().unwrap()["source"], "us4");
        assert!(recovered.hosts().values().all(|receipt| !receipt.confirmed));
        let mut unrelated = identity.clone(); unrelated.account_id = "b".into();
        assert!(Journal::begin(&other_cfg, unrelated, vec![], Some(pg)).unwrap().hosts().is_empty());

        let unavailable = crate::fleet_pg::PgStore::open_in("postgres://u@127.0.0.1:9/x", "us4", Duration::from_millis(100), "fleet").unwrap();
        assert!(Journal::begin(&cfg, identity.clone(), vec!["new-host".into()], Some(unavailable)).is_err());
        // Unavailability cannot turn a shared operation back into a local one.
        let unchanged = Journal::begin(&cfg, identity, vec![], None).unwrap();
        assert_eq!(unchanged.hosts().keys().cloned().collect::<Vec<_>>(), vec!["retired-host"]);
    }

    #[tokio::test]
    async fn erasure_removes_all_versions_and_uploads_but_not_neighbouring_objects() {
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("aws");
        std::fs::write(&script, r#"#!/usr/bin/env python3
import json, pathlib, sys
p = pathlib.Path(__file__).with_name('state.json')
s = json.loads(p.read_text())
a = sys.argv[1:]
op = a[1]
def arg(name):
    return a[a.index(name)+1] if name in a else None
key = 'owned.tar.gz'
if s.get('deny') and op == 'delete-object': sys.exit(1)
if s.get('malformed') and op == 'list-object-versions':
    print('{}'); sys.exit(0)
out = {'IsTruncated': False}
if op == 'list-multipart-uploads':
    out['Uploads'] = [{'Key':k,'UploadId':v} for k,v in s['uploads']]
elif op == 'abort-multipart-upload':
    s['uploads'] = [r for r in s['uploads'] if r != [arg('--key'), arg('--upload-id')]]
elif op == 'list-object-versions':
    rows = s['versions']
    if len(rows) > 1 and not arg('--version-id-marker'):
        rows = rows[:1]
        out.update(IsTruncated=True, NextKeyMarker=rows[0][0], NextVersionIdMarker=rows[0][1])
    elif arg('--version-id-marker'):
        rows = rows[1:]
    out['Versions'] = [{'Key':k,'VersionId':v} for k,v in rows if v != 'marker']
    out['DeleteMarkers'] = [{'Key':k,'VersionId':v} for k,v in rows if v == 'marker']
elif op == 'delete-object':
    if not arg('--version-id'):
        if [arg('--key'),'marker'] not in s['versions']: s['versions'].append([arg('--key'),'marker'])
    elif not s.get('stuck'):
        s['versions'] = [r for r in s['versions'] if r != [arg('--key'), arg('--version-id')]]
elif op == 'list-objects-v2':
    out['Contents'] = [{'Key':key}] if s.get('current_remains') else []
else: sys.exit(2)
p.write_text(json.dumps(s))
print(json.dumps(out))
"#).unwrap();
        std::fs::set_permissions(&script,std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = DiskConfig {
            state_path:root.path().join("disks.json"),ttl_secs:0,sweep_secs:0,
            aws_bin:script.to_str().unwrap().into(),bucket:Some("test".into()),prefix:"".into(),
            endpoint:None,archive_on_expire:false,archive_timeout:Duration::from_secs(10),orphan_ttl_secs:0,
        };
        let path = root.path().join("state.json");
        let initial = serde_json::json!({
            "versions":[["owned.tar.gz","v1"],["owned.tar.gz","null"],["owned.tar.gz","marker"],["owned.tar.gz.other","foreign"]],
            "uploads":[["owned.tar.gz","pending"],["owned.tar.gz.other","foreign-upload"]]
        });
        std::fs::write(&path,initial.to_string()).unwrap();
        erase_object(&cfg,"s3://test/owned.tar.gz").await.unwrap();
        let after:Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(after["versions"],serde_json::json!([["owned.tar.gz.other","foreign"]]));
        assert_eq!(after["uploads"],serde_json::json!([["owned.tar.gz.other","foreign-upload"]]));
        // A retry verifies absence; it must not erase a neighbouring prefix.
        erase_object(&cfg,"s3://test/owned.tar.gz").await.unwrap();
        for mode in ["deny","stuck","malformed","current_remains"] {
            let mut state = initial.clone(); state[mode] = Value::Bool(true);
            std::fs::write(&path,state.to_string()).unwrap();
            assert!(erase_object(&cfg,"s3://test/owned.tar.gz").await.is_err(),"{mode}");
        }
        // Exercise the company cleanup path with the same versioned storage,
        // including sticky sharing and a saved receipt after a process restart.
        for historical in [false, true] {
        let registry_path = root.path().join(format!("registry-{historical}.json"));
        let mut cfg = cfg.clone();
        cfg.state_path = root.path().join(format!("disks-{historical}.json"));
        let registry = Arc::new(crate::registry::Registry::new(&registry_path));
        let spec: crate::config::DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"web","namespace":"n","account_id":"a","routes":[],
            "vm":{"driver":"firecracker","port":8080,"company_policy":{"company":"alpha","role":"web","ingress":[]}}
        })).unwrap();
        let identity = crate::company_deletion::Store::identity(&spec).unwrap();
        let owner = &registry.company_deletions;
        let mut consumer = spec.clone(); consumer.id = "consumer".into();
        consumer.vm.as_mut().unwrap().company_policy.as_mut().unwrap().company = "beta".into();
        consumer.vm.as_mut().unwrap().workspace_archive = Some(crate::config::WorkspaceArchive {
            archive_id:None,s3_key:Some("owned.tar.gz.other".into()),size_bytes:None,
        });
        if historical {
            let deployment = registry.upsert(consumer.clone());
            registry.archive_and_remove(&deployment).unwrap();
        }
        for uri in ["s3://test/owned.tar.gz", "s3://test/owned.tar.gz.other"] {
            let reservation = owner.reserve(&spec,"disk_backup","local",vec![uri.into()]).unwrap().unwrap();
            owner.finish(&reservation,&[]).unwrap();
        }
        // An older binary admitted this consumer without a sharing record.
        // Inventory must preserve it even when discovered after tombstoning.
        if !historical { registry.upsert(consumer); }
        assert!(owner.resources(&identity).unwrap().values().all(|resource| resource.shared_with.is_empty()));
        owner.begin(identity.clone(),spec.id.clone(),0).unwrap();
        let vms = crate::vm::VmManager::new(Some("http://127.0.0.1:1".into()),None,
            crate::mounts::MountStore::new(root.path().join("mounts"),0)).unwrap();
        let disks = crate::disks::DiskStore::new(cfg.clone(),vms.clone(),registry);
        std::fs::write(&path,initial.to_string()).unwrap();
        assert!(disks.erase_company_backups(&identity,false).await.iter().all(|row| row["status"] == "blocked"));
        assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap(),initial);
        let receipts = disks.erase_company_backups(&identity,true).await;
        assert_eq!(receipts.iter().filter(|row| row["status"] == "erased").count(),1);
        assert_eq!(receipts.iter().filter(|row| row["status"] == "blocked").count(),1);
        let after: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(after["versions"],serde_json::json!([["owned.tar.gz.other","foreign"]]));
        assert_eq!(after["uploads"],serde_json::json!([["owned.tar.gz.other","foreign-upload"]]));
        drop(disks);
        let disks = crate::disks::DiskStore::new(cfg,vms,Arc::new(crate::registry::Registry::new(&registry_path)));
        assert_eq!(disks.erase_company_backups(&identity,true).await.iter().filter(|row| row["status"] == "erased").count(),1);
        std::fs::write(&path,initial.to_string()).unwrap();
        assert!(disks.erase_company_backups(&identity,true).await.iter().all(|row| row["status"] == "blocked"));
        assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap(),initial,
            "a saved erasure receipt must not authorize deleting reappeared data");
        }
    }
}
