//! One deployment record, never its children. The journal excludes identity
//! reuse even after retained configuration has been erased.
use crate::{config::DeploymentSpec, deployment::DeploymentState,
    fleet_store::{Collection, Expect, FileCollection, FileOptions}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::{collections::{BTreeSet, HashSet}, sync::Arc};

pub(crate) const KIND: &str = "deployment-tombstones";
pub const RETENTION_SECONDS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation_id: String,
    pub expected_spec_sha256: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub immediate: bool,
}

impl Request {
    fn retention_seconds(&self) -> u64 {
        if self.immediate { 0 } else { RETENTION_SECONDS }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub deployment: String,
    pub account_id: String,
    pub namespace: String,
    pub request: Request,
    pub requested_at: u64,
    pub purge_after: u64,
    pub erased_at: Option<u64>,
    /// Never returned by the customer status endpoint.
    pub retained: Option<serde_json::Value>,
    #[serde(default)]
    pub required_hosts: BTreeSet<String>,
    #[serde(default)]
    pub detached_hosts: BTreeSet<String>,
    #[serde(default)]
    pub erased_hosts: BTreeSet<String>,
}

impl Record {
    /// Whether `host` has yet to detach, or to erase once retention is over.
    pub fn outstanding(&self, host: &str, now: u64) -> bool {
        self.erased_at.is_none() && self.required_hosts.contains(host)
            && (!self.detached_hosts.contains(host) || now >= self.purge_after && !self.erased_hosts.contains(host))
    }

    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({"deployment":self.deployment,"request":self.request,
            "state":if self.erased_at.is_some() {"erased"} else if self.required_hosts != self.detached_hosts {"retaining"} else {"tombstoned"},
            "requested_at":self.requested_at,"purge_after":self.purge_after,
            "pending_hosts":self.required_hosts.difference(&self.detached_hosts).collect::<Vec<_>>(),
            "erased_at":self.erased_at,"scope":"deployment registration only; child resources require their own tombstones"})
    }
}

#[derive(Debug)]
pub struct Store {
    records: FileCollection,
    shared: Option<Arc<crate::fleet_pg::PgStore>>,
    host: Option<String>,
    /// Keys of the records this process has read or written. Records are
    /// permanent, so this only grows and never says too much.
    seen: std::sync::RwLock<HashSet<String>>,
}

impl Store {
    pub fn new(state: &Path) -> Self {
        Self { records: FileCollection::new(state.with_extension("deployment-tombstones"), ".json",
            FileOptions { private:true, ..FileOptions::SYNCED }), shared:None, host:None, seen:Default::default() }
    }

    pub fn with_host(mut self, host: &str) -> Self { self.host=Some(host.into()); self }
    pub fn with_shared(mut self, pg: Arc<crate::fleet_pg::PgStore>) -> Self { self.shared=Some(pg); self }

    pub fn host(&self) -> &str { self.host.as_deref().unwrap_or_else(||self.shared.as_ref().map(|pg|pg.host()).unwrap_or("local")) }

    fn read(&self, id: &str) -> Result<Option<(Vec<u8>,u64)>,String> {
        let key=Self::key(id);
        let found=match &self.shared {
            Some(pg) => pg.get(KIND, &key).map_err(|e|e.to_string()),
            None => self.records.get(&key).map_err(|e|e.to_string()),
        };
        if let Ok(Some(_))=&found {self.note([key.as_str()]);}
        found
    }

    /// Remember that these keys have a record.
    pub(crate) fn note<'a>(&self, keys: impl IntoIterator<Item=&'a str>) {
        let new: Vec<&str>={
            let seen=self.seen.read().unwrap_or_else(|e|e.into_inner());
            keys.into_iter().filter(|k|!seen.contains(*k)).collect()
        };
        if new.is_empty() {return;}
        self.seen.write().unwrap_or_else(|e|e.into_inner()).extend(new.into_iter().map(String::from));
    }

    /// Whether requests for `id` should stop being routed, and lists should
    /// leave it out. Unlike
    /// [`excludes`](Self::excludes), which decides whether something may be
    /// changed, this runs on every request and for every deployment listed: it never asks the shared journal,
    /// so it costs no round trip and an unreachable database stops no traffic.
    /// It learns of another host's deletion from that host removing the
    /// deployment's record, and from the journal being read once per pass.
    pub fn withdrawn(&self, id: &str) -> bool {
        if self.shared.is_none() {return self.excludes(id);}
        let seen=self.seen.read().unwrap_or_else(|e|e.into_inner());
        !seen.is_empty() && seen.contains(&Self::key(id))
    }

    fn put(&self, record: &Record, expect: Expect) -> Result<(),String> {
        let bytes=serde_json::to_vec(record).map_err(|e|e.to_string())?;
        let key=Self::key(&record.deployment);
        match &self.shared {
            Some(pg) => pg.put(KIND,&key,&bytes,expect,None).map(|_|()).map_err(|e|e.to_string()),
            None => self.records.put(&key,&bytes,expect).map(|_|()).map_err(|e|e.to_string()),
        }?;
        self.note([key.as_str()]);
        Ok(())
    }

    pub fn all(&self) -> Result<Vec<Record>,String> {
        let bytes=match &self.shared {
            Some(pg) => pg.list(KIND).map_err(|e|e.to_string())?.into_iter().map(|(_,b,_)|b).collect(),
            None => self.records.list().map_err(|e|e.to_string())?.into_iter().map(|e|e.body).collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())?,
        };
        bytes.into_iter().map(|b|serde_json::from_slice(&b).map_err(|e|e.to_string())).collect()
    }

    pub(crate) fn key(id: &str) -> String { format!("{:x}", Sha256::digest(id.as_bytes())) }

    pub fn get(&self, id: &str) -> Result<Option<Record>, String> {
        self.read(id)?.map(|(bytes, _)| {
            let record: Record = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if record.deployment != id || record.account_id.is_empty() || record.namespace.is_empty()
                || record.requested_at.checked_add(record.request.retention_seconds()) != Some(record.purge_after)
                || record.erased_at.is_some() != record.retained.is_none() {
                return Err("deployment tombstone journal is invalid".into());
            }
            Ok(record)
        }).transpose()
    }

    pub fn excludes(&self, id: &str) -> bool { !matches!(self.get(id), Ok(None)) }

    /// Caller holds registry and lifecycle gates and has proved no owned
    /// runtime remains. Persist before unregistering; uncertain writes fence.
    pub fn begin(&self, spec: &DeploymentSpec, state: &DeploymentState, request: Request, now: u64, mut hosts: BTreeSet<String>)
        -> Result<Record, String> {
        if let Some(record) = self.get(&spec.id)? {
            return if record.request == request && Some(&record.account_id) == spec.account_id.as_ref()
                && record.namespace == spec.namespace { Ok(record) }
                else { Err("deployment tombstone identity or request changed".into()) };
        }
        if request.operation_id.is_empty() || request.operation_id.len() > 128
            || !request.operation_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || request.expected_spec_sha256 != crate::rollout::fingerprint(spec) {
            return Err("tombstone requires an operation ID and the current spec fingerprint".into());
        }
        hosts.insert(self.host().into());
        let purge_after=now.checked_add(request.retention_seconds()).ok_or("invalid retention deadline")?;
        let record = Record { deployment:spec.id.clone(), account_id:spec.account_id.clone()
            .filter(|s| !s.is_empty()).ok_or("deployment has no account owner")?,
            namespace:spec.namespace.clone(),request,requested_at:now,
            purge_after,
            erased_at:None,retained:Some(serde_json::json!({"spec":spec,"state":state})),
            required_hosts:hosts,detached_hosts:BTreeSet::new(),erased_hosts:BTreeSet::new() };
        self.put(&record,Expect::Absent)?;
        Ok(record)
    }

    pub fn acknowledge(&self, id: &str, erased: bool, now: u64) -> Result<(),String> {
        for _ in 0..16 {
            let (bytes,revision)=self.read(id)?.ok_or("deployment tombstone missing")?;
            let mut record:Record=serde_json::from_slice(&bytes).map_err(|e|e.to_string())?;
            if !record.required_hosts.contains(self.host()) {return Ok(());}
            record.detached_hosts.insert(self.host().into());
            if erased {
                if now < record.purge_after {return Err("retention has not elapsed".into());}
                record.erased_hosts.insert(self.host().into());
            }
            if record.erased_hosts == record.required_hosts {
                record.retained=None;record.erased_at=Some(now);
            }
            if self.put(&record,Expect::Revision(revision)).is_ok() {return Ok(());}
        }
        Err("deployment acknowledgement write unresolved; retry".into())
    }

    /// Retained contents disappear only after the owning registry has removed
    /// its live copy. The caller supplies that check under its mutation gate.
    pub fn sweep(&self, now: u64, mut detached: impl FnMut(&str) -> bool) -> Result<(), String> {
        for record in self.all()? {
            if record.erased_at.is_some() || now < record.purge_after || !detached(&record.deployment) { continue; }
            // Re-read through validation before dropping the only retained copy.
            self.get(&record.deployment)?.ok_or("deployment tombstone disappeared")?;
            self.acknowledge(&record.deployment,true,now)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immediate_deletion_still_waits_for_detachment() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.json");
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"app","account_id":"account","namespace":"team","routes":[],
            "vm":{"driver":"kvm","port":8080}})).unwrap();
        let request = Request {operation_id:"delete-now".into(),expected_spec_sha256:crate::rollout::fingerprint(&spec),immediate:true};
        let store = Store::new(&path);
        let record = store.begin(&spec,&DeploymentState::default(),request.clone(),42,BTreeSet::new()).unwrap();
        assert_eq!(record.purge_after,42);
        let mut changed = request.clone(); changed.immediate=false;
        assert!(store.begin(&spec,&DeploymentState::default(),changed,42,BTreeSet::new()).is_err());
        store.sweep(42, |_| false).unwrap();
        assert!(store.get("app").unwrap().unwrap().retained.is_some());
        store.sweep(42, |_| true).unwrap();
        let restarted = Store::new(&path);
        assert_eq!(restarted.get("app").unwrap().unwrap().status()["state"],"erased");
        assert!(restarted.excludes("app"));
        assert!(!restarted.excludes("other"));
    }

    #[test]
    fn retained_configuration_expires_without_reopening_identity() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.json");
        let spec: DeploymentSpec = serde_json::from_value(serde_json::json!({
            "id":"app","account_id":"account","namespace":"team","routes":[],
            "vm":{"driver":"kvm","port":8080}})).unwrap();
        let request = Request {operation_id:"delete-1".into(),expected_spec_sha256:crate::rollout::fingerprint(&spec),immediate:false};
        let store = Store::new(&path);
        let record = store.begin(&spec, &DeploymentState::default(), request.clone(), 42, BTreeSet::new()).unwrap();
        assert!(record.status().get("retained").is_none());
        let restarted = Store::new(&path);
        assert_eq!(restarted.begin(&spec,&DeploymentState::default(),request,100,BTreeSet::new()).unwrap().purge_after,record.purge_after);
        restarted.sweep(record.purge_after - 1, |_| true).unwrap();
        assert!(restarted.get("app").unwrap().unwrap().retained.is_some());
        restarted.sweep(record.purge_after, |_| false).unwrap();
        assert!(restarted.get("app").unwrap().unwrap().retained.is_some());
        restarted.sweep(record.purge_after, |_| true).unwrap();
        assert!(restarted.get("app").unwrap().unwrap().retained.is_none());
        assert!(restarted.excludes("app"));
        assert!(!restarted.excludes("other"));
    }

    #[test]
    #[ignore="requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    fn shared_deployment_receipt_waits_for_offline_controller_and_retention() {
        let pg=crate::fleet_pg::tests::test_store("deployment_tombstone","host-a/100").unwrap();
        let peer=crate::fleet_pg::tests::peer(&pg,"host-b/200");
        let root=tempfile::tempdir().unwrap();
        let registry=|name:&str,host:&str,pg|crate::registry::Registry::new(root.path().join(name).with_extension("json"))
            .with_fleet(Arc::new(FileCollection::new(root.path().join(name),".json",FileOptions::SYNCED)),host)
            .with_company_deletion_store(pg);
        let a=registry("a","host-a",pg.clone()).deployment_tombstones;
        let b=registry("b","host-b",peer).deployment_tombstones;
        let spec:DeploymentSpec=serde_json::from_value(serde_json::json!({
            "id":"web","account_id":"account","namespace":"team","routes":[],
            "vm":{"driver":"kvm","port":8080}})).unwrap();
        let request=Request{operation_id:"delete-one".into(),expected_spec_sha256:crate::rollout::fingerprint(&spec),immediate:false};
        let record=a.begin(&spec,&DeploymentState::default(),request.clone(),20,
            BTreeSet::from(["host-a".into(),"host-b".into()])).unwrap();
        assert!(b.excludes("web"));
        let a=registry("restarted","host-a",crate::fleet_pg::tests::peer(&pg,"host-a/300")).deployment_tombstones;
        a.acknowledge("web",false,21).unwrap();
        assert_eq!(a.get("web").unwrap().unwrap().status()["state"],"retaining");
        b.begin(&spec,&DeploymentState::default(),request,30,BTreeSet::new()).unwrap();
        b.acknowledge("web",false,30).unwrap();
        assert_eq!(a.get("web").unwrap().unwrap().status()["state"],"tombstoned");
        assert!(a.acknowledge("web",true,record.purge_after-1).is_err());
        a.acknowledge("web",true,record.purge_after).unwrap();
        assert!(b.get("web").unwrap().unwrap().retained.is_some());
        b.acknowledge("web",true,record.purge_after+1).unwrap();
        assert_eq!(a.get("web").unwrap().unwrap().status()["state"],"erased");
        assert!(a.get("web").unwrap().unwrap().retained.is_none());
        assert!(b.excludes("web"));
    }

    fn vm_spec(id: &str) -> DeploymentSpec {
        serde_json::from_value(serde_json::json!({"id":id,"account_id":"account","namespace":"team","routes":[],
            "vm":{"driver":"firecracker","port":8080},"scaling":{"min_replicas":1,"max_replicas":1}})).unwrap()
    }

    /// `count` settled deployments, each with a running VM and a past rollout,
    /// and what one pass of each controller asks of the shared database.
    async fn shared_reads_of_a_pass(count: usize) -> (usize, usize) {
        use axum::{Json, Router, routing::get};
        let pg = crate::fleet_pg::tests::test_store("pass_reads", "host-a").unwrap();
        let vms: Vec<_> = (0..count).map(|n| serde_json::json!({
            "id":format!("sb-{n}"),"name":format!("applb-web-{n}-000000000001"),"status":"running","image":"img",
            "guest_ip":"127.0.0.1","uptime_secs":0,"is_deployed":true,"status_changed_at":"","urls":[]})).collect();
        let app = Router::new().route("/deployed-sandboxes", get(move || async move { Json(vms) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let daemon = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (scaler, registry) = crate::autoscale::tests::autoscaler_on(&url, vm_spec("web-0"),
            |r| r.with_company_deletion_store(pg.clone()));
        for n in 0..count {
            let d = registry.upsert(vm_spec(&format!("web-{n}")));
            let (vm, name) = (format!("sb-{n}"), format!("applb-web-{n}-000000000001"));
            registry.generated_tags.begin_allocation(&d.spec, &name).unwrap();
            registry.generated_tags.settle_allocation(&d.spec, &name, &vm).unwrap();
            let backend = crate::deployment::VmBackend::new(vm.clone(), "127.0.0.1:8080".parse().unwrap());
            backend.set_namespace_verified("team".into());
            d.set_backends(vec![Arc::new(backend)]);
            d.mutate_state(|s| {
                s.suspended.push(format!("sb-suspended-{n}"));
                s.rollouts.push(crate::rollout::tests::finished(&d.spec, &name, &vm));
            });
        }
        let calls = || pg.calls.load(std::sync::atomic::Ordering::Relaxed);
        let before = calls();
        scaler.reconcile().await;
        let reconcile = calls() - before;
        assert!(registry.deployments().values().all(|d| d.backends().len() == 1), "the pass kept every VM");
        let rollouts = crate::rollout::tests::idle(registry.clone());
        let before = calls();
        rollouts.tick().await;
        let tick = calls() - before;
        daemon.abort();
        (reconcile, tick)
    }

    #[tokio::test(flavor="multi_thread")]
    #[ignore="requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    async fn a_pass_reads_the_shared_journals_once_however_many_deployments_there_are() {
        assert_eq!(shared_reads_of_a_pass(2).await, (2, 1));
        assert_eq!(shared_reads_of_a_pass(9).await, (2, 1));
    }

    #[test]
    #[ignore="requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    fn one_read_answers_as_the_separate_reads_do() {
        let pg = crate::fleet_pg::tests::test_store("deletions", "host-a").unwrap();
        let root = tempfile::tempdir().unwrap();
        let registry = crate::registry::Registry::new(root.path().join("state.json")).with_company_deletion_store(pg.clone());
        let peer = Store::new(&root.path().join("peer.json")).with_shared(crate::fleet_pg::tests::peer(&pg, "host-b"));
        for id in ["live", "deleted", "retired", "bad-workspace", "local-workspace"] { registry.upsert(vm_spec(id)); }
        let check = |deployments: &[(&str, bool)], disks: &[(&str, bool)]| {
            let known = registry.deletions();
            for (id, frozen) in deployments {
                assert_eq!(registry.frozen_in(&known, id), *frozen, "{id}");
                assert_eq!(registry.retirement_frozen(id), *frozen, "{id}");
            }
            for (id, excluded) in disks {
                assert_eq!(registry.disk_excluded_in(&known, id), *excluded, "{id}");
                assert_eq!(crate::disk_tombstone::excluded(&registry, id), *excluded, "{id}");
            }
        };
        check(&[("live", false), ("deleted", false)], &[("sb-live", false), ("sb-deleted", false)]);

        // Another host's deletion, a workspace record that cannot be read, and
        // records that exist only on this host's disk.
        let spec = vm_spec("deleted");
        peer.begin(&spec, &DeploymentState::default(), Request { operation_id: "delete-one".into(),
            expected_spec_sha256: crate::rollout::fingerprint(&spec), immediate: true }, 1, BTreeSet::new()).unwrap();
        pg.put(crate::workspace::tombstone::KIND, "bad-workspace", b"{}", Expect::Absent, None).unwrap();
        pg.put(crate::disk_tombstone::KIND, "sb-deleted", b"{}", Expect::Absent, None).unwrap();
        for (dir, key) in [("workspace-tombstones", "local-workspace"), ("disk-tombstones", "sb-local")] {
            FileCollection::new(registry.state_dir().join(dir), ".json", FileOptions { private: true, ..FileOptions::SYNCED })
                .put(key, b"{}", Expect::Absent).unwrap();
        }
        registry.get("retired").unwrap().mutate_state(|s| s.company_deleted_at = Some(1));
        check(&[("live", false), ("deleted", true), ("retired", true), ("bad-workspace", true), ("local-workspace", true)],
            &[("sb-live", false), ("sb-deleted", true), ("sb-local", true), ("../bad", true)]);

        // No answer means anything may be deleted.
        assert!(registry.frozen_in(&crate::registry::Deletions::Unknown, "live"));
        assert!(registry.disk_excluded_in(&crate::registry::Deletions::Unknown, "sb-live"));
    }

    #[test]
    #[ignore="requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    fn routing_asks_the_database_nothing_and_still_stops_at_a_deletion() {
        let pg = crate::fleet_pg::tests::test_store("route", "host-a").unwrap();
        let root = tempfile::tempdir().unwrap();
        let registry = crate::registry::Registry::new(root.path().join("state.json")).with_company_deletion_store(pg.clone());
        let peer = Store::new(&root.path().join("peer.json")).with_shared(crate::fleet_pg::tests::peer(&pg, "host-b"));
        let spec = |id: &str| -> DeploymentSpec { serde_json::from_value(serde_json::json!({"id":id,"account_id":"account",
            "namespace":"team","routes":[{"host":format!("{id}.test")}],"upstreams":["127.0.0.1:9"]})).unwrap() };
        for id in ["here", "there", "live"] { registry.upsert(spec(id)); }
        registry.set_foreign_for_test(vec![spec("away")]);
        let routed = |id: &str| {
            let before = pg.calls.load(std::sync::atomic::Ordering::Relaxed);
            let host = format!("{id}.test");
            let found = registry.route(Some(&host), "/").is_some() || registry.route_foreign(Some(&host), "/").is_some();
            assert_eq!(pg.calls.load(std::sync::atomic::Ordering::Relaxed), before, "a request asked the database");
            found
        };
        let request = |id: &str| Request { operation_id: format!("delete-{id}"),
            expected_spec_sha256: crate::rollout::fingerprint(&spec(id)), immediate: true };
        for id in ["here", "there", "away", "live"] { assert!(routed(id), "{id}"); }

        // Deleted through this host: at once.
        registry.deployment_tombstones.begin(&spec("here"), &DeploymentState::default(), request("here"), 1, BTreeSet::new()).unwrap();
        assert!(!routed("here"));

        // Deleted through another: by this host's next pass at the latest.
        for id in ["there", "away"] {
            peer.begin(&spec(id), &DeploymentState::default(), request(id), 1, BTreeSet::new()).unwrap();
        }
        registry.deletions();
        assert!(!routed("there") && !routed("away") && routed("live"));
    }

    /// Changing anything needs the journal's answer. Serving does not.
    #[test]
    fn an_unreachable_database_stops_changes_but_not_traffic() {
        let root = tempfile::tempdir().unwrap();
        let pg = crate::fleet_pg::PgStore::open("postgres://nobody@127.0.0.1:1/none?sslmode=disable", "host-a",
            std::time::Duration::from_millis(300)).unwrap();
        let store = Store::new(&root.path().join("state.json")).with_shared(pg);
        assert!(store.excludes("web"));
        assert!(!store.withdrawn("web"));
        store.note([Store::key("web").as_str()]);
        assert!(store.withdrawn("web"));
    }
}
