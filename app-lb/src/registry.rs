//! The shared registry: the one piece of state the proxy, autoscaler, and admin
//! API all touch.
//!
//! Pingora fixes its service set at startup (`Server::run_forever(self)`
//! consumes the server), so "dynamic deployment registration" cannot mean adding
//! services at runtime. Instead every deployment lives in this registry behind
//! `ArcSwap`, and a single proxy service routes across whatever is currently in
//! it. Readers are lock-free; writers copy-on-write.

use crate::config::DeploymentSpec;
use crate::deployment::{Deployment, DeploymentState};
use crate::fleet_split::{fleet_half, merge_halves};
use crate::fleet_store::{Collection, Expect, FileCollection, FileOptions};
use arc_swap::ArcSwap;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteHandoffRecord {
    pub operation_id: String,
    pub predecessor_fingerprint: String,
    pub staged_fingerprint: String,
    pub staged_spec: DeploymentSpec,
    pub phase: RouteHandoffPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_version: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteHandoffPhase { Preparing, Prepared, Committed }

#[derive(Debug)]
pub enum HandoffError { NotFound, Conflict(String), Io(std::io::Error) }

/// Route rules pre-sorted most-specific-first, so the first match wins.
///
/// Split in two rather than held as one sorted list, because a fleet of agent
/// sandboxes is thousands of deployments each contributing one exact-host rule,
/// and a linear scan of that per request is the whole routing cost. The split is
/// sound because [`RouteRule::specificity`] tiers do not overlap: any rule with
/// a `host` scores at least `1_000_000`, and any rule without one scores at most
/// `100_000` plus the length of a hostname and a path. So if *any* exact-host
/// rule matches, it outranks everything in `rest` outright, and the two can be
/// consulted in order instead of merged.
///
/// [`RouteRule::specificity`]: crate::config::RouteRule::specificity
#[derive(Debug, Default)]
pub struct RouteTable {
    /// Rules that name an exact `host`, bucketed by that host (lowercased) so
    /// the common case is one hash lookup. Each bucket is sorted the same way
    /// the flat list was, so a `host`+`/api` rule still beats a bare `host` one.
    ///
    /// Buckets are `Arc`d so a copy-on-write update can share every bucket it
    /// does not touch. Registering one deployment then costs a table allocation
    /// and a refcount bump per bucket, instead of deep-copying and re-sorting
    /// every rule in the fleet.
    exact: HashMap<Arc<str>, Arc<Vec<RouteEntry>>>,
    /// Everything else — `host_suffix` and path-only rules — still scanned
    /// linearly. It stays short: these are the platform-level catch-alls, not
    /// the per-deployment routes. `Arc`d for the same reason, so a deployment
    /// with only exact hosts (which is every sandbox) never copies it at all.
    rest: Arc<Vec<RouteEntry>>,
}

/// One rule and the id of the deployment that declared it. The id is shared
/// rather than copied per rule — a fleet has one per deployment, and they are
/// cloned on every index update that touches the bucket.
type RouteEntry = (crate::config::RouteRule, Arc<str>);

/// Most specific first: a host+path rule must beat a bare path rule, and
/// `/api/v2` must beat `/api`. Ties broken by id for determinism.
fn by_specificity(
    (a, ai): &RouteEntry,
    (b, bi): &RouteEntry,
) -> std::cmp::Ordering {
    b.specificity()
        .cmp(&a.specificity())
        .then_with(|| ai.cmp(bi))
}

/// The bucket key for a rule's host: lowercased, since matching is
/// case-insensitive.
fn host_key(rule: &crate::config::RouteRule) -> Option<String> {
    rule.host.as_ref().map(|h| h.to_ascii_lowercase())
}

impl RouteTable {
    /// Build the whole index from scratch.
    ///
    /// Nothing in the running LB calls this any more — every write goes through
    /// [`updated`](Self::updated). It is kept as the reference implementation
    /// the incremental path is checked against: an index that drifts from a full
    /// rebuild is the failure mode of incremental updating, and it would show up
    /// as traffic routed to the wrong deployment rather than as a crash.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn build(deployments: &HashMap<Arc<str>, Arc<Deployment>>) -> Self {
        let mut exact: HashMap<Arc<str>, Vec<RouteEntry>> = HashMap::new();
        let mut rest = Vec::new();
        for d in deployments.values() {
            let id: Arc<str> = Arc::from(d.spec.id.as_str());
            for rule in &d.spec.routes {
                let entry = (rule.clone(), id.clone());
                match host_key(rule) {
                    Some(h) => exact.entry(Arc::from(h.as_str())).or_default().push(entry),
                    None => rest.push(entry),
                }
            }
        }
        for bucket in exact.values_mut() {
            bucket.sort_by(by_specificity);
        }
        rest.sort_by(by_specificity);
        Self {
            exact: exact.into_iter().map(|(k, v)| (k, Arc::new(v))).collect(),
            rest: Arc::new(rest),
        }
    }

    /// This table with one deployment's rules replaced.
    ///
    /// `previous` is what it declared before (`None` when registering),
    /// `next` what it declares now (`None` when deregistering). Only the buckets
    /// named by either are rebuilt; every other bucket is shared with `self`.
    ///
    /// This is what keeps registering the thousandth sandbox as cheap as the
    /// first. Rebuilding the whole index per write made a create storm quadratic
    /// — measurably so: the marginal cost of a create tracked the size of the
    /// fleet, which is exactly the thing a fleet cannot afford.
    fn updated(
        &self,
        id: &str,
        previous: Option<&[crate::config::RouteRule]>,
        next: Option<&[crate::config::RouteRule]>,
    ) -> Self {
        // The union of the hosts this deployment used to name and the ones it
        // names now. Anything outside it cannot have changed.
        let mut touched: HashSet<String> = HashSet::new();
        let mut touches_rest = false;
        for rules in [previous, next].into_iter().flatten() {
            for rule in rules {
                match host_key(rule) {
                    Some(h) => {
                        touched.insert(h);
                    }
                    None => touches_rest = true,
                }
            }
        }

        if touched.is_empty() && !touches_rest {
            // An unrouted deployment — the sandbox default — contributes no
            // rules either way, so the index is unchanged.
            return Self {
                exact: self.exact.clone(),
                rest: self.rest.clone(),
            };
        }

        let id: Arc<str> = Arc::from(id);
        let mut exact = self.exact.clone();
        for host in &touched {
            // Drop this deployment's old entries for the bucket, keeping every
            // other deployment's; then add whatever it declares now.
            let mut bucket: Vec<RouteEntry> = exact
                .get(host.as_str())
                .map(|b| b.iter().filter(|(_, i)| **i != *id).cloned().collect())
                .unwrap_or_default();
            if let Some(rules) = next {
                for rule in rules {
                    if host_key(rule).as_deref() == Some(host.as_str()) {
                        bucket.push((rule.clone(), id.clone()));
                    }
                }
            }
            // An empty bucket is removed rather than kept: `resolve` treats a
            // present-but-empty bucket as a miss anyway, and leaving them would
            // grow the map by one entry per hostname ever used.
            if bucket.is_empty() {
                exact.remove(host.as_str());
            } else {
                bucket.sort_by(by_specificity);
                exact.insert(Arc::from(host.as_str()), Arc::new(bucket));
            }
        }

        let rest = if touches_rest {
            let mut v: Vec<RouteEntry> = self
                .rest
                .iter()
                .filter(|(_, i)| **i != *id)
                .cloned()
                .collect();
            if let Some(rules) = next {
                for rule in rules.iter().filter(|r| r.host.is_none()) {
                    v.push((rule.clone(), id.clone()));
                }
            }
            v.sort_by(by_specificity);
            Arc::new(v)
        } else {
            self.rest.clone()
        };

        Self { exact, rest }
    }

    pub fn resolve(&self, host: Option<&str>, path: &str) -> Option<&str> {
        if let Some(host) = host {
            // `matches` compares hostnames case-insensitively, so the key has to
            // be folded too. Borrowed unless the request actually carries upper
            // case — the proxy already lowercases (`proxy::request_host`), so in
            // practice this is a scan and no allocation.
            let key = if host.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(host.to_ascii_lowercase())
            } else {
                Cow::Borrowed(host)
            };
            if let Some(bucket) = self.exact.get(key.as_ref())
                && let Some((_, id)) = bucket.iter().find(|(rule, _)| rule.matches(Some(host), path))
            {
                return Some(id);
            }
        }
        self.rest
            .iter()
            .find(|(rule, _)| rule.matches(host, path))
            .map(|(_, id)| &**id)
    }
}

/// Deployments placed on other hosts, routable but holding no backends.
type ForeignRoutes = (RouteTable, HashMap<Arc<str>, Arc<Deployment>>);

/// How long a pass gives way to a waiting deletion. Several times the interval
/// at which deletions poll, and short beside a cold start.
pub(crate) const GIVE_WAY: std::time::Duration = std::time::Duration::from_millis(250);

/// See [`Registry::deletion_waiting`].
pub(crate) struct DeletionWaiting<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for DeletionWaiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The deletions recorded at one moment. See [`Registry::deletions`].
pub(crate) enum Deletions {
    /// Not in a fleet: the records are files here, cheap to read each time.
    Local,
    /// The `(kind, key)` of every record in the shared journals.
    Shared(HashSet<(String, String)>),
    /// The shared journals did not answer, so anything may be deleted.
    Unknown,
}

#[derive(Debug)]
pub struct Registry {
    deployments: ArcSwap<HashMap<Arc<str>, Arc<Deployment>>>,
    routes: ArcSwap<RouteTable>,
    pub(crate) company_deletions: crate::company_deletion::Store,
    pub(crate) deployment_tombstones: crate::deployment_tombstone::Store,
    pub(crate) generated_tags: crate::tagging::Store,
    pub(crate) image_tombstones: crate::image_tombstone::Store,
    pub(crate) lifecycle_pg: Option<Arc<crate::fleet_pg::PgStore>>,
    persist_path: PathBuf,
    /// One record per deployment (`app-lb-state.d/<key>.json` on disk).
    records: Arc<dyn Collection>,
    /// Content-addressed copies of retired records (`app-lb-state.d/retired/`).
    retired: Arc<dyn Collection>,
    /// In fleet mode, the fleet half of every record: the spec and the state
    /// every host must agree on ([`FLEET_STATE_FIELDS`]). Written before the
    /// whole record goes to `records`, which stays this host's own copy and
    /// the only home of its host state. `None` on a single server.
    fleet: Option<Arc<dyn Collection>>,
    /// This host's fleet name, in fleet mode: what `placement.home` is
    /// compared against.
    fleet_host: Option<String>,
    /// Fleet deployments placed on another host. Kept apart from
    /// `deployments` on purpose: everything that runs, routes, adopts or
    /// certifies reads that map, so a deployment that is not this host's
    /// cannot reach any of it. Listed, never acted on.
    foreign: ArcSwap<HashMap<String, Arc<DeploymentSpec>>>,
    /// How requests for [`Self::foreign`] deployments route: the same rules as
    /// local ones, over deployments that hold no backends. Only the fleet hop
    /// (`fleet_hop`) reads it, to forward such a request to its home host.
    foreign_routes: ArcSwap<ForeignRoutes>,
    /// Serializes writers of [`Self::foreign`]: the fleet feed and
    /// [`Self::note_foreign`] each read, change and store the whole map.
    foreign_write: std::sync::Mutex<()>,
    /// Serializes compound admin mutations by deployment identity. Deployment
    /// objects are replaceable, so a mutex stored on one object cannot protect
    /// a drain from racing a spec replacement.
    change_lock: tokio::sync::Mutex<()>,
    /// Controller effects/read leases precede existing registry/rollout locks.
    /// Retirement takes the write side through durable freeze and inventory.
    /// Periodic passes take the read side with [`Registry::pass_lease`].
    pub(crate) retirement_gate: Arc<tokio::sync::RwLock<()>>,
    /// Deletions polling for the write side of [`Self::retirement_gate`].
    deletions_waiting: std::sync::atomic::AtomicUsize,
    /// Every deployment uses a deterministic temporary filename. Serialize
    /// writes so concurrent background and admin persistence cannot clobber it.
    persist_lock: std::sync::Mutex<()>,
    /// Backend generations withdrawn by discovery but still observable while
    /// requests admitted before the withdrawal hold their Arcs. Runtime-only:
    /// a restart terminates those connections, so there is nothing to restore.
    retired_discovery: std::sync::Mutex<HashMap<String, Vec<Arc<crate::deployment::VmBackend>>>>,
    staged: std::sync::Mutex<HashMap<String, Arc<Deployment>>>,
    /// Spread deployments the fleet removed from this host, awaiting the
    /// autoscaler's teardown ([`Self::take_fleet_removed`]).
    fleet_removed: std::sync::Mutex<Vec<Arc<Deployment>>>,
    #[cfg(test)]
    pub(crate) fail_after_rename: Arc<std::sync::atomic::AtomicBool>,
    /// Whether the last [`load`](Registry::load) left a file on disk that it
    /// could not turn into a deployment. Gates
    /// [`sweep_orphan_state`](Registry::sweep_orphan_state), which must not
    /// delete what it cannot account for.
    load_skipped: std::sync::atomic::AtomicBool,
}

impl Registry {
    pub fn new(persist_path: impl Into<PathBuf>) -> Self {
        let persist_path = persist_path.into();
        let dir = crate::fleet_store::registry_dir(&persist_path);
        let records = FileCollection::new(&dir, ".json", FileOptions::SYNCED);
        let retired = FileCollection::new(dir.join("retired"), ".json", FileOptions::SYNCED);
        #[cfg(test)]
        let hook = records.fail_after_rename.clone();
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut registry = Self::with_collections(persist_path, Arc::new(records), Arc::new(retired));
        #[cfg(test)]
        {
            registry.fail_after_rename = hook;
        }
        registry
    }

    /// The same registry over other backends. `persist_path` still locates the
    /// legacy single file and the controller lock, which are per host.
    pub fn with_collections(
        persist_path: impl Into<PathBuf>,
        records: Arc<dyn Collection>,
        retired: Arc<dyn Collection>,
    ) -> Self {
        let persist_path = persist_path.into();
        Self {
            deployments: ArcSwap::from_pointee(HashMap::new()),
            routes: ArcSwap::from_pointee(RouteTable::default()),
            company_deletions: crate::company_deletion::Store::new(&persist_path),
            deployment_tombstones: crate::deployment_tombstone::Store::new(&persist_path),
            generated_tags: crate::tagging::Store::new(&persist_path),
            image_tombstones: crate::image_tombstone::Store::new(&persist_path),
            lifecycle_pg: None,
            persist_path,
            records,
            retired,
            fleet: None,
            fleet_host: None,
            foreign: ArcSwap::from_pointee(HashMap::new()),
            foreign_routes: ArcSwap::from_pointee((RouteTable::default(), HashMap::new())),
            foreign_write: std::sync::Mutex::new(()),
            change_lock: tokio::sync::Mutex::new(()),
            retirement_gate: Arc::new(tokio::sync::RwLock::new(())),
            deletions_waiting: std::sync::atomic::AtomicUsize::new(0),
            persist_lock: std::sync::Mutex::new(()),
            retired_discovery: std::sync::Mutex::new(HashMap::new()),
            staged: std::sync::Mutex::new(HashMap::new()),
            fleet_removed: std::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            fail_after_rename: Default::default(),
            load_skipped: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Keep the fleet half of every record in `fleet` as well
    /// (`docs/design/fleet-shared-state.md` § 1). The local records keep their
    /// exact single-server format, so leaving fleet mode is a restart.
    pub fn with_fleet(mut self, fleet: Arc<dyn Collection>, host: &str) -> Self {
        self.fleet = Some(fleet);
        self.fleet_host = Some(host.to_string());
        // Cleanup acknowledgements belong to a fleet member, not its current
        // PostgreSQL writer process. Keep them valid across restarts.
        self.deployment_tombstones = self.deployment_tombstones.with_host(host);
        self.image_tombstones = self.image_tombstones.with_host(host);
        self
    }

    pub fn with_company_deletion_store(mut self, pg: Arc<crate::fleet_pg::PgStore>) -> Self {
        self.lifecycle_pg = Some(pg.clone());
        self.deployment_tombstones = self.deployment_tombstones.with_shared(pg.clone());
        self.generated_tags = self.generated_tags.with_shared(pg.clone());
        self.image_tombstones = self.image_tombstones.with_shared(pg.clone());
        self.company_deletions = self.company_deletions.with_shared(pg);
        self
    }

    /// This host's fleet name, in fleet mode.
    pub fn fleet_host(&self) -> Option<&str> {
        self.fleet_host.as_deref()
    }

    /// Whether this host runs `spec`. Always, on a single server; in a fleet,
    /// unless its placement names another host.
    pub fn placed_here(&self, spec: &DeploymentSpec) -> bool {
        match (&self.fleet_host, &spec.placement) {
            (Some(host), Some(placement)) => placement.includes(host),
            _ => true,
        }
    }

    fn set_foreign(&self, foreign: HashMap<String, Arc<DeploymentSpec>>) {
        let _writer = self.foreign_write.lock().unwrap_or_else(|e| e.into_inner());
        self.store_foreign(foreign);
    }

    fn store_foreign(&self, foreign: HashMap<String, Arc<DeploymentSpec>>) {
        let deployments: HashMap<Arc<str>, Arc<Deployment>> = foreign
            .values()
            .map(|spec| (Arc::from(spec.id.as_str()), Arc::new(Deployment::new((**spec).clone()))))
            .collect();
        self.foreign_routes
            .store(Arc::new((RouteTable::build(&deployments), deployments)));
        self.foreign.store(Arc::new(foreign));
    }

    /// The deployment placed on another host that a request would route to,
    /// if no local one claims it. It holds no backends: it is there to be run
    /// through the edge checks and forwarded home.
    pub fn route_foreign(&self, host: Option<&str>, path: &str) -> Option<Arc<Deployment>> {
        let table = self.foreign_routes.load();
        let id = table.0.resolve(host, path)?;
        table.1.get(id).filter(|d| !self.deployment_tombstones.withdrawn(id)
            && !self.company_deletions.blocks(&d.spec)).cloned()
    }

    /// Stand in for the fleet feed: these deployments run on other hosts.
    #[cfg(test)]
    pub fn set_foreign_for_test(&self, specs: Vec<DeploymentSpec>) {
        self.set_foreign(specs.into_iter().map(|s| (s.id.clone(), Arc::new(s))).collect());
    }

    /// Read-your-writes for a deployment this host just placed on another
    /// member. The fleet feed learns of it only at its next poll, and a call
    /// naming it before then (a client's build right after its register) would
    /// be answered here as unknown: a 404, or a confined token's 403. Noted
    /// here, that call is forwarded home like any other. The feed's next read
    /// replaces the whole view, this entry included.
    pub fn note_foreign(&self, spec: DeploymentSpec) {
        if self.get(&spec.id).is_some() {
            return;
        }
        let _writer = self.foreign_write.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.foreign.load_full();
        if current.contains_key(&spec.id) {
            return;
        }
        let mut foreign = (*current).clone();
        foreign.insert(spec.id.clone(), Arc::new(spec));
        self.store_foreign(foreign);
    }

    /// Fleet deployments this host keeps but does not run.
    pub fn foreign(&self) -> Arc<HashMap<String, Arc<DeploymentSpec>>> {
        self.foreign.load_full()
    }

    /// Re-read the fleet's deployments after another writer changed them.
    ///
    /// Deployments placed on other hosts are replaced wholesale: this host
    /// runs nothing for them, so there is no runtime state to reconcile. A
    /// change to one of this host's own deployments made elsewhere is not
    /// applied live — its pools, rollouts and drains need the admin path's
    /// care — and takes effect at the next start, which is said loudly.
    pub fn apply_fleet_changes(&self) {
        if self.fleet.is_none() {
            return;
        }
        let entries = match self.entries() {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "could not re-read the fleet's deployments");
                return;
            }
        };
        let local = self.deployments();
        let mut foreign = HashMap::new();
        let mut seen = HashSet::new();
        let mut deferred = Vec::new();
        // A `spread` deployment is every listed host's own, so a change from
        // another of them applies here at once. A pinned one has one home,
        // the only host that may change it.
        let spread = |s: &DeploymentSpec| {
            s.placement
                .as_ref()
                .is_some_and(|p| p.mode == crate::config::PlacementMode::Spread)
        };
        let mut applied = Vec::new();
        let mut gone = Vec::new();
        for entry in entries {
            let Some(mut record) = entry
                .body
                .ok()
                .and_then(|b| serde_json::from_slice::<StoredDeployment>(&b).ok())
            else {
                tracing::warn!(path = %entry.location, "skipping an unreadable fleet deployment");
                continue;
            };
            record.spec.normalize();
            if let Err(e) = record.spec.validate_stored() {
                tracing::warn!(id = %record.spec.id, error = %e, "skipping an invalid fleet deployment");
                continue;
            }
            let id = record.spec.id.clone();
            seen.insert(id.clone());
            if self.placed_here(&record.spec) {
                if local.get(id.as_str()).is_none_or(|d| d.spec != record.spec) {
                    if spread(&record.spec) {
                        applied.push(record.spec);
                    } else {
                        deferred.push(id);
                    }
                }
            } else {
                if local.get(id.as_str()).is_some_and(|d| spread(&d.spec)) {
                    gone.push(id.clone());
                }
                foreign.insert(id, Arc::new(record.spec));
            }
        }
        for (id, d) in local.iter() {
            if !seen.contains(id.as_ref()) {
                if spread(&d.spec) {
                    gone.push(id.to_string());
                } else {
                    deferred.push(id.to_string());
                }
            }
        }
        for spec in applied {
            // The admin API's rule: a new VM template rebuilds the pool, and
            // anything else keeps it.
            match self.get(&spec.id) {
                Some(old) if rebuilds(&old.spec, &spec) && rolls_in_place(&old.spec, &spec) => {
                    tracing::info!(deployment = %spec.id, "applying another fleet host's change to a spread deployment (template changed; rolling)");
                    self.roll(spec, false);
                }
                Some(old) if rebuilds(&old.spec, &spec) => {
                    tracing::info!(deployment = %spec.id, "applying another fleet host's change to a spread deployment (backends changed; rebuilding)");
                    self.upsert(spec);
                    self.fleet_removed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(old);
                }
                Some(_) => {
                    tracing::info!(deployment = %spec.id, "applying another fleet host's change to a spread deployment (pool preserved)");
                    self.update(spec);
                }
                None => {
                    tracing::info!(deployment = %spec.id, "a spread deployment arrived from another fleet host");
                    self.upsert(spec);
                }
            }
        }
        for id in gone {
            if let Some(d) = self.remove(&id) {
                tracing::info!(deployment = %id, "a spread deployment left this host; tearing down its replicas here");
                self.fleet_removed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(d);
            }
        }
        let before = self.foreign.load().len();
        let after = foreign.len();
        self.set_foreign(foreign);
        if before != after {
            tracing::info!(before, after, "deployments placed on other hosts updated");
        }
        if !deferred.is_empty() {
            tracing::warn!(
                deployments = ?deferred,
                "this host's own deployments were changed by another fleet writer; \
                 the change takes effect at this host's next start"
            );
        }
    }

    /// Hold across fetch → mutation/replacement → persistence. Administrative
    /// writes are rare, so one registry-wide gate is simpler and safer than a
    /// replaceable per-deployment lock.
    pub async fn change_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.change_lock.lock().await
    }

    /// Counts a deletion as waiting for the retirement gate until dropped.
    pub(crate) fn deletion_waiting(&self) -> DeletionWaiting<'_> {
        self.deletions_waiting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        DeletionWaiting(&self.deletions_waiting)
    }

    /// The retirement lease of one periodic pass.
    ///
    /// Deletions poll for the gate rather than queue on it. When a pass takes
    /// longer than its interval the next starts at once, and a poll would never
    /// find the gate free. So a pass first gives a waiting deletion a moment.
    /// The moment is bounded because the deletion may be waiting for something
    /// longer, such as an open shell, which must not stop the passes.
    pub(crate) async fn pass_lease(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        let until = tokio::time::Instant::now() + GIVE_WAY;
        while self.deletions_waiting.load(std::sync::atomic::Ordering::SeqCst) > 0
            && tokio::time::Instant::now() < until
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        self.retirement_gate.read().await
    }

    /// Autoscaling skips a busy registry instead of waiting while holding a
    /// create permit that a replacement may itself be draining.
    pub(crate) fn try_change_guard(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.change_lock.try_lock().ok()
    }

    /// Spread deployments another fleet host removed, moved off this host or
    /// rebuilt, since the last call: out of routing already, their VMs still
    /// to go.
    pub fn take_fleet_removed(&self) -> Vec<Arc<Deployment>> {
        std::mem::take(&mut *self.fleet_removed.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn deployments(&self) -> Arc<HashMap<Arc<str>, Arc<Deployment>>> {
        self.deployments.load_full()
    }

    pub fn get(&self, id: &str) -> Option<Arc<Deployment>> {
        self.deployments().get(id).cloned()
    }

    /// Every deployment spec this host knows: its own, and in a fleet those
    /// placed on other hosts. What a fleet-wide duty (the schedule planner)
    /// iterates, since it runs on one host for all of them.
    pub fn all_specs(&self) -> Vec<Arc<DeploymentSpec>> {
        let mut specs: Vec<Arc<DeploymentSpec>> =
            self.deployments().values().map(|d| Arc::new(d.spec.clone())).collect();
        let local: HashSet<String> = specs.iter().map(|s| s.id.clone()).collect();
        specs.extend(self.foreign.load().values().filter(|s| !local.contains(&s.id)).cloned());
        specs
    }

    /// Cleanup must preserve historical restore sources too. An unreadable
    /// retired record is not proof that its backups have no other consumer.
    pub(crate) fn backup_consumer_specs(&self) -> std::io::Result<Vec<DeploymentSpec>> {
        self.require_complete_load()?;
        let mut specs: Vec<_> = self.all_specs().into_iter().map(|spec| (*spec).clone()).collect();
        let mut states: Vec<_> = self.deployments().values().map(|d| (*d.state()).clone()).collect();
        for collection in [&self.records, &self.retired] {
            for entry in collection.list()? {
                let record: StoredDeployment = serde_json::from_slice(&entry.body?)?;
                specs.push(record.spec);
                states.push(record.state);
            }
        }
        for state in states {
            for rollout in state.rollouts {
                specs.push(rollout.spec);
                specs.extend(rollout.prepared);
            }
            if let Some(handoff) = state.route_handoff { specs.push(handoff.staged_spec); }
        }
        Ok(specs)
    }

    /// Carry a published image's immutable source when another deployment in
    /// the same namespace names it. Fleet snapshots include remote builders.
    pub(crate) fn inherit_image_artifact(&self, spec: &mut DeploymentSpec) {
        if let Some(artifact) = self.sibling_image_artifact(spec) {
            spec.vm.as_mut().expect("a sibling artifact is for a VM image").image_artifact = Some(artifact);
        }
    }

    /// Where the image `spec` names is published, when `spec` does not say and
    /// another deployment of its namespace, on any fleet host, does.
    pub(crate) fn sibling_image_artifact(&self, spec: &DeploymentSpec) -> Option<crate::config::ArtifactSpec> {
        let vm = spec.vm.as_ref()?;
        if vm.image_artifact.is_some() || spec.artifact.is_some() { return None; }
        let image = vm.image.as_ref()?;
        self.all_specs().iter()
            .filter(|source| source.namespace == spec.namespace)
            .filter_map(|source| source.vm.as_ref())
            .filter(|source| source.image.as_ref() == Some(image))
            .filter_map(|source| source.image_artifact.clone())
            .find(|artifact| artifact.image_name.as_ref() == Some(image))
    }

    /// The deployment on another host that built the image `spec` names and
    /// has not published it: its host publishes it for `spec`
    /// ([`Self::wanted_elsewhere`]), so a create here waits for that.
    pub(crate) fn unpublished_builder(&self, spec: &DeploymentSpec) -> Option<Arc<DeploymentSpec>> {
        let image = spec.vm.as_ref()?.image.as_ref()?;
        self.foreign.load().values()
            .filter(|source| source.namespace == spec.namespace && source.id != spec.id)
            .find(|source| host_only_image(source) == Some(image.as_str()))
            .cloned()
    }

    /// Whether a deployment of `spec`'s namespace placed on another host names
    /// the image `spec` runs and has no source for it.
    pub(crate) fn wanted_elsewhere(&self, spec: &DeploymentSpec) -> bool {
        let Some(image) = host_only_image(spec) else { return false };
        self.foreign.load().values().any(|other| {
            other.namespace == spec.namespace
                && other.id != spec.id
                && other.artifact.is_none()
                && other.vm.as_ref().is_some_and(|vm| {
                    vm.image.as_deref() == Some(image) && vm.image_artifact.is_none()
                })
        })
    }

    /// Validate a submitted spec. The one thing taken on the registry's word
    /// is a published copy it recorded itself, for this image in this
    /// namespace, under a name from before names carried their digest: a client
    /// that reads such a deployment and writes it back must not be refused.
    pub(crate) fn validate_submitted(&self, spec: &DeploymentSpec) -> Result<(), crate::config::SpecError> {
        let recorded = spec.vm.as_ref().is_some_and(|vm| {
            vm.image_artifact.is_some()
                && self.all_specs().iter().any(|held| {
                    held.namespace == spec.namespace
                        && held.vm.as_ref().is_some_and(|h| h.image == vm.image && h.image_artifact == vm.image_artifact)
                })
        });
        if recorded { spec.validate_stored() } else { spec.validate() }
    }

    /// Every sandbox a deployment on this host has adopted in place — the set
    /// the daemon boundary refuses to destroy (`VmManager::set_protected`).
    pub fn adopted_ids(&self) -> HashSet<String> {
        self.deployments()
            .values()
            .flat_map(|d| d.state().adopted.iter().map(|a| a.sandbox_id.clone()).collect::<Vec<_>>())
            .collect()
    }

    /// The deployment that adopted `sandbox_id`, if one did.
    pub fn adopter_of(&self, sandbox_id: &str) -> Option<Arc<Deployment>> {
        self.deployments().values().find(|d| d.is_adopted(sandbox_id)).cloned()
    }

    pub fn retirement_frozen(&self, id: &str) -> bool {
        self.deployment_tombstones.excludes(id) || crate::workspace::tombstone::excluded(self,id)
            || self.locally_frozen(id)
    }

    /// Read which deletions are recorded, once, for a pass that asks about
    /// every deployment. Take it immediately before the survey it is for.
    ///
    /// Holding `retirement_gate` keeps this host from admitting a deletion
    /// while the answer is in use. Another host can, and cannot finish it
    /// without this one, which acknowledges only once the pass is over.
    /// A step that creates, stops or destroys something still asks
    /// [`retirement_frozen`](Self::retirement_frozen) itself.
    pub(crate) fn deletions(&self) -> Deletions {
        let kinds = [crate::deployment_tombstone::KIND, crate::disk_tombstone::KIND, crate::workspace::tombstone::KIND];
        match &self.lifecycle_pg {
            None => Deletions::Local,
            Some(pg) => match pg.keys(&kinds) {
                Ok(keys) => {
                    self.deployment_tombstones.note(keys.iter()
                        .filter(|(kind, _)| kind == crate::deployment_tombstone::KIND).map(|(_, key)| key.as_str()));
                    Deletions::Shared(keys)
                }
                Err(_) => Deletions::Unknown,
            },
        }
    }

    /// [`retirement_frozen`](Self::retirement_frozen), answered from `known`.
    pub(crate) fn frozen_in(&self, known: &Deletions, id: &str) -> bool {
        let Deletions::Shared(keys) = known else {
            return matches!(known, Deletions::Unknown) || self.retirement_frozen(id);
        };
        let has = |kind: &str, key: String| keys.contains(&(kind.to_string(), key));
        has(crate::deployment_tombstone::KIND, crate::deployment_tombstone::Store::key(id))
            // A workspace's record exists from its creation on, so only its
            // contents say whether it was deleted.
            || if has(crate::workspace::tombstone::KIND, id.to_string()) { crate::workspace::tombstone::excluded(self, id) }
                else { crate::workspace::tombstone::excluded_locally(self, id) }
            || self.locally_frozen(id)
    }

    /// [`disk_tombstone::excluded`](crate::disk_tombstone::excluded), answered from `known`.
    pub(crate) fn disk_excluded_in(&self, known: &Deletions, sandbox: &str) -> bool {
        match known {
            Deletions::Local => crate::disk_tombstone::excluded(self, sandbox),
            Deletions::Unknown => true,
            Deletions::Shared(keys) => keys.contains(&(crate::disk_tombstone::KIND.to_string(), sandbox.to_string()))
                || crate::disk_tombstone::excluded_locally(self, sandbox),
        }
    }

    fn locally_frozen(&self, id: &str) -> bool {
        self.get(id).is_some_and(|d| d.state().retirement.is_some()
            || d.state().company_deleted_at.is_some() || self.company_deletions.blocks(&d.spec))
    }

    /// Unknown receipt identity cannot be excluded from any cleanup inventory.
    /// Once recovered, retain only that allocation until its runtime is seen.
    pub fn allocation_protects(&self, sandbox: &str) -> bool {
        self.deployments().values().any(|d| d.state().create_attempts.iter().any(|a|
            a.allocation.is_some() && !a.runtime_observed
                && a.sandbox_id.as_deref().is_none_or(|id| id == sandbox)))
    }

    pub fn retirement_protects(&self, sandbox: &str, deployment: Option<&str>) -> bool {
        deployment.and_then(|id| self.get(id)).is_some_and(|d| d.state().retirement.is_some()) || self.deployments().values().any(|d|
            d.state().retirement.as_ref().is_some_and(|o|
                o.request.targets.iter().any(|t|t.backend_sandbox_id==sandbox)
                || o.inventory.iter().any(|id|id==sandbox)
                || d.state().create_attempts.iter().any(|a|a.sandbox_id.as_deref()==Some(sandbox))
                || crate::rollout::protected_ids(&d.state()).any(|id|id==sandbox)))
    }

    /// One controller process per state directory, including across restarts.
    /// Keep this descriptor for the daemon's whole lifetime; never unlink it.
    pub fn controller_lock(&self) -> std::io::Result<std::fs::File> {
        let dir=self.state_dir();
        let mut missing=Vec::new();
        let mut ancestor=dir.as_path();
        while !ancestor.as_os_str().is_empty() && !ancestor.exists() {
            missing.push(ancestor.to_path_buf());
            let Some(parent)=ancestor.parent() else {break};
            ancestor=parent;
        }
        std::fs::create_dir_all(&dir)?;
        for created in missing.iter().rev() {
            let parent=created.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
            std::fs::File::open(parent)?.sync_all()?;
        }
        let file=std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(dir.join("controller.lock"))?;
        file.try_lock().map_err(std::io::Error::other)?;
        Ok(file)
    }

    pub fn require_complete_load(&self) -> std::io::Result<()> {
        if self.load_skipped.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(std::io::Error::other("unreadable deployment state may contain retirement intent; controller startup refused"));
        }
        Ok(())
    }

    pub fn staged(&self, id: &str) -> Option<Arc<Deployment>> {
        self.staged.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned()
    }

    pub fn discovery_targets(&self) -> Vec<(String, String, bool)> {
        let mut out: Vec<_> = self.deployments().values().filter_map(|d| d.spec.discovery.as_ref()
            .map(|x| (d.spec.id.clone(), x.service_id.clone(), false))).collect();
        out.extend(self.staged.lock().unwrap_or_else(|e| e.into_inner()).values().filter_map(|d|
            d.spec.discovery.as_ref().map(|x| (d.spec.id.clone(), x.service_id.clone(), true))));
        out
    }

    pub fn prepare_handoff(&self, operation_id: &str, expected: &str, staged_spec: DeploymentSpec)
        -> Result<RouteHandoffRecord, HandoffError> {
        let current = self.get(&staged_spec.id).ok_or(HandoffError::NotFound)?;
        let current_fp = spec_fingerprint(&current.spec).map_err(HandoffError::Io)?;
        let staged_fp = spec_fingerprint(&staged_spec).map_err(HandoffError::Io)?;
        if let Some(existing) = current.state().route_handoff.clone() {
            if existing.operation_id == operation_id && existing.predecessor_fingerprint == expected
                && existing.staged_fingerprint == staged_fp { return Ok(existing); }
            return Err(HandoffError::Conflict("deployment already has a different route handoff intent".into()));
        }
        if current_fp != expected { return Err(HandoffError::Conflict("expected predecessor fingerprint does not match".into())); }
        validate_handoff(&current.spec, &staged_spec).map_err(HandoffError::Conflict)?;
        let record = RouteHandoffRecord { operation_id: operation_id.into(), predecessor_fingerprint: expected.into(),
            staged_fingerprint: staged_fp, staged_spec: staged_spec.clone(), phase: RouteHandoffPhase::Preparing,
            prepared_boot_id: None, prepared_version: None };
        let mut next = (*current.state()).clone();
        next.route_handoff = Some(record.clone());
        self.persist_snapshot(&current, &next).map_err(HandoffError::Io)?;
        current.set_state(next);
        self.staged.lock().unwrap_or_else(|e| e.into_inner()).insert(staged_spec.id.clone(), Arc::new(Deployment::new(staged_spec)));
        Ok(record)
    }

    pub fn inspect_handoff(&self, id: &str) -> Option<RouteHandoffRecord> {
        self.get(id)?.state().route_handoff.clone()
    }

    /// Abandon only an unpublished hidden route. A prepared or committed
    /// generation needs its owning controller's policy recovery, not deletion.
    pub fn cancel_handoff(&self, id: &str, operation_id: &str) -> Result<(), HandoffError> {
        let current = self.get(id).ok_or(HandoffError::NotFound)?;
        let Some(record) = current.state().route_handoff.clone() else { return Ok(()) };
        if record.operation_id != operation_id || record.phase != RouteHandoffPhase::Preparing {
            return Err(HandoffError::Conflict("only the matching unprepared handoff can be cancelled".into()));
        }
        if self.staged(id).is_some_and(|d| d.regional.as_ref().and_then(|r| r.preparation(true)).is_some()) {
            return Err(HandoffError::Conflict("handoff has observed a policy; recover through its controller".into()));
        }
        let mut next = (*current.state()).clone();
        next.route_handoff = None;
        self.persist_snapshot(&current, &next).map_err(HandoffError::Io)?;
        current.set_state(next);
        self.staged.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        Ok(())
    }

    pub fn mark_handoff_prepared(&self, id: &str) -> Result<RouteHandoffRecord, HandoffError> {
        let current = self.get(id).ok_or(HandoffError::NotFound)?;
        let staged = self.staged(id).ok_or_else(|| HandoffError::Conflict("staged runtime unavailable".into()))?;
        let evidence = staged.regional.as_ref().and_then(|r| r.preparation(!staged.spec.maintenance))
            .filter(|p| p.prepared && p.adopted).ok_or_else(|| HandoffError::Conflict("regional runtime must be healthy and have adopted the active policy".into()))?;
        let mut record = current.state().route_handoff.clone().ok_or_else(|| HandoffError::Conflict("no route handoff".into()))?;
        if evidence.operation_id != record.operation_id {
            return Err(HandoffError::Conflict("regional snapshot operation does not match route handoff".into()));
        }
        record.phase = RouteHandoffPhase::Prepared;
        record.prepared_boot_id = Some(evidence.boot_id);
        record.prepared_version = Some(evidence.version);
        let mut next = (*current.state()).clone();
        next.route_handoff = Some(record.clone());
        self.persist_snapshot(&current, &next).map_err(HandoffError::Io)?;
        current.set_state(next);
        Ok(record)
    }

    pub fn commit_handoff(&self, id: &str, operation_id: &str) -> Result<RouteHandoffRecord, HandoffError> {
        let predecessor = self.get(id).ok_or(HandoffError::NotFound)?;
        let mut record = predecessor.state().route_handoff.clone().ok_or_else(|| HandoffError::Conflict("no route handoff".into()))?;
        if record.operation_id != operation_id { return Err(HandoffError::Conflict("operation identity does not match".into())); }
        if record.phase == RouteHandoffPhase::Committed { return Ok(record); }
        if record.phase != RouteHandoffPhase::Prepared { return Err(HandoffError::Conflict("route handoff is not prepared".into())); }
        if spec_fingerprint(&predecessor.spec).map_err(HandoffError::Io)? != record.predecessor_fingerprint {
            return Err(HandoffError::Conflict("predecessor spec changed after preparation".into()));
        }
        if self.deployments().values().any(|other| other.spec.id != id && record.staged_spec.routes.iter().any(|new| {
            let host = new.host.as_deref();
            let path = new.path_prefix.as_deref().unwrap_or("/");
            other.spec.routes.iter().any(|old| old.matches(host, path) || new.matches(old.host.as_deref(), old.path_prefix.as_deref().unwrap_or("/")))
        })) {
            return Err(HandoffError::Conflict("a competing deployment now overlaps the staged route".into()));
        }
        let staged = self.staged(id).ok_or_else(|| HandoffError::Conflict("staged runtime unavailable".into()))?;
        let evidence = staged.regional.as_ref().and_then(|r| r.preparation(!staged.spec.maintenance))
            .filter(|p| p.prepared && p.adopted).ok_or_else(|| HandoffError::Conflict("prepared evidence is stale or the active policy is not healthy".into()))?;
        if evidence.operation_id != record.operation_id {
            return Err(HandoffError::Conflict("regional snapshot operation does not match route handoff".into()));
        }
        if record.prepared_boot_id.as_deref() != Some(&evidence.boot_id) || record.prepared_version != Some(evidence.version) {
            return Err(HandoffError::Conflict("prepared evidence changed; inspect and prepare again".into()));
        }
        record.phase = RouteHandoffPhase::Committed;
        let mut next = (*staged.state()).clone();
        next.route_handoff = Some(record.clone());
        next.discovery_version = Some(evidence.version);
        // Persist switch intent before publishing. A crash after this point
        // reloads the regional spec (closed until a fresh matching snapshot).
        self.persist_snapshot(&staged, &next).map_err(HandoffError::Io)?;
        staged.set_state(next);
        // Fence even requests holding a predecessor Arc. Already-admitted
        // streams finish normally and remain visible in discovery status.
        self.fence_discovery_removals(&predecessor, &[]);
        self.install(Some(staged.clone()), id);
        self.staged.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        Ok(record)
    }

    pub fn apply_staged_discovery(&self, old: &Arc<Deployment>, upstreams: Vec<String>) -> Option<Arc<Deployment>> {
        let mut stages = self.staged.lock().unwrap_or_else(|e| e.into_inner());
        if !stages.get(&old.spec.id).is_some_and(|d| Arc::ptr_eq(d, old)) { return None; }
        let mut spec = old.spec.clone(); spec.upstreams = upstreams;
        let mut next = Deployment::new(spec);
        next.regional = old.regional.clone();
        let next = Arc::new(next);
        next.set_state((*old.state()).clone());
        stages.insert(old.spec.id.clone(), next.clone());
        Some(next)
    }

    /// Resolve a request to a deployment.
    pub fn route(&self, host: Option<&str>, path: &str) -> Option<Arc<Deployment>> {
        let id = {
            let routes = self.routes.load();
            routes.resolve(host, path)?.to_string()
        };
        self.get(&id).filter(|d| !self.deployment_tombstones.withdrawn(&id)
            && !self.company_deletions.blocks(&d.spec))
    }

    /// Register or replace a deployment.
    ///
    /// Replacing builds a fresh `Deployment`, so the old pool's VMs are dropped
    /// from routing immediately; the autoscaler reaps the orphaned sandboxes on
    /// its next tick by diffing against the daemon's list. A static deployment's
    /// operator drains are carried for upstream addresses still present in the
    /// replacement: replaying a deployment must not silently put a maintenance
    /// target back into service.
    pub fn upsert(&self, spec: DeploymentSpec) -> Arc<Deployment> {
        if self.deployment_tombstones.excludes(&spec.id) {
            return self.get(&spec.id).unwrap_or_else(|| Arc::new(Deployment::new(spec)));
        }
        self.install_spec(spec)
    }

    fn install_spec(&self, mut spec: DeploymentSpec) -> Arc<Deployment> {
        self.inherit_image_artifact(&mut spec);
        let previous = self.get(&spec.id);
        if let Some(old)=previous.as_ref().filter(|d| self.retirement_frozen(&d.spec.id)) {return old.clone();}
        if previous.as_ref().is_some_and(|old|
            old.spec.discovery.as_ref().and_then(|d| d.region.as_ref())
                != spec.discovery.as_ref().and_then(|d| d.region.as_ref()))
            && spec.discovery.is_some() {
            // A regional scope change cannot relabel cached endpoints from
            // another region. Wait for a validated snapshot of the new scope.
            spec.upstreams.clear();
        }
        if let Some(previous) = previous.as_ref().filter(|d| d.spec.discovery.is_some()) {
            self.fence_discovery_removals(previous, &spec.upstreams);
        }
        let previous_state = previous.as_ref().and_then(|previous| {
            (spec.is_static() && previous.spec.is_static()).then(|| {
                let mut state = (*previous.state()).clone();
                let same_discovery_service = previous
                    .spec
                    .discovery
                    .as_ref()
                    .map(|value| (&value.service_id, &value.region))
                    == spec.discovery.as_ref().map(|value| (&value.service_id, &value.region));
                if !same_discovery_service {
                    state.discovery_version = None;
                    state.discovery_source_url = None;
                }
                // Discovery can temporarily withdraw an address and later
                // return it. Do not turn that absence into an implicit operator
                // uncordon. Ordinary static spec edits retain the historical
                // behavior of forgetting intent for explicitly removed peers.
                if spec.discovery.is_none() || !same_discovery_service {
                    state
                        .upstream_drains
                        .retain(|drain| spec.upstreams.contains(&drain.upstream));
                }
                state
            })
        });
        let mut deployment = Deployment::new(spec);
        if let Some(previous) = &previous {
            if previous.spec.namespace == deployment.spec.namespace && previous.spec.discovery == deployment.spec.discovery {
                deployment.regional = previous.regional.clone();
            } else if let Some(router) = &previous.regional {
                router.fence();
            }
        }
        let deployment = Arc::new(deployment);
        if let Some(state) = previous_state {
            deployment.set_state(state);
        }
        if let Some(previous) = &previous {
            deployment.mutate_state(|s| {
                // An adoption outlives every edit: the VM is somebody's, and a
                // spec change is no reason to forget that app-lb holds it.
                s.adopted = previous.state().adopted.clone();
                s.rollouts = previous.state().rollouts.clone();
                s.create_attempts = previous.state().create_attempts.clone();
                s.boot_failure_history = if previous.spec.namespace == deployment.spec.namespace {
                    previous.state().boot_failure_history.clone()
                } else {
                    Vec::new()
                };
                s.allocation_history_complete = previous.state().allocation_history_complete;
                s.rollout_revision = crate::rollout::revision();
            });
        }
        if deployment.spec.is_static()
            && let Some(previous) = previous.filter(|previous| previous.spec.is_static())
        {
            // Preserve the identity of every retained address. Requests already
            // admitted hold these Arcs, so reusing them preserves health and
            // in-flight accounting across an upstream-list edit or reorder.
            let old = previous.backends();
            let fresh = deployment.backends();
            let mut used = vec![false; old.len()];
            let backends = deployment
                .spec
                .upstreams
                .iter()
                .enumerate()
                .map(|(fresh_index, upstream)| {
                    if let Some((old_index, backend)) = old
                        .iter()
                        .enumerate()
                        .find(|(index, backend)| !used[*index] && backend.peer == *upstream)
                    {
                        used[old_index] = true;
                        backend.clone()
                    } else {
                        fresh[fresh_index].clone()
                    }
                })
                .collect();
            deployment.set_backends(backends);
        }
        self.install(Some(deployment.clone()), &deployment.spec.id.clone());
        deployment
    }

    /// Replace a discovery-owned upstream set while fencing every withdrawn
    /// backend generation. The caller holds [`change_guard`](Self::change_guard),
    /// making this transition coherent with persistence and status reads.
    pub fn apply_discovery_upstreams(
        &self,
        deployment: &Arc<Deployment>,
        upstreams: Vec<String>,
    ) -> Arc<Deployment> {
        let mut spec = deployment.spec.clone();
        spec.upstreams = upstreams;
        self.upsert(spec)
    }

    fn fence_discovery_removals(&self, deployment: &Arc<Deployment>, upstreams: &[String]) {
        let retained: HashSet<&str> = upstreams.iter().map(String::as_str).collect();
        let removed: Vec<_> = deployment
            .backends()
            .iter()
            .filter(|backend| !retained.contains(backend.peer.as_str()))
            .cloned()
            .collect();

        // This happens before publishing the replacement (and therefore before
        // snapshot acknowledgement). A request holding either the old
        // Deployment or backend Arc now fails its authoritative admission gate.
        for backend in &removed {
            backend.set_draining(true);
        }
        if !removed.is_empty() {
            let mut retired = self.retired_discovery.lock().unwrap_or_else(|e| e.into_inner());
            let generations = retired.entry(deployment.spec.id.clone()).or_default();
            generations.retain(|backend| backend.in_flight() != 0);
            generations.extend(removed);
        }
    }

    /// Current and not-yet-quiescent withdrawn discovery backend generations.
    /// Duplicate peers are intentionally left for the API layer to aggregate.
    pub fn discovery_backends(&self, id: &str) -> Vec<Arc<crate::deployment::VmBackend>> {
        let mut result: Vec<_> = self
            .get(id)
            .map(|d| d.backends().iter().cloned().collect())
            .unwrap_or_default();
        let mut retired = self
            .retired_discovery
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(backends) = retired.get_mut(id) {
            backends.retain(|backend| backend.in_flight() != 0);
            result.extend(backends.iter().cloned());
            if backends.is_empty() {
                retired.remove(id);
            }
        }
        result
    }

    /// Update a deployment's spec in place, **preserving its live VM pool**.
    ///
    /// Unlike `upsert` (which abandons the old pool for the autoscaler to reap),
    /// this carries the existing backends and pending VMs onto a fresh
    /// `Deployment` built from the new spec. The pool is a vec of shared
    /// `Arc<VmBackend>`, so the moved VMs keep their in-flight counters and
    /// drain flags, and requests in flight during the edit are unaffected.
    /// Returns `None` if the id is unknown.
    ///
    /// Only valid when the VM *template* is unchanged; a template change means
    /// the running VMs were built from a different spec and must be rebuilt,
    /// which is `upsert` plus a teardown of the old pool. The admin layer makes
    /// that decision.
    pub fn update(&self, spec: DeploymentSpec) -> Option<Arc<Deployment>> {
        let old = self.get(&spec.id)?;
        if self.retirement_frozen(&old.spec.id) || self.company_deletions.blocks(&spec) {return None;}
        let new = Arc::new(Deployment::new(spec));
        // Runtime state is carried for the same reason the pool is: an edit is
        // not a reset. Dropping it here would strand every sandbox this
        // deployment had suspended — they are absent from the daemon's fleet
        // list, so nothing else remembers them.
        new.set_state((*old.state()).clone());
        new.mutate_state(|s| s.rollout_revision = crate::rollout::revision());
        new.set_backends((*old.backends()).clone());
        new.set_pending((*old.pending()).clone());
        self.install(Some(new.clone()), &new.spec.id.clone());
        Some(new)
    }

    /// Record where a running image's bytes are published (`vm.image_artifact`)
    /// without replacing a replica. The field is part of the VM template, so a
    /// plain [`update`](Self::update) would make every replica stale and roll
    /// the pool onto the very bytes it already runs. Here every replica of the
    /// old revision is re-stamped with the new one instead.
    ///
    /// Refused (`None`) unless only `image_artifact` changes, the image is
    /// unchanged, and no rollout is in flight: mid-rollout, which replicas are
    /// "the old revision" is exactly what must not be rewritten.
    pub fn record_image_artifact(&self, id: &str, artifact: crate::config::ArtifactSpec) -> Option<Arc<Deployment>> {
        let old = self.get(id)?;
        if old.state().retirement.is_some()
            || old.state().rollout_progress.as_ref().is_some_and(|p| p.is_active())
        {
            return None;
        }
        let vm = old.spec.vm.as_ref()?;
        if vm.image_artifact.is_some() || vm.image.as_deref() != artifact.image_name.as_deref() {
            return None;
        }
        let mut spec = old.spec.clone();
        spec.vm.as_mut()?.image_artifact = Some(artifact);
        let old_revision = old.current_revision();
        let new = self.update(spec)?;
        let revision = new.current_revision();
        for b in new.backends().iter() {
            if b.revision().as_deref() == Some(old_revision.as_str()) {
                b.set_revision(Some(revision.clone()));
            }
        }
        let pending: Vec<_> = new
            .pending()
            .iter()
            .cloned()
            .map(|mut p| {
                if p.revision.as_deref() == Some(old_revision.as_str()) {
                    p.revision = Some(revision.clone());
                }
                p
            })
            .collect();
        new.set_pending(pending);
        new.mutate_state(|s| {
            for r in s.revisions.values_mut() {
                if *r == old_revision {
                    *r = revision.clone();
                }
            }
        });
        Some(new)
    }

    /// Swap in a spec whose VM template changed **without emptying the pool**,
    /// and start a rolling replacement of the replicas it now makes stale.
    ///
    /// The live backends and pending VMs are carried as by [`update`]; every one
    /// of them without a recorded revision is first stamped with the revision
    /// it was serving (the old deployment's), so the autoscaler can tell old
    /// from new. `restart` bumps the restart generation, which changes the
    /// revision even when the template did not — how a restart, or a rebuild
    /// that reuses an image name, rolls an unchanged spec. Adopted VMs are the
    /// exception: they are stamped with the *new* revision, so the rollout
    /// replaces only replicas app-lb created and never drains an adopted one.
    ///
    /// Only valid where [`rolls_in_place`] holds; the caller decides.
    ///
    /// [`update`]: Self::update
    pub fn roll(&self, mut spec: DeploymentSpec, restart: bool) -> Option<Arc<Deployment>> {
        self.inherit_image_artifact(&mut spec);
        let old = self.get(&spec.id)?;
        if old.state().retirement.is_some() {
            return None;
        }
        let old_revision = old.current_revision();
        let mut stamped = Vec::new();
        let mut adopted = Vec::new();
        for b in old.backends().iter() {
            // An adopted VM is not a replica of either template and is never
            // replaced: it takes the new revision below, so it is never stale.
            if old.is_adopted(&b.sandbox_id) {
                adopted.push(b.clone());
                continue;
            }
            match b.revision() {
                Some(r) => stamped.push((b.sandbox_id.clone(), r)),
                None => {
                    b.set_revision(Some(old_revision.clone()));
                    stamped.push((b.sandbox_id.clone(), old_revision.clone()));
                }
            }
        }
        let pending: Vec<_> = old
            .pending()
            .iter()
            .cloned()
            .map(|mut p| {
                let r = p.revision.get_or_insert_with(|| old_revision.clone()).clone();
                stamped.push((p.sandbox_id.clone(), r));
                p
            })
            .collect();
        old.set_pending(pending);
        let new = self.update(spec)?;
        let now = crate::deployment::now_secs();
        new.mutate_state(|s| {
            if restart {
                s.restart_nonce = s.restart_nonce.saturating_add(1);
            }
            for (id, revision) in &stamped {
                s.revisions.insert(id.clone(), revision.clone());
            }
            // A retained (stopped) replica was booted from the old template
            // unless its revision says otherwise.
            for id in s.suspended.clone() {
                s.revisions.entry(id).or_insert_with(|| old_revision.clone());
            }
        });
        let revision = new.current_revision();
        for b in &adopted {
            b.set_revision(Some(revision.clone()));
        }
        new.mutate_state(|s| {
            for b in &adopted {
                s.revisions.insert(b.sandbox_id.clone(), revision.clone());
            }
        });
        let strategy = new.spec.effective_rollout().strategy;
        new.mutate_state(|s| {
            s.rollout_progress = Some(crate::deployment::RolloutProgress::new(revision, strategy, now));
        });
        tracing::info!(
            deployment = %new.spec.id,
            from = %old_revision,
            to = %new.current_revision(),
            strategy = strategy.as_str(),
            "rolling replacement started",
        );
        new.scale_signal.notify_one();
        Some(new)
    }

    /// Why `deployment_id`'s rolling rollout is paused, when it is: the
    /// progress deadline passed with neither an old replica retired nor a new
    /// one ready. `None` while it progresses, once it completes, and for an
    /// unknown id. For alerting.
    #[allow(dead_code)] // read by the alerting plugin
    pub fn rollout_stall_reason(&self, deployment_id: &str) -> Option<String> {
        self.get(deployment_id)?.rollout_stall_reason()
    }

    pub fn remove(&self, id: &str) -> Option<Arc<Deployment>> {
        let removed = self.get(id)?;
        if self.retirement_frozen(id) {return None;}
        if removed.state().create_attempts.iter().any(|a| a.allocation.is_some()) {return None;}
        if removed.spec.discovery.is_some() {
            self.fence_discovery_removals(&removed, &[]);
        }
        self.install(None, id);
        Some(removed)
    }

    /// Install or remove one deployment, updating the route index with it.
    ///
    /// Copy-on-write, so readers stay lock-free. The cost is one map allocation
    /// and a refcount bump per entry — *not* a deep copy of every deployment's
    /// routes and a re-sort of the whole index, which is what made the marginal
    /// cost of a create grow with the size of the fleet.
    ///
    /// Not atomic against a concurrent writer, which is fine: the admin API is
    /// the only writer of the deployment set, and it is a single service. The
    /// two `store`s are ordered deployments-then-routes so a request that
    /// resolves an id always finds it — the reverse order has a window where the
    /// index names a deployment the map does not yet hold.
    pub(crate) fn publish(&self, deployment: Arc<Deployment>) {
        if self.retirement_frozen(&deployment.spec.id) {return;}
        self.install(Some(deployment.clone()), &deployment.spec.id);
    }

    fn install(&self, deployment: Option<Arc<Deployment>>, id: &str) {
        let current = self.deployments.load();
        let previous = current.get(id).cloned();

        let mut next = (**current).clone();
        match &deployment {
            Some(d) => next.insert(Arc::from(id), d.clone()),
            None => next.remove(id),
        };

        let routes = self.routes.load().updated(
            id,
            previous.as_ref().map(|d| d.spec.routes.as_slice()),
            deployment.as_ref().map(|d| d.spec.routes.as_slice()),
        );

        self.deployments.store(Arc::new(next));
        self.routes.store(Arc::new(routes));
    }

    /// Where per-deployment state files live: `app-lb-state.json` →
    /// `app-lb-state.d/`. Derived rather than separately configured so there is
    /// still one knob to point at a data directory.
    pub fn state_dir(&self) -> PathBuf {
        crate::fleet_store::registry_dir(&self.persist_path)
    }

    /// Cleanup must inspect a fenced record even when startup did not restore
    /// it to the serving registry. This never reopens routing or allocation.
    pub(crate) fn lifecycle_deployment(&self, id: &str) -> std::io::Result<Option<Arc<Deployment>>> {
        if let Some(deployment) = self.get(id) { return Ok(Some(deployment)); }
        self.records.get(&state_key(id))?.map(|(bytes, _)| {
            let record: StoredDeployment = serde_json::from_slice(&bytes)?;
            if record.spec.id != id {
                return Err(std::io::Error::other("deployment lifecycle identity mismatch"));
            }
            let deployment = Arc::new(Deployment::new(record.spec));
            deployment.set_state(record.state);
            Ok(deployment)
        }).transpose()
    }

    /// Tombstone admission requires a durable owner, not merely a RAM spec.
    pub(crate) fn disk_owner_persisted(&self, spec: &DeploymentSpec, suspended: Option<&str>) -> bool {
        if self.fleet.is_some() && self.lifecycle_pg.as_ref().and_then(|pg|
            pg.get("deployments", &state_key(&spec.id)).ok().flatten())
            .and_then(|(bytes, _)| serde_json::from_slice::<StoredDeployment>(&bytes).ok())
            .is_none_or(|record| record.spec != *spec) {
            return false;
        }
        self.records.get(&state_key(&spec.id)).ok().flatten()
            .and_then(|(bytes, _)| serde_json::from_slice::<StoredDeployment>(&bytes).ok())
            .is_some_and(|record| record.spec == *spec
                && suspended.is_none_or(|id| record.state.suspended.iter().any(|s| s == id)))
    }

    /// Write one deployment's file. O(1) in fleet size, which is the point: a
    /// fleet of agent sandboxes registers and deregisters constantly, and
    /// rewriting every spec on each change made a create storm quadratic.
    pub fn persist_one(&self, id: &str) -> std::io::Result<()> {
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(d) = self.get(id) else {
            // Another host's deployment is never this host's to delete.
            if self.foreign.load().contains_key(id) {
                return Ok(());
            }
            return self.forget(id);
        };
        self.persist_snapshot_inner(&d, &d.state())
    }

    /// Persist an explicit next state without publishing it to request routing.
    /// Used by uncordon so a failed disk write can never briefly admit traffic.
    pub fn persist_snapshot(
        &self,
        deployment: &Deployment,
        state: &DeploymentState,
    ) -> std::io::Result<()> {
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.persist_snapshot_inner(deployment, state)
    }

    fn persist_snapshot_inner(
        &self,
        deployment: &Deployment,
        state: &DeploymentState,
    ) -> std::io::Result<()> {
        if self.deployment_tombstones.excludes(&deployment.spec.id) {
            return Err(std::io::Error::other("deployment is tombstoned"));
        }
        crate::disks::backups::pin_restore(self, &deployment.spec).map_err(std::io::Error::other)?;
        for rollout in &state.rollouts {
            crate::disks::backups::pin_restore(self, &rollout.spec).map_err(std::io::Error::other)?;
            if let Some(prepared) = &rollout.prepared {
                crate::disks::backups::pin_restore(self, prepared).map_err(std::io::Error::other)?;
            }
        }
        if let Some(handoff) = &state.route_handoff {
            crate::disks::backups::pin_restore(self, &handoff.staged_spec).map_err(std::io::Error::other)?;
        }
        if let Some(image)=deployment.spec.vm.as_ref().and_then(|vm|vm.image.as_deref()).filter(|name|crate::images::is_catalog_name(name)) {
            self.image_tombstones.reference(&deployment.spec,image).map_err(std::io::Error::other)?;
        }
        if state.company_deleted_at.is_none() {
            self.company_deletions.reference_backups(&deployment.spec).map_err(std::io::Error::other)?;
        }
        let record = StoredDeployment {
            spec: deployment.spec.clone(),
            state: state.clone(),
        };
        let json = serde_json::to_vec_pretty(&record)?;
        let key = state_key(&deployment.spec.id);
        // The fleet first: a write it refuses must not land here either, or
        // this host would restart into a record the fleet never agreed to.
        // Only when the fleet half changed, though: most persists are this
        // host's own bookkeeping (create attempts, suspensions, rollouts),
        // which must keep working while the fleet store is away.
        if let Some(fleet) = &self.fleet {
            let half = fleet_half(&json)?;
            let unchanged = fleet.get(&key)?.is_some_and(|(current, _)| current == half);
            if !unchanged {
                fleet.put(&key, &half, Expect::Any)?;
            }
        }
        // Durable: fsynced, renamed into place, and the directory synced after,
        // so a successful drain cannot disappear after a host crash and
        // silently reopen traffic on restart.
        self.records.put(&key, &json, Expect::Any)?;
        Ok(())
    }

    /// Remove the live copy only after a durable explicit tombstone retained it.
    /// Caller holds the registry writer; no child cleanup occurs here.
    pub fn detach_tombstoned(&self, id: &str) -> std::io::Result<()> {
        let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.deployment_tombstones.get(id).map_err(std::io::Error::other)?
            .ok_or_else(|| std::io::Error::other("deployment tombstone missing"))?;
        // Each host retains its own runtime history before removing its live
        // copy. The shared admission holds only the admitting host's state.
        if let Some((bytes,_)) = self.records.get(&state_key(id))? {
            let key = format!("{:x}",Sha256::digest(&bytes));
            if self.retired.get(&key)?.is_none() { self.retired.put(&key,&bytes,Expect::Absent)?; }
        }
        if let Some(fleet) = &self.fleet { fleet.delete(&state_key(id), Expect::Any)?; }
        self.records.delete(&state_key(id), Expect::Any)?;
        self.install(None, id);
        Ok(())
    }

    pub fn erase_tombstoned_history(&self, id: &str, now: u64) -> std::io::Result<()> {
        let _persist = self.persist_lock.lock().unwrap_or_else(|e|e.into_inner());
        let record=self.deployment_tombstones.get(id).map_err(std::io::Error::other)?
            .ok_or_else(||std::io::Error::other("deployment tombstone missing"))?;
        if now < record.purge_after || self.records.get(&state_key(id))?.is_some() {
            return Err(std::io::Error::other("deployment history is still retained"));
        }
        for entry in self.retired.list()? {
            let saved:StoredDeployment=serde_json::from_slice(&entry.body?)?;
            if saved.spec.id == id {
                if saved.spec.account_id.as_deref()!=Some(record.account_id.as_str()) || saved.spec.namespace!=record.namespace {
                    return Err(std::io::Error::other("retired deployment ownership conflicts"));
                }
                self.retired.delete(&entry.key,Expect::Any)?;
            }
        }
        Ok(())
    }

    /// Archive before unlinking, then remove the in-memory registration. Unlike
    /// ordinary removal this preserves correlated receipts. The caller must
    /// hold the registry/lifecycle guards and verify empty runtime/disk inventories.
    pub fn archive_and_remove(&self, deployment: &Deployment) -> std::io::Result<()> {
        self.archive_record(deployment)?;
        self.forget(&deployment.spec.id)?;
        self.install(None, &deployment.spec.id);
        Ok(())
    }

    /// Save the exact spec and completed history outside the startup registry.
    /// Content addressing makes retries idempotent without rewriting old reports.
    /// Caller holds the registry and lifecycle guards through record removal.
    fn archive_record(&self, deployment: &Deployment) -> std::io::Result<()> {
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.persist_snapshot_inner(deployment, &deployment.state())?;
        let Some((bytes, _)) = self.records.get(&state_key(&deployment.spec.id))? else {
            return Err(std::io::Error::other("deployment record vanished before it could be archived"));
        };
        let key = format!("{:x}", Sha256::digest(&bytes));
        match self.retired.put(&key, &bytes, Expect::Absent) {
            Ok(_) => Ok(()),
            Err(crate::fleet_store::StoreError::Conflict { .. }) => {
                match self.retired.get(&key)? {
                    Some((existing, _)) if existing == bytes => Ok(()),
                    _ => Err(std::io::Error::other("retired record archive content mismatch")),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Drop one deployment's file. A missing file is success — deregistering
    /// something that was never persisted is not an error.
    pub fn forget(&self, id: &str) -> std::io::Result<()> {
        if self.foreign.load().contains_key(id) {
            return Err(std::io::Error::other(
                "this deployment is placed on another fleet host; deregister it there",
            ));
        }
        if self.retirement_frozen(id) {
            return Err(std::io::Error::other("retirement preserves the deployment record"));
        }
        if let Some(fleet) = &self.fleet {
            fleet.delete(&state_key(id), Expect::Any)?;
        }
        self.records.delete(&state_key(id), Expect::Any)?;
        Ok(())
    }

    /// Delete state files that no live deployment claims, and report how many.
    ///
    /// The leak this closes is narrow: a deregistration whose [`forget`] failed
    /// leaves a file behind, and the next start reads it and resurrects the
    /// deployment. Sweeping at startup catches that.
    ///
    /// **Refuses to run if the preceding [`load`] skipped anything.** A file is
    /// skipped when its spec no longer validates — which a validation change can
    /// cause for a spec that was fine when written — and that file is the
    /// operator's only copy. Deleting it would turn a warning into data loss, so
    /// the sweep stands down and says so instead.
    ///
    /// [`forget`]: Self::forget
    /// [`load`]: Self::load
    pub fn sweep_orphan_state(&self) -> std::io::Result<usize> {
        if self.load_skipped.load(std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                "not sweeping orphaned state files: the last load skipped at least one, \
                 and an unreadable file is still somebody's only copy of a spec",
            );
            return Ok(0);
        }
        let wanted: std::collections::HashSet<String> = self
            .deployments()
            .keys()
            .map(|id| state_key(id))
            .collect();
        let mut removed = 0;
        for entry in self.records.list()? {
            if !wanted.contains(&entry.key) {
                let record: StoredDeployment = serde_json::from_slice(&entry.body?)?;
                if self.retirement_frozen(&record.spec.id) { continue; }
                tracing::info!(file = %entry.location, "removing orphaned deployment state file");
                self.records.delete(&entry.key, Expect::Any)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Load persisted deployments. Nothing on disk is a normal first run.
    ///
    /// Reads the state directory, importing the legacy single file first if one
    /// is present. The filename is only a storage key — the id comes from the
    /// spec inside — so a file whose name was mangled by encoding still loads
    /// under the right id.
    pub fn load(&self) -> std::io::Result<usize> {
        self.migrate_legacy_file()?;

        // Startup restores an in-memory snapshot before serving or running
        // controllers. Survey shared deletion keys once, not three WAN reads
        // per deployment. A live reload still uses the per-write fences.
        let entries = self.entries()?;
        let cold = self.lifecycle_pg.is_some() && self.deployments().is_empty();
        let _lease = if cold {
            Some(self.retirement_gate.try_read().map_err(std::io::Error::other)?)
        } else { None };
        let deletions = if cold { self.deletions() } else { Deletions::Local };
        if matches!(deletions, Deletions::Unknown) {
            return Err(std::io::Error::other("cannot verify deployment deletions during startup"));
        }
        let mut loaded = 0;
        let mut skipped = false;
        let mut foreign = HashMap::new();
        // A stray `.json.tmp` from an interrupted write is never listed.
        for entry in entries {
            let bytes = match entry.body {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(path = %entry.location, error = %e, "unreadable state file");
                    skipped = true;
                    continue;
                }
            };
            let mut record: StoredDeployment = match serde_json::from_slice(&bytes) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(path = %entry.location, error = %e, "unparseable state file");
                    skipped = true;
                    continue;
                }
            };
            // A file written before secret references carried a namespace
            // gets them bound to the deployment's, which is the only thing
            // they could ever have meant.
            record.spec.normalize();
            // Persisted state predates any validation change; skip bad entries
            // rather than refusing to start.
            if let Err(e) = record.spec.validate_stored() {
                tracing::warn!(id = %record.spec.id, error = %e, "skipping invalid persisted deployment");
                skipped = true;
                continue;
            }
            // Another host's: kept for listing, never run here.
            if !self.placed_here(&record.spec) {
                foreign.insert(record.spec.id.clone(), Arc::new(record.spec));
                continue;
            }
            // Reload cannot replace a local freeze with an older disk image.
            if self.frozen_in(&deletions, &record.spec.id) {loaded += 1; continue;}
            let d = if cold { self.install_spec(record.spec) } else { self.upsert(record.spec) };
            d.set_state(record.state);
            if let Some(handoff) = d.state().route_handoff.clone()
                && handoff.phase != RouteHandoffPhase::Committed
            {
                // Preparation survives restart as intent only. The fresh Router
                // has a new boot id and must obtain a coherent fresh snapshot.
                self.staged.lock().unwrap_or_else(|e| e.into_inner()).insert(
                    d.spec.id.clone(), Arc::new(Deployment::new(handoff.staged_spec)));
            }
            loaded += 1;
        }
        self.load_skipped
            .store(skipped, std::sync::atomic::Ordering::Relaxed);
        if !foreign.is_empty() {
            tracing::info!(
                count = foreign.len(),
                "fleet deployments placed on other hosts: kept and listed, never run here"
            );
        }
        self.set_foreign(foreign);
        Ok(loaded)
    }

    /// The records to load. On a single server, this host's files. In fleet
    /// mode, the fleet's records, each with this host's state for it from its
    /// own file (none for a deployment this host has never held). A local file
    /// the fleet no longer has is not listed, so the orphan sweep removes it.
    fn entries(&self) -> std::io::Result<Vec<crate::fleet_store::Entry>> {
        let Some(fleet) = &self.fleet else {
            return self.records.list();
        };
        let mut out = Vec::new();
        for entry in fleet.list()? {
            let body = entry.body.and_then(|fleet_bytes| {
                let host = self.records.get(&entry.key)?.map(|(b, _)| b);
                merge_halves(&fleet_bytes, host.as_deref())
            });
            out.push(crate::fleet_store::Entry {
                key: entry.key,
                location: entry.location,
                body,
            });
        }
        Ok(out)
    }

    /// Import a pre-directory `app-lb-state.json`, then move it aside.
    ///
    /// Works on the host's files directly, whatever backs [`Self::records`]:
    /// the legacy file only ever existed on a single server's disk.
    ///
    /// Renamed rather than deleted so a downgrade still has the data, and so a
    /// second start cannot re-import specs that have since been edited or
    /// deregistered — which would resurrect deleted deployments.
    fn migrate_legacy_file(&self) -> std::io::Result<()> {
        let bytes = match std::fs::read(&self.persist_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let specs: Vec<DeploymentSpec> = serde_json::from_slice(&bytes)?;
        let dir = self.state_dir();
        std::fs::create_dir_all(&dir)?;
        for spec in &specs {
            let record = StoredDeployment {
                spec: spec.clone(),
                state: DeploymentState::default(),
            };
            let path = dir.join(state_file_name(&spec.id));
            // Never clobber: if the directory already has an entry it is newer
            // than this file, which is only here because an earlier rename
            // failed.
            if path.exists() {
                continue;
            }
            std::fs::write(&path, serde_json::to_vec_pretty(&record)?)?;
        }
        let aside = self.persist_path.with_extension("json.migrated");
        std::fs::rename(&self.persist_path, &aside)?;
        tracing::info!(
            count = specs.len(),
            from = %self.persist_path.display(),
            to = %dir.display(),
            "migrated deployment state to per-deployment files",
        );
        Ok(())
    }
}

pub fn spec_fingerprint(spec: &DeploymentSpec) -> std::io::Result<String> {
    let mut intent = spec.clone();
    intent.normalize();
    // Discovery refreshes membership independently of the operator's route
    // intent. They must not invalidate an otherwise identical handoff retry.
    if intent.discovery.is_some() { intent.upstreams.clear(); }
    let bytes = serde_json::to_vec(&intent).map_err(std::io::Error::other)?;
    Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
}

fn validate_handoff(flat: &DeploymentSpec, regional: &DeploymentSpec) -> Result<(), String> {
    if regional.validate().is_err() { return Err("staged regional spec is invalid".into()); }
    let Some(predecessor) = flat.discovery.as_ref() else { return Err("predecessor must be discovery-backed".into()); };
    if predecessor.regional.is_some() || flat.gateway.is_some() {
        return Err("predecessor must use flat discovery routing".into());
    }
    let Some(discovery) = regional.discovery.as_ref() else { return Err("staged spec requires discovery".into()); };
    if discovery.region.is_none() || discovery.regional.is_none() || discovery.source.is_none() {
        return Err("staged spec requires explicit regional scope, authority and peer authentication".into());
    }
    let mut expected = flat.clone();
    expected.upstreams = regional.upstreams.clone();
    let allowed = expected.discovery.as_mut().unwrap();
    allowed.region = discovery.region.clone();
    allowed.regional = discovery.regional.clone();
    if expected != *regional {
        return Err("handoff must preserve authority, credentials, service identity and non-routing configuration".into());
    }
    Ok(())
}

/// Every local record's fleet half, to seed an empty fleet store from this
/// host. A record that will not parse is left out (and stays on disk): the
/// load that follows reports it, as it would on a single server.
pub fn fleet_seed(state_path: &std::path::Path) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let records = FileCollection::new(
        crate::fleet_store::registry_dir(state_path),
        ".json",
        FileOptions::SYNCED,
    );
    let mut out = Vec::new();
    for entry in records.list()? {
        match entry.body.and_then(|b| fleet_half(&b)) {
            Ok(half) => out.push((entry.key, half)),
            Err(e) => tracing::warn!(path = %entry.location, error = %e, "not seeding an unreadable deployment record"),
        }
    }
    Ok(out)
}

/// One deployment's on-disk record: its spec, plus the runtime state that has
/// to outlive a restart but is not something the operator writes.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct StoredDeployment {
    spec: DeploymentSpec,
    #[serde(default)]
    state: DeploymentState,
}

/// A filename for a deployment id.
///
/// Ids are only required to be non-empty, so one may contain `/`, `..`, or a
/// leading dot — all of which would escape or hide the state directory.
/// Everything outside `[A-Za-z0-9_-]` is percent-escaped, including `.` and `%`
/// itself, which keeps the encoding injective: two different ids can never
/// collide on one file. It is deliberately not reversible — the id is read back
/// from the spec inside the file, so the name is a key and nothing more.
fn state_file_name(id: &str) -> String {
    let mut out = state_key(id);
    out.push_str(".json");
    out
}

/// The store key for a deployment id: [`state_file_name`] without `.json`.
fn state_key(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for b in id.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Whether a VM-template change from `old` to `new` can be rolled in place
/// ([`Registry::roll`]) instead of rebuilding the pool from scratch.
///
/// Both must be ordinary VM pools on the same runtime. Everything else keeps
/// the historical replace-and-tear-down path:
/// * a change of backend kind (VM ⇄ static upstreams, site or tunnel) — the
///   old backends are not replicas of anything the new spec describes;
/// * a driver change — old replicas live on a different runtime;
/// * `vm.workspace` and `idle_action: suspend` — their teardown captures
///   single-writer state before the next replica may boot, which that path
///   already sequences (a workspace fence, a stateful capture).
///
/// A libvirt pool rolls like any other under the same rule. Its replicas each
/// own a disk overlay, so a rolled replica is a new VM (new id, new subdomain)
/// and the old one's overlay goes with it — exactly what the rebuild path does
/// to it too, minus the capacity gap. A libvirt pool whose disk is meant to
/// outlive an idle period is excluded by the same `idle_action: suspend` rule,
/// and `vm.workspace` is refused for libvirt at validation.
pub fn rolls_in_place(old: &DeploymentSpec, new: &DeploymentSpec) -> bool {
    use crate::config::IdleAction;
    let plain = |s: &DeploymentSpec| {
        s.is_managed()
            && s.vm.as_ref().is_some_and(|vm| vm.workspace.is_none())
            && s.scaling.idle_action != IdleAction::Suspend
    };
    plain(old) && plain(new) && old.driver() == new.driver()
}

/// Whether moving from `old` to `new` needs a new pool: the admin API's
/// rule (a different VM template or upstream list), except that a pull
/// filling in `vm.image` for an unchanged artifact is the same template. Each
/// host pulls for itself, so a peer's pull must not recycle this host's pool.
fn rebuilds(old: &DeploymentSpec, new: &DeploymentSpec) -> bool {
    if old.upstreams != new.upstreams || old.artifact != new.artifact {
        return true;
    }
    let pulled_from = |s: &DeploymentSpec| s.artifact.is_some();
    let template = |s: &DeploymentSpec| {
        s.vm.clone().map(|mut vm| {
            if pulled_from(s) {
                vm.image = None;
            }
            vm
        })
    };
    if pulled_from(old) {
        template(old) != template(new)
    } else {
        old.vm != new.vm
    }
}

/// The image a deployment runs from bytes that exist only on its host: a VM
/// image that app-lb built (`build`, not a pulled `artifact` or a hand-placed
/// image) with no published copy recorded.
pub(crate) fn host_only_image(spec: &DeploymentSpec) -> Option<&str> {
    if spec.build.is_none() || spec.artifact.is_some() || spec.site.is_some() {
        return None;
    }
    let vm = spec.vm.as_ref()?;
    if vm.image_artifact.is_some() {
        return None;
    }
    vm.image.as_deref().filter(|name| crate::images::is_catalog_name(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An image built before names carried their digest, then published: the
    /// record must survive a restart, and be writable by whoever read it,
    /// without letting a new spec claim such a name for bytes of its own.
    #[test]
    fn a_published_image_with_an_old_name_loads_and_can_be_edited() {
        let spec = |ns: &str, digest: &str| -> DeploymentSpec {
            serde_json::from_value(serde_json::json!({
                "id": "api", "namespace": ns, "routes": [],
                "build": {"repo": "https://git.example/x.git"},
                "vm": {"driver": "firecracker", "port": 8080, "image": "api-0123456789ab",
                       "image_artifact": {"store": "https://art.example", "ref": digest, "image_name": "api-0123456789ab"}}
            })).unwrap()
        };
        let held = spec("team-a", &"a".repeat(64));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let r = Registry::new(path.clone());
        assert!(r.validate_submitted(&held).is_err(), "nothing recorded yet");
        r.upsert(held.clone());
        r.persist_one("api").unwrap();
        assert!(r.validate_submitted(&held).is_ok());
        assert!(r.validate_submitted(&spec("team-a", &"b".repeat(64))).is_err(), "other bytes");
        assert!(r.validate_submitted(&spec("team-b", &"a".repeat(64))).is_err(), "another namespace");

        let reloaded = Registry::new(path);
        reloaded.load().unwrap();
        assert!(reloaded.get("api").is_some(), "a restart must not drop it");
    }

    /// Only an image a deployment of the namespace on another host cannot get
    /// otherwise is worth an upload nobody asked for.
    #[test]
    fn a_host_only_image_is_wanted_by_its_own_namespace_elsewhere() {
        let spec = |id: &str, ns: &str, extra: serde_json::Value| -> DeploymentSpec {
            let mut v = serde_json::json!({"id": id, "namespace": ns, "routes": [],
                "vm": {"driver": "firecracker", "port": 8080, "image": "api-0123456789ab"}});
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            serde_json::from_value(v).unwrap()
        };
        let build = serde_json::json!({"build": {"repo": "https://git.example/x.git"}});
        let dir = tempfile::tempdir().unwrap();
        let r = Registry::new(dir.path().join("state.json"));
        let source = spec("api", "team-a", build.clone());
        assert!(!r.wanted_elsewhere(&source));
        r.set_foreign_for_test(vec![spec("copy", "team-b", serde_json::json!({}))]);
        assert!(!r.wanted_elsewhere(&source), "another namespace never triggers a publish");
        r.set_foreign_for_test(vec![spec("copy", "team-a", serde_json::json!({}))]);
        assert!(r.wanted_elsewhere(&source));
        assert!(!r.wanted_elsewhere(&spec("api", "team-a", serde_json::json!({}))), "not built here");
    }

    use crate::config::{DiscoverySpec, HealthCheck, RouteRule, ScalingPolicy, VmSpec};
    use crate::config::Driver;
    use std::path::Path;

    fn spec(id: &str, routes: Vec<RouteRule>) -> DeploymentSpec {
        DeploymentSpec { tunnel: None, rollout: Default::default(),
            source_allowlist: None,
            placement: None,
            ingress: None,
            account_id: None,
            user_id: None,
            namespace: "default".into(),
            resource_tags: Vec::new(),
            feed: None,
            id: id.into(),
            routes,
            vm: Some(VmSpec {
                private_network: None,
                company_policy: None,
                correlated_creates: false,
                image_artifact: None,
                env_from: vec![],
                workspace_archive: None,
                image_download_url: None,
                image_size_bytes: None,
                image_sha256: None,
                driver: Driver::Firecracker,
                image: None,
                rootfs: Default::default(),
                port: 8080,
                start_command: None,
                size_class: None,
                disk_size_gb: None,
                working_directory: None,
                env_vars: None,
                setup_hooks: None,
                open_ports: vec![],
                mounts: vec![],
                workspace: None,
                ttl_seconds: 3600,
            }),
            scaling: ScalingPolicy::default(),
            maintenance: false,
            behaviour_scoring: None,
            health: HealthCheck::default(),
            upstreams: vec![],
            discovery: None,
            gateway: None,
            build: None,
            artifact: None,
            site: None,
            update: None,
            auth: None,
        }
    }

    fn static_spec(id: &str, routes: Vec<RouteRule>, upstreams: &[&str]) -> DeploymentSpec {
        DeploymentSpec { tunnel: None, rollout: Default::default(),
            source_allowlist: None,
            placement: None,
            ingress: None,
            account_id: None,
            user_id: None,
            namespace: "default".into(),
            resource_tags: Vec::new(),
            feed: None,
            id: id.into(),
            routes,
            vm: None,
            scaling: ScalingPolicy::default(),
            maintenance: false,
            behaviour_scoring: None,
            health: HealthCheck::default(),
            upstreams: upstreams.iter().map(|s| s.to_string()).collect(),
            discovery: None,
            gateway: None,
            build: None,
            artifact: None,
            site: None,
            update: None,
            auth: None,
        }
    }

    fn regional_spec(flat: &DeploymentSpec, boot_id: &str) -> (DeploymentSpec, crate::regional::Snapshot) {
        let mut staged = flat.clone();
        staged.upstreams.clear();
        staged.discovery = Some(serde_json::from_value(serde_json::json!({
            "service_id":"svc", "region":"eu1",
            "source":{"url":"https://control.example/discovery","auth":{"secret":"discovery"}},
            "regional":{"gateway_id":"eu","backend_server_id":"host-eu","environment":"prod","auth":{"secret":"peer"}}
        })).unwrap());
        let snapshot = serde_json::from_value(serde_json::json!({
            "protocolVersion":1,"serviceId":"svc","environment":"prod","region":"eu1","gatewayId":"eu",
            "bootId":boot_id,"version":7,"operationId":"handoff-1","phase":"bake","proposalGeneration":1,
            "activeGeneration":1,"drainTarget":null,"closedThroughGeneration":0,
            "policies":[{"generation":1,"policy":{"version":1,"regions":[{"region":"eu1","weight":1,
                "gateways":[{"id":"eu","backendServerId":"host-eu","url":"https://eu.example"}]}]}}],
            "endpoints":[]
        })).unwrap();
        (staged, snapshot)
    }

    fn handoff_flat_spec() -> DeploymentSpec {
        let mut flat = static_spec("app", vec![host("app.example")], &["127.0.0.1:8000"]);
        let (regional, _) = regional_spec(&flat, "unused");
        flat.discovery = regional.discovery;
        let discovery = flat.discovery.as_mut().unwrap();
        discovery.region = None;
        discovery.regional = None;
        flat
    }

    #[test]
    fn staged_handoff_keeps_flat_selection_then_commits_without_invalidating_held_requests() {
        let state_file = scratch("route-handoff");
        let registry = Registry::new(&state_file);
        let flat = registry.upsert(handoff_flat_spec());
        let held = flat.backends()[0].try_hold().unwrap();
        let fingerprint = spec_fingerprint(&flat.spec).unwrap();
        let temporary = crate::regional::Router::new();
        let (staged_spec, _) = regional_spec(&flat.spec, &temporary.boot_id);
        let first = registry.prepare_handoff("handoff-1", &fingerprint, staged_spec.clone()).unwrap();
        assert_eq!(first.phase, RouteHandoffPhase::Preparing);
        assert!(Arc::ptr_eq(&registry.route(Some("app.example"), "/").unwrap(), &flat));
        assert_eq!(registry.prepare_handoff("handoff-1", &fingerprint, staged_spec.clone()).unwrap(), first);
        let mut conflict = staged_spec.clone(); conflict.maintenance = true;
        assert!(matches!(registry.prepare_handoff("handoff-1", &fingerprint, conflict), Err(HandoffError::Conflict(_))));
        assert!(registry.cancel_handoff("app", "another-operation").is_err());
        registry.cancel_handoff("app", "handoff-1").unwrap();
        registry.cancel_handoff("app", "handoff-1").unwrap();
        assert!(registry.staged("app").is_none());
        assert_eq!(flat.backends()[0].in_flight(), 1);
        let reloaded = Registry::new(&state_file);
        reloaded.load().unwrap();
        assert!(reloaded.inspect_handoff("app").is_none());
        assert!(reloaded.route(Some("app.example"), "/").unwrap().regional.is_none());
        registry.prepare_handoff("handoff-1", &fingerprint, staged_spec).unwrap();

        let staged = registry.staged("app").unwrap();
        let router = staged.regional.as_ref().unwrap();
        let (_, snapshot) = regional_spec(&flat.spec, &router.boot_id);
        router.apply(snapshot, staged.spec.discovery.as_ref().unwrap().regional.as_ref().unwrap(), "svc", "eu1",
            vec![Arc::new(crate::deployment::VmBackend::for_upstream("127.0.0.1:9000".into()))]).unwrap();
        assert!(registry.cancel_handoff("app", "handoff-1").is_err());
        registry.mark_handoff_prepared("app").unwrap();
        registry.commit_handoff("app", "handoff-1").unwrap();
        assert!(registry.cancel_handoff("app", "handoff-1").is_err());
        let selected = registry.route(Some("app.example"), "/").unwrap();
        assert!(selected.regional.is_some());
        assert_eq!(flat.backends()[0].in_flight(), 1, "held predecessor keeps its own Arc and counter");
        assert!(!flat.backends()[0].try_acquire(), "a request holding the old route cannot start new work");
        assert!(registry.discovery_backends("app").iter().any(|b| b.peer == "127.0.0.1:8000" && b.in_flight() == 1));
        drop(held);
        assert_eq!(flat.backends()[0].in_flight(), 0);
        assert!(!registry.discovery_backends("app").iter().any(|b| b.peer == "127.0.0.1:8000"));

        let restarted = Registry::new(&state_file);
        assert_eq!(restarted.load().unwrap(), 1);
        let recovered = restarted.route(Some("app.example"), "/").unwrap();
        assert!(recovered.regional.is_some());
        assert!(recovered.regional.as_ref().unwrap().preparation(true).is_none(),
            "restart must not fabricate the old boot's preparation evidence");
        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    #[test]
    fn handoff_requires_healthy_active_policy_and_current_boot() {
        let path = scratch("handoff-policy");
        let registry = Registry::new(&path);
        let flat = registry.upsert(handoff_flat_spec());
        let (spec, _) = regional_spec(&flat.spec, "unused");
        registry.prepare_handoff("handoff-1", &spec_fingerprint(&flat.spec).unwrap(), spec).unwrap();
        let staged = registry.staged("app").unwrap();
        let router = staged.regional.as_ref().unwrap();
        let (_, mut snapshot) = regional_spec(&flat.spec, &router.boot_id);
        let regional = staged.spec.discovery.as_ref().unwrap().regional.as_ref().unwrap();
        let backend = Arc::new(crate::deployment::VmBackend::for_upstream("127.0.0.1:9000".into()));
        snapshot.active_generation = None;
        router.apply(snapshot.clone(), regional, "svc", "eu1", vec![backend.clone()]).unwrap();
        assert!(registry.mark_handoff_prepared("app").is_err(), "prepared alone does not permit cutover");
        snapshot.active_generation = Some(1);
        snapshot.version += 1;
        backend.set_healthy(false);
        router.apply(snapshot, regional, "svc", "eu1", vec![backend.clone()]).unwrap();
        assert!(registry.mark_handoff_prepared("app").is_err(), "adopted alone does not permit cutover");
        backend.set_healthy(true);
        registry.mark_handoff_prepared("app").unwrap();
        backend.set_healthy(false);
        assert!(registry.commit_handoff("app", "handoff-1").is_err(), "commit rechecks readiness");
        let restarted = Registry::new(&path);
        assert_eq!(restarted.load().unwrap(), 1);
        assert!(restarted.commit_handoff("app", "handoff-1").is_err());
        let recovered = restarted.staged("app").unwrap();
        let new_router = recovered.regional.as_ref().unwrap();
        assert_ne!(new_router.boot_id, router.boot_id);
        let (_, snapshot) = regional_spec(&flat.spec, &new_router.boot_id);
        backend.set_healthy(true);
        new_router.apply(snapshot, regional, "svc", "eu1", vec![backend]).unwrap();
        assert!(restarted.commit_handoff("app", "handoff-1").is_err(), "fresh snapshot cannot reuse an old boot receipt");
        restarted.mark_handoff_prepared("app").unwrap();
        restarted.commit_handoff("app", "handoff-1").unwrap();
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn handoff_failed_persistence_is_not_acknowledged_by_retry() {
        let path = scratch("handoff-write-failure");
        let registry = Registry::new(&path);
        let flat = registry.upsert(handoff_flat_spec());
        let fingerprint = spec_fingerprint(&flat.spec).unwrap();
        let (spec, _) = regional_spec(&flat.spec, "unused");
        registry.fail_after_rename.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(registry.prepare_handoff("handoff-1", &fingerprint, spec.clone()), Err(HandoffError::Io(_))));
        assert!(registry.inspect_handoff("app").is_none());
        assert!(registry.staged("app").is_none());
        registry.prepare_handoff("handoff-1", &fingerprint, spec).unwrap();
        let staged = registry.staged("app").unwrap();
        let router = staged.regional.as_ref().unwrap();
        let (_, snapshot) = regional_spec(&flat.spec, &router.boot_id);
        router.apply(snapshot, staged.spec.discovery.as_ref().unwrap().regional.as_ref().unwrap(), "svc", "eu1",
            vec![Arc::new(crate::deployment::VmBackend::for_upstream("127.0.0.1:9000".into()))]).unwrap();
        registry.fail_after_rename.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(registry.mark_handoff_prepared("app"), Err(HandoffError::Io(_))));
        assert_eq!(registry.inspect_handoff("app").unwrap().phase, RouteHandoffPhase::Preparing);
        registry.mark_handoff_prepared("app").unwrap();
        registry.fail_after_rename.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(registry.commit_handoff("app", "handoff-1"), Err(HandoffError::Io(_))));
        assert!(Arc::ptr_eq(&registry.get("app").unwrap(), &flat));
        assert!(staged.state().route_handoff.is_none());
        assert_eq!(registry.inspect_handoff("app").unwrap().phase, RouteHandoffPhase::Prepared);
        // Rename may have happened before the I/O error. Restart recovers the
        // selected intent but cannot route from a prior boot's cached policy.
        let restarted = Registry::new(&path);
        restarted.load().unwrap();
        assert!(restarted.get("app").unwrap().regional.as_ref().unwrap().preparation(true).is_none());
        registry.commit_handoff("app", "handoff-1").unwrap();
        assert_eq!(registry.commit_handoff("app", "handoff-1").unwrap().phase, RouteHandoffPhase::Committed);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn handoff_preserves_authority_and_non_routing_intent_but_not_cached_membership() {
        let flat = handoff_flat_spec();
        let (regional, _) = regional_spec(&flat, "unused");
        validate_handoff(&flat, &regional).unwrap();
        let mut refreshed = flat.clone();
        refreshed.upstreams = vec!["127.0.0.1:8001".into()];
        assert_eq!(spec_fingerprint(&flat).unwrap(), spec_fingerprint(&refreshed).unwrap());
        for edit in 0..4 {
            let mut wrong = regional.clone();
            match edit {
                0 => wrong.discovery.as_mut().unwrap().source.as_mut().unwrap().url = "https://other.example/discovery".into(),
                1 => wrong.discovery.as_mut().unwrap().service_id = "other".into(),
                2 => wrong.maintenance = true,
                _ => wrong.user_id = Some("other-owner".into()),
            }
            assert!(validate_handoff(&flat, &wrong).is_err());
        }
        refreshed.discovery = None;
        assert!(validate_handoff(&refreshed, &regional).is_err());
        assert!(validate_handoff(&regional, &regional).is_err());
    }

    #[test]
    fn maintenance_update_preserves_managed_pool_and_route_identity() {
        let state_file = scratch("maintenance");
        let registry = Registry::new(&state_file);
        let original = registry.upsert(spec("demo", vec![RouteRule {
            host: Some("demo.local".into()),
            host_suffix: None,
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        }]));
        let backend = Arc::new(crate::deployment::VmBackend::new(
            "sb-1".into(),
            "127.0.0.1:8080".parse().unwrap(),
        ));
        original.set_backends(vec![backend.clone()]);

        let mut edited = original.spec.clone();
        edited.maintenance = true;
        let updated = registry.update(edited).unwrap();

        assert!(updated.spec.maintenance);
        assert!(Arc::ptr_eq(&backend, &updated.backends()[0]), "PUT-style update keeps the VM pool");
        assert!(Arc::ptr_eq(&updated, &registry.route(Some("demo.local"), "/").unwrap()));

        registry.persist_one("demo").unwrap();
        let reloaded = Registry::new(&state_file);
        assert_eq!(reloaded.load().unwrap(), 1);
        let persisted = reloaded.get("demo").unwrap();
        assert!(persisted.spec.maintenance);
        assert_eq!(persisted.spec.namespace, "default");
        assert_eq!(persisted.spec.routes, updated.spec.routes);
        assert_eq!(persisted.spec.auth, updated.spec.auth);
    }

    fn host(h: &str) -> RouteRule {
        RouteRule {
            host: Some(h.into()),
            host_suffix: None,
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        }
    }

    fn path(p: &str) -> RouteRule {
        RouteRule {
            host: None,
            host_suffix: None,
            path_prefix: Some(p.into()),
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        }
    }

    fn suffix(s: &str) -> RouteRule {
        RouteRule {
            host: None,
            host_suffix: Some(s.into()),
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        }
    }

    /// A spec write is how a fix ships, so it must be tried at once rather
    /// than after whatever is left of an hour-long boot-failure backoff. That
    /// holds because an upsert builds a fresh `Deployment`; this pins it, so
    /// carrying runtime state across an edit cannot quietly start carrying the
    /// embargo too.
    #[test]
    fn a_spec_write_clears_the_boot_failure_backoff() {
        let r = Registry::new("unused.json");
        let before = r.upsert(spec("web", vec![]));
        for _ in 0..12 {
            before.note_boot_failure(crate::deployment::now_secs());
        }
        for at in 0..23 {
            before.set_last_boot_error(at, format!("failure {at}"));
        }
        assert_eq!(before.boot_failure_streak(), 12);
        assert!(before.boot_backoff_remaining(crate::deployment::now_secs()).is_some());

        let after = r.upsert(spec("web", vec![]));
        assert_eq!(after.boot_failure_streak(), 0);
        assert_eq!(after.boot_backoff_remaining(crate::deployment::now_secs()), None);
        assert_eq!(after.state().boot_failure_history.len(), 20);
        assert_eq!(after.state().boot_failure_history[0].error, "failure 3");
        assert_eq!(after.state().boot_failure_history[19].error, "failure 22");
        let mut reassigned = after.spec.clone();
        reassigned.namespace = "other-tenant".into();
        assert!(r.upsert(reassigned).state().boot_failure_history.is_empty());
    }

    #[test]
    fn routes_by_subdomain() {
        let r = Registry::new("unused.json");
        r.upsert(spec("apps", vec![suffix("apps.example.com")]));
        assert_eq!(
            r.route(Some("foo.apps.example.com"), "/").unwrap().spec.id,
            "apps"
        );
        assert_eq!(
            r.route(Some("apps.example.com"), "/").unwrap().spec.id,
            "apps"
        );
        assert!(r.route(Some("foo.other.com"), "/").is_none());
    }

    #[test]
    fn exact_host_beats_subdomain_wildcard() {
        let r = Registry::new("unused.json");
        r.upsert(spec("wild", vec![suffix("example.com")]));
        r.upsert(spec("exact", vec![host("special.example.com")]));

        // A generic subdomain falls to the wildcard...
        assert_eq!(
            r.route(Some("other.example.com"), "/").unwrap().spec.id,
            "wild"
        );
        // ...but the exact host wins for its own name.
        assert_eq!(
            r.route(Some("special.example.com"), "/").unwrap().spec.id,
            "exact"
        );
    }

    #[test]
    fn routes_by_host() {
        let r = Registry::new("unused.json");
        r.upsert(spec("a", vec![host("a.local")]));
        r.upsert(spec("b", vec![host("b.local")]));

        assert_eq!(r.route(Some("a.local"), "/").unwrap().spec.id, "a");
        assert_eq!(r.route(Some("b.local"), "/").unwrap().spec.id, "b");
        assert!(r.route(Some("nope.local"), "/").is_none());
        assert!(r.route(None, "/").is_none());
    }

    #[test]
    fn routes_by_path_prefix() {
        let r = Registry::new("unused.json");
        r.upsert(spec("api", vec![path("/api")]));
        assert_eq!(r.route(None, "/api/v1").unwrap().spec.id, "api");
        assert!(r.route(None, "/web").is_none());
    }

    #[test]
    fn most_specific_route_wins() {
        let r = Registry::new("unused.json");
        r.upsert(spec("broad", vec![path("/api")]));
        r.upsert(spec("narrow", vec![path("/api/v2")]));
        r.upsert(spec("hosted", vec![host("a.local")]));

        assert_eq!(r.route(None, "/api/v1").unwrap().spec.id, "broad");
        assert_eq!(r.route(None, "/api/v2/x").unwrap().spec.id, "narrow");
        // Host beats a bare path prefix.
        assert_eq!(
            r.route(Some("a.local"), "/api/v1").unwrap().spec.id,
            "hosted"
        );
    }

    #[test]
    fn host_plus_path_beats_host_alone() {
        let r = Registry::new("unused.json");
        r.upsert(spec("site", vec![host("a.local")]));
        r.upsert(spec(
            "site-api",
            vec![RouteRule {
                host: Some("a.local".into()),
                host_suffix: None,
                path_prefix: Some("/api".into()),
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            }],
        ));
        assert_eq!(r.route(Some("a.local"), "/").unwrap().spec.id, "site");
        assert_eq!(
            r.route(Some("a.local"), "/api/x").unwrap().spec.id,
            "site-api"
        );
    }

    /// The exact-host bucket is keyed by a lowercased hostname, so a request
    /// carrying upper case has to be folded before the lookup or it misses the
    /// bucket entirely — a miss the flat scan could never have.
    #[test]
    fn exact_host_lookup_is_case_insensitive_in_both_directions() {
        let r = Registry::new("unused.json");
        r.upsert(spec("a", vec![host("MiXeD.Local")]));
        assert_eq!(r.route(Some("mixed.local"), "/").unwrap().spec.id, "a");
        assert_eq!(r.route(Some("MIXED.LOCAL"), "/").unwrap().spec.id, "a");
    }

    /// A populated host bucket whose rules all fail must fall through to the
    /// residual list. Returning `None` at the first bucket miss would be the
    /// natural bug in a split index, and it would silently 404 traffic that a
    /// wildcard rule is there to catch.
    #[test]
    fn a_host_bucket_that_does_not_match_falls_through_to_the_wildcard() {
        let r = Registry::new("unused.json");
        r.upsert(spec("wild", vec![suffix("local")]));
        r.upsert(spec(
            "api",
            vec![RouteRule {
                host: Some("a.local".into()),
                host_suffix: None,
                path_prefix: Some("/api".into()),
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            }],
        ));

        // The bucket for `a.local` exists and is consulted first...
        assert_eq!(r.route(Some("a.local"), "/api/x").unwrap().spec.id, "api");
        // ...but a path it doesn't cover still reaches the suffix rule.
        assert_eq!(r.route(Some("a.local"), "/other").unwrap().spec.id, "wild");
    }

    /// A rule may set `host` *and* `host_suffix`. It buckets by the exact host,
    /// and both conditions must still hold.
    #[test]
    fn a_rule_with_both_host_and_suffix_is_bucketed_but_still_fully_matched() {
        let r = Registry::new("unused.json");
        r.upsert(spec(
            "both",
            vec![RouteRule {
                host: Some("a.example.com".into()),
                host_suffix: Some("example.com".into()),
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            }],
        ));
        r.upsert(spec(
            "mismatch",
            vec![RouteRule {
                host: Some("a.other.com".into()),
                host_suffix: Some("example.com".into()),
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            }],
        ));

        assert_eq!(r.route(Some("a.example.com"), "/").unwrap().spec.id, "both");
        // The suffix contradicts the host, so nothing can ever satisfy it.
        assert!(r.route(Some("a.other.com"), "/").is_none());
    }

    /// The incremental index must agree with a full rebuild after *every*
    /// mutation, not just at the end.
    ///
    /// This is the test that matters for `RouteTable::updated`. Its failure mode
    /// is not a crash — it is a stale or missing bucket, which routes somebody's
    /// traffic to the wrong deployment or 404s a hostname that is registered.
    /// Comparing against `build` after each step is the only way to see that.
    #[test]
    fn the_incremental_index_never_drifts_from_a_full_rebuild() {
        // Route shapes chosen to cover every branch of `updated`: exact host,
        // host+path (two rules sharing one bucket), a suffix and a bare path
        // (both land in `rest`), several rules at once, and none at all.
        let shapes: Vec<Vec<RouteRule>> = vec![
            vec![host("a.local")],
            vec![host("b.local")],
            vec![RouteRule {
                host: Some("a.local".into()),
                host_suffix: None,
                path_prefix: Some("/api".into()),
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            }],
            vec![suffix("apps.example.com")],
            vec![path("/legacy")],
            vec![host("a.local"), suffix("example.com"), path("/x")],
            vec![host("A.LOCAL")], // same bucket, different case
            vec![],                // unrouted
        ];
        let probes: Vec<(Option<&str>, &str)> = vec![
            (Some("a.local"), "/"),
            (Some("a.local"), "/api/v1"),
            (Some("A.Local"), "/api"),
            (Some("b.local"), "/"),
            (Some("x.apps.example.com"), "/"),
            (Some("apps.example.com"), "/x"),
            (Some("other.example.com"), "/"),
            (None, "/legacy/thing"),
            (None, "/x"),
            (None, "/"),
        ];

        let r = Registry::new("unused.json");
        // A fixed LCG rather than a random source: a failure has to be
        // reproducible, and this is a correctness check, not a fuzz run.
        let mut seed: u64 = 0x5eed;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };

        for step in 0..400 {
            let id = format!("d{}", next() % 12);
            match next() % 4 {
                0 => {
                    r.remove(&id);
                }
                _ => {
                    let routes = shapes[next() % shapes.len()].clone();
                    // Exercise both write paths: `update` preserves the pool,
                    // `upsert` replaces the deployment outright.
                    if next() % 2 == 0 && r.get(&id).is_some() {
                        r.update(spec(&id, routes));
                    } else {
                        r.upsert(spec(&id, routes));
                    }
                }
            }

            let reference = RouteTable::build(&r.deployments());
            let live = r.routes.load();
            for (h, p) in &probes {
                assert_eq!(
                    live.resolve(*h, p),
                    reference.resolve(*h, p),
                    "step {step}: incremental index disagrees for host={h:?} path={p}",
                );
            }
        }
    }

    /// An unrouted deployment — the agent-sandbox shape — contributes nothing to
    /// either half of the index and is reachable only by id.
    #[test]
    fn an_unrouted_deployment_is_registered_but_never_routed() {
        let r = Registry::new("unused.json");
        r.upsert(spec("sandbox", vec![]));
        r.upsert(spec("web", vec![host("web.local")]));

        assert!(r.get("sandbox").is_some());
        assert!(r.route(Some("sandbox"), "/").is_none());
        assert!(r.route(None, "/").is_none());
        assert_eq!(r.route(Some("web.local"), "/").unwrap().spec.id, "web");
    }

    #[test]
    fn update_preserves_the_live_pool_and_swaps_routes() {
        use crate::deployment::VmBackend;
        use std::sync::Arc;

        let r = Registry::new("unused.json");
        r.upsert(spec("a", vec![host("old.local")]));
        let before = r.get("a").unwrap();
        let backend = Arc::new(VmBackend::new("sb-1".into(), "10.0.0.1:80".parse().unwrap()));
        backend.acquire(); // 1 in-flight, to prove the counter survives the edit
        before.set_backends(vec![backend.clone()]);

        // Edit the routes (not the VM template).
        let updated = r.update(spec("a", vec![host("new.local")])).unwrap();

        // The same backend Arc moved across, in-flight intact.
        let pool = updated.backends();
        assert_eq!(pool.len(), 1);
        assert!(Arc::ptr_eq(&pool[0], &backend), "the running VM must be carried over");
        assert_eq!(pool[0].in_flight(), 1, "in-flight counter preserved across the edit");

        // Routing follows the new spec.
        assert!(r.route(Some("old.local"), "/").is_none());
        assert_eq!(r.route(Some("new.local"), "/").unwrap().spec.id, "a");
    }

    #[test]
    fn update_of_unknown_deployment_is_none() {
        let r = Registry::new("unused.json");
        assert!(r.update(spec("ghost", vec![host("x.local")])).is_none());
    }

    #[test]
    fn upsert_replaces_and_reroutes() {
        let r = Registry::new("unused.json");
        r.upsert(spec("a", vec![host("old.local")]));
        r.upsert(spec("a", vec![host("new.local")]));
        assert!(r.route(Some("old.local"), "/").is_none());
        assert_eq!(r.route(Some("new.local"), "/").unwrap().spec.id, "a");
        assert_eq!(r.deployments().len(), 1);
    }

    #[test]
    fn remove_drops_routes() {
        let r = Registry::new("unused.json");
        r.upsert(spec("a", vec![host("a.local")]));
        assert!(r.remove("a").is_some());
        assert!(r.route(Some("a.local"), "/").is_none());
        assert!(r.remove("a").is_none());
    }

    #[test]
    fn persist_round_trips() {
        let dir = std::env::temp_dir().join(format!("app-lb-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("state.json");

        let r = Registry::new(&state_file);
        r.upsert(spec("a", vec![host("a.local")]));
        r.upsert(spec("b", vec![path("/b")]));
        persist_all(&r);

        let r2 = Registry::new(&state_file);
        assert_eq!(r2.load().unwrap(), 2);
        assert_eq!(r2.route(Some("a.local"), "/").unwrap().spec.id, "a");
        assert_eq!(r2.route(None, "/b/x").unwrap().spec.id, "b");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fleet_mode_splits_each_record_into_a_fleet_half_and_keeps_the_whole_one_locally() {
        let dir = std::env::temp_dir().join(format!("app-lb-fleet-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_file = dir.join("app-lb-state.json");
        let fleet_dir = dir.join("fleet");
        let fleet = || -> Arc<dyn Collection> {
            Arc::new(FileCollection::new(&fleet_dir, ".json", FileOptions::SYNCED))
        };

        let r = Registry::new(&state_file).with_fleet(fleet(), "us4");
        let d = r.upsert(spec("a", vec![host("a.local")]));
        let mut state = (*d.state()).clone();
        state.discovery_version = Some(7); // fleet
        state.suspended = vec!["applb-a-1".into()]; // this host's
        d.set_state(state);
        r.persist_one("a").unwrap();

        let fleet_half: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fleet_dir.join("a.json")).unwrap()).unwrap();
        assert_eq!(fleet_half["spec"]["id"], "a");
        assert_eq!(fleet_half["state"]["discovery_version"], 7);
        assert!(fleet_half["state"].get("suspended").is_none(), "host state stays home");
        let local: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("app-lb-state.d/a.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(local["state"]["suspended"][0], "applb-a-1");
        assert_eq!(local["state"]["discovery_version"], 7, "the whole record, as a single server writes it");

        // Another host changes the fleet half; this host's own state survives.
        let mut changed = fleet_half.clone();
        changed["state"]["discovery_version"] = 9.into();
        std::fs::write(fleet_dir.join("a.json"), serde_json::to_vec_pretty(&changed).unwrap()).unwrap();
        let r2 = Registry::new(&state_file).with_fleet(fleet(), "us4");
        assert_eq!(r2.load().unwrap(), 1);
        let state = r2.get("a").unwrap().state();
        assert_eq!(state.discovery_version, Some(9));
        assert_eq!(state.suspended, ["applb-a-1"]);

        // A deployment only the fleet has loads with empty host state; one
        // only this host has is not loaded, and the sweep removes its file.
        std::fs::write(
            fleet_dir.join("b.json"),
            serde_json::to_vec_pretty(&serde_json::json!({"spec": spec("b", vec![host("b.local")])})).unwrap(),
        )
        .unwrap();
        r2.upsert(spec("c", vec![host("c.local")]));
        std::fs::write(
            dir.join("app-lb-state.d/c.json"),
            std::fs::read(dir.join("app-lb-state.d/a.json")).unwrap(),
        )
        .unwrap();
        let r3 = Registry::new(&state_file).with_fleet(fleet(), "us4");
        assert_eq!(r3.load().unwrap(), 2);
        assert!(r3.get("b").unwrap().state().suspended.is_empty());
        assert!(r3.get("c").is_none());
        assert_eq!(r3.sweep_orphan_state().unwrap(), 1);

        // A change to host state alone never reaches the fleet: it has to keep
        // working while the fleet store is away.
        #[derive(Debug)]
        struct Refusing;
        impl Collection for Refusing {
            fn get(&self, _: &str) -> std::io::Result<Option<(Vec<u8>, crate::fleet_store::Revision)>> {
                Ok(None)
            }
            fn list(&self) -> std::io::Result<Vec<crate::fleet_store::Entry>> {
                Ok(Vec::new())
            }
            fn put(&self, _: &str, _: &[u8], _: Expect) -> Result<crate::fleet_store::Revision, crate::fleet_store::StoreError> {
                Err(std::io::Error::other("fleet store away").into())
            }
            fn delete(&self, _: &str, _: Expect) -> Result<bool, crate::fleet_store::StoreError> {
                Err(std::io::Error::other("fleet store away").into())
            }
            fn location(&self, _: &str) -> String {
                String::new()
            }
        }
        let before = std::fs::read(fleet_dir.join("a.json")).unwrap();
        let d = r3.get("a").unwrap();
        let mut state = (*d.state()).clone();
        state.suspended.push("applb-a-2".into());
        d.set_state(state);
        r3.persist_one("a").unwrap();
        assert_eq!(std::fs::read(fleet_dir.join("a.json")).unwrap(), before, "fleet half untouched");
        let away = Registry::new(&state_file).with_fleet(Arc::new(Refusing), "us4");
        away.upsert(d.spec.clone());
        assert!(away.persist_one("a").is_err(), "a fleet half the fleet lacks must be written");

        // Forgetting removes both halves.
        r3.forget("a").unwrap();
        assert!(!fleet_dir.join("a.json").exists());
        assert!(!dir.join("app-lb-state.d/a.json").exists());

        // And the seed is every local record's fleet half.
        let seed = fleet_seed(&state_file).unwrap();
        assert!(seed.is_empty(), "nothing local is left");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_deployment_placed_on_another_host_is_kept_but_never_run_here() {
        let dir = std::env::temp_dir().join(format!("app-lb-fleet-foreign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_file = dir.join("app-lb-state.json");
        let fleet_dir = dir.join("fleet");
        let fleet: Arc<dyn Collection> =
            Arc::new(FileCollection::new(&fleet_dir, ".json", FileOptions::SYNCED));
        let write = |id: &str, home: Option<&str>| {
            let mut s = spec(id, vec![host(&format!("{id}.example"))]);
            s.placement = home.map(crate::config::Placement::pinned);
            std::fs::create_dir_all(&fleet_dir).unwrap();
            std::fs::write(
                fleet_dir.join(format!("{id}.json")),
                serde_json::to_vec_pretty(&serde_json::json!({"spec": s})).unwrap(),
            )
            .unwrap();
        };
        write("theirs", Some("us5"));
        write("ours", Some("us4"));
        write("anywhere", None);

        let r = Registry::new(&state_file).with_fleet(fleet.clone(), "us4");
        assert_eq!(r.load().unwrap(), 2);
        assert!(r.get("theirs").is_none(), "not in the map that runs, routes and certifies");
        assert!(r.route(Some("theirs.example"), "/").is_none());
        assert!(r.get("ours").is_some() && r.get("anywhere").is_some());
        assert_eq!(r.foreign().keys().collect::<Vec<_>>(), ["theirs"]);

        // Never this host's to delete, by persisting or by forgetting.
        r.persist_one("theirs").unwrap();
        assert!(fleet_dir.join("theirs.json").exists());
        assert!(r.forget("theirs").is_err());
        assert!(fleet_dir.join("theirs.json").exists());

        // The feed: another host's deployment arrives, one leaves.
        write("arrived", Some("us5"));
        std::fs::remove_file(fleet_dir.join("theirs.json")).unwrap();
        r.apply_fleet_changes();
        assert_eq!(r.foreign().keys().collect::<Vec<_>>(), ["arrived"]);
        assert!(r.get("arrived").is_none());

        // A single server runs everything, placement or not.
        let single = Registry::new(dir.join("single.json"));
        let mut s = spec("x", vec![]);
        s.placement = Some(crate::config::Placement::pinned("us5"));
        assert!(single.placed_here(&s));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn another_hosts_change_to_a_spread_deployment_applies_here_at_once() {
        let dir = std::env::temp_dir().join(format!("app-lb-fleet-spread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fleet_dir = dir.join("fleet");
        let fleet: Arc<dyn Collection> =
            Arc::new(FileCollection::new(&fleet_dir, ".json", FileOptions::SYNCED));
        let write = |id: &str, placement: serde_json::Value, port: u16| {
            let mut s = spec(id, vec![host(&format!("{id}.example"))]);
            s.placement = serde_json::from_value(placement).unwrap();
            s.vm.as_mut().unwrap().port = port;
            std::fs::create_dir_all(&fleet_dir).unwrap();
            std::fs::write(
                fleet_dir.join(format!("{id}.json")),
                serde_json::to_vec_pretty(&serde_json::json!({"spec": s})).unwrap(),
            )
            .unwrap();
        };
        let spread = serde_json::json!({"mode": "spread"});
        let pinned = serde_json::json!({"mode": "pinned", "home": "us4"});
        let r = Registry::new(dir.join("app-lb-state.json")).with_fleet(fleet.clone(), "us4");
        r.load().unwrap();

        // Registered on another host: it runs here too, at once.
        write("web", spread.clone(), 8080);
        write("pin", pinned.clone(), 8080);
        r.apply_fleet_changes();
        assert!(r.get("web").is_some() && r.route(Some("web.example"), "/").is_some());
        // Pinned deployments placed here reach this host through its own
        // admin API (one admin API: a registration placed on a peer is
        // forwarded to it), so a pinned change arriving by the feed waits
        // for this host's next start.
        assert!(r.get("pin").is_none(), "a pinned change waits for this host's next start");

        // Changed there: changed here, and a new template rolls the pool in
        // place rather than handing it to teardown.
        write("web", spread.clone(), 9090);
        r.apply_fleet_changes();
        let web = r.get("web").unwrap();
        assert_eq!(web.spec.vm.as_ref().unwrap().port, 9090);
        assert!(web.state().rollout_progress.as_ref().is_some_and(|p| p.is_active()), "a rolling replacement starts");
        assert!(r.take_fleet_removed().is_empty(), "the pool is kept, not torn down");

        // Moved off this host, then gone: out of routing, handed to teardown.
        write("web", serde_json::json!({"mode": "spread", "hosts": ["us5"]}), 9090);
        r.apply_fleet_changes();
        assert!(r.get("web").is_none() && r.foreign().contains_key("web"));
        assert_eq!(r.take_fleet_removed().len(), 1);
        write("web2", spread, 8080);
        r.apply_fleet_changes();
        std::fs::remove_file(fleet_dir.join("web2.json")).unwrap();
        r.apply_fleet_changes();
        assert!(r.get("web2").is_none());
        assert_eq!(r.take_fleet_removed().iter().map(|d| d.spec.id.as_str()).collect::<Vec<_>>(), ["web2"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_peers_pull_is_not_a_new_template() {
        let mut old = spec("web", vec![]);
        old.artifact = Some(serde_json::from_value(serde_json::json!({"ref": "heyo/alpine:3.24"})).unwrap());
        old.vm.as_mut().unwrap().image = None;
        let mut pulled = old.clone();
        pulled.vm.as_mut().unwrap().image = Some("img-cb5f2d273ff38cdb".into());
        assert!(!rebuilds(&old, &pulled));
        let mut scaled = pulled.clone();
        scaled.scaling.min_replicas = 3;
        assert!(!rebuilds(&pulled, &scaled));
        let mut new_cmd = pulled.clone();
        new_cmd.vm.as_mut().unwrap().start_command = Some("other".into());
        assert!(rebuilds(&pulled, &new_cmd));
        let mut new_ref = pulled.clone();
        new_ref.artifact = Some(serde_json::from_value(serde_json::json!({"ref": "heyo/alpine:3.25"})).unwrap());
        assert!(rebuilds(&pulled, &new_ref));
    }

    #[test]
    fn merging_takes_the_fleets_fields_and_this_hosts_others() {
        let fleet = br#"{"spec":{"id":"x"},"state":{"discovery_version":3,"suspended":["ignored"]}}"#;
        let host = br#"{"spec":{"id":"stale"},"state":{"discovery_version":1,"suspended":["mine"]}}"#;
        let merged: serde_json::Value =
            serde_json::from_slice(&merge_halves(fleet, Some(host)).unwrap()).unwrap();
        assert_eq!(merged["spec"]["id"], "x");
        assert_eq!(merged["state"]["discovery_version"], 3);
        assert_eq!(merged["state"]["suspended"][0], "mine");
        let alone: serde_json::Value =
            serde_json::from_slice(&merge_halves(fleet, None).unwrap()).unwrap();
        assert!(alone["state"].get("suspended").is_none());
    }

    #[test]
    fn load_missing_file_is_a_clean_first_run() {
        let r = Registry::new("/nonexistent/definitely/not/here.json");
        assert_eq!(r.load().unwrap(), 0);
    }

    /// A scratch state file under a name unique to this test, so the cases below
    /// can run in parallel without sharing a directory.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("app-lb-test-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("state.json")
    }

    /// Write every deployment's file. Production writes one at a time
    /// (`persist_one`); this is only for setting up a populated directory.
    fn persist_all(r: &Registry) {
        for id in r.deployments().keys() {
            r.persist_one(id).unwrap();
        }
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    /// The whole point of the directory layout: registering one deployment
    /// writes one file, not the whole fleet. A create storm was quadratic before.
    #[test]
    fn persist_one_touches_exactly_one_file() {
        let state_file = scratch("persist-one");
        let r = Registry::new(&state_file);
        r.upsert(spec("a", vec![host("a.local")]));
        r.upsert(spec("b", vec![host("b.local")]));

        r.persist_one("a").unwrap();
        assert_eq!(files_in(&r.state_dir()), vec!["a.json"]);

        r.persist_one("b").unwrap();
        assert_eq!(files_in(&r.state_dir()), vec!["a.json", "b.json"]);

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    /// Runtime state rides along with the spec. Losing it across a restart would
    /// strand suspended sandboxes, which are invisible to the daemon's fleet
    /// list and so have no other record anywhere.
    #[test]
    fn runtime_state_round_trips_with_the_spec() {
        let state_file = scratch("runtime-state");
        let r = Registry::new(&state_file);
        let d = r.upsert(spec("a", vec![host("a.local")]));
        d.set_state(DeploymentState {
            suspended: vec!["sb-1".into()],
            ..Default::default()
        });
        r.persist_one("a").unwrap();

        let r2 = Registry::new(&state_file);
        assert_eq!(r2.load().unwrap(), 1);
        assert_eq!(r2.get("a").unwrap().state().suspended, vec!["sb-1"]);

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    /// An edit is not a reset: `update` preserves the pool, and must preserve
    /// the runtime state for the same reason.
    #[test]
    fn update_carries_runtime_state_across_the_edit() {
        let r = Registry::new("unused.json");
        let d = r.upsert(spec("a", vec![host("old.local")]));
        d.set_state(DeploymentState {
            suspended: vec!["sb-1".into()],
            ..Default::default()
        });

        let updated = r.update(spec("a", vec![host("new.local")])).unwrap();
        assert_eq!(updated.state().suspended, vec!["sb-1"]);
    }

    #[test]
    fn static_upstream_drains_survive_restart_and_deployment_replay() {
        let state_file = scratch("static-upstream-drain");
        let r = Registry::new(&state_file);
        let d = r.upsert(static_spec(
            "stage",
            vec![host("stage.example.com")],
            &["eu1.example:443", "us1.example:443"],
        ));
        d.set_state(DeploymentState {
            upstream_drains: vec![
                crate::deployment::UpstreamDrain {
                    upstream: "eu1.example:443".into(),
                    reason: Some("old maintenance".into()),
                    started_at: 122,
                },
                crate::deployment::UpstreamDrain {
                    upstream: "us1.example:443".into(),
                    reason: Some("maintenance".into()),
                    started_at: 123,
                },
            ],
            discovery_version: Some(7),
            ..Default::default()
        });
        r.persist_one("stage").unwrap();

        let reloaded = Registry::new(&state_file);
        reloaded.load().unwrap();
        let loaded = reloaded.get("stage").unwrap();
        let us1 = loaded
            .backends()
            .iter()
            .find(|backend| backend.peer == "us1.example:443")
            .cloned()
            .unwrap();
        assert!(us1.is_draining(), "persisted drain must apply before routing");
        assert_eq!(loaded.state().discovery_version, Some(7));
        us1.acquire();

        let replayed = reloaded.upsert(static_spec(
            "stage",
            vec![host("stage.example.com")],
            &["us1.example:443", "ap1.example:443"],
        ));
        let replayed_us1 = replayed
            .backends()
            .iter()
            .find(|backend| backend.peer == "us1.example:443")
            .cloned()
            .unwrap();
        assert!(replayed_us1.is_draining(), "deployment replay must keep intent");
        assert_eq!(replayed.state().discovery_version, Some(7));
        assert!(
            Arc::ptr_eq(&us1, &replayed_us1),
            "a retained address must keep the object requests already reference",
        );
        assert_eq!(
            replayed_us1.in_flight(),
            1,
            "upstream-list edits must preserve admitted-request accounting",
        );
        assert!(
            replayed
                .state()
                .upstream_drains
                .iter()
                .all(|drain| drain.upstream != "eu1.example:443"),
            "drains for removed addresses must not survive",
        );
        replayed_us1.release();

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    #[test]
    fn changing_discovery_service_resets_the_observed_version() {
        let r = Registry::new("unused.json");
        let mut cloud = static_spec("stage", vec![host("stage.example.com")], &[]);
        cloud.discovery = Some(DiscoverySpec {
            service_id: "cloud".into(),
            region: None,
            source: None,
            regional: None,
        });
        let deployment = r.upsert(cloud);
        deployment.mutate_state(|state| state.discovery_version = Some(7));

        let mut auth = static_spec("stage", vec![host("stage.example.com")], &[]);
        auth.discovery = Some(DiscoverySpec {
            service_id: "auth".into(),
            region: None,
            source: None,
            regional: None,
        });
        let deployment = r.upsert(auth);

        assert_eq!(deployment.state().discovery_version, None);
    }

    #[test]
    fn changing_discovery_region_fences_cached_membership_without_losing_in_flight_work() {
        let registry = Registry::new("unused.json");
        let mut spec = static_spec("stage", vec![host("stage.example.com")], &["eu.example:8081"]);
        spec.discovery = Some(DiscoverySpec { service_id: "stage".into(), region: Some("eu1".into()), source: None, regional: None });
        let original = registry.upsert(spec.clone());
        original.mutate_state(|state| {
            state.discovery_version = Some(17);
            state.discovery_source_url = Some("https://authority/discovery?region=eu1".into());
        });
        let backend = original.backends()[0].clone();
        assert!(backend.try_acquire());
        spec.discovery.as_mut().unwrap().region = Some("us3".into());
        let replacement = registry.upsert(spec);
        assert!(replacement.spec.upstreams.is_empty());
        assert_eq!(replacement.state().discovery_version, None);
        assert_eq!(replacement.state().discovery_source_url, None);
        assert!(!backend.try_acquire());
        assert_eq!(backend.in_flight(), 1);
        assert_eq!(registry.discovery_backends("stage").len(), 1);
        backend.release();
        assert!(registry.discovery_backends("stage").is_empty());
    }

    #[tokio::test]
    async fn discovery_replacement_fences_and_observes_retired_generations() {
        let r = Registry::new("unused.json");
        let mut first = static_spec(
            "stage",
            vec![host("stage.example.com")],
            &["a.example:80", "b.example:80"],
        );
        first.discovery = Some(DiscoverySpec { service_id: "stage".into(), region: None, source: None, regional: None });
        let deployment = r.upsert(first);
        deployment.mutate_state(|state| {
            state.discovery_version = Some(1);
            state.upstream_drains.push(crate::deployment::UpstreamDrain {
                upstream: "b.example:80".into(),
                reason: Some("maintenance".into()),
                started_at: 10,
            });
        });
        let old_a = deployment.backends().iter().find(|b| b.peer == "a.example:80").unwrap().clone();
        let old_b = deployment.backends().iter().find(|b| b.peer == "b.example:80").unwrap().clone();
        assert!(old_a.try_acquire(), "request is admitted before withdrawal");

        let _guard = r.change_guard().await;
        let second = r.apply_discovery_upstreams(
            &deployment,
            vec!["b.example:80".into(), "c.example:80".into()],
        );
        assert!(!old_a.try_acquire(), "a stale backend Arc must be fenced");
        assert_eq!(old_a.in_flight(), 1, "the held request remains observable");
        let second_backends = second.backends();
        let second_b = second_backends
            .iter()
            .find(|b| b.peer == "b.example:80")
            .unwrap();
        assert!(
            Arc::ptr_eq(&old_b, second_b),
            "unchanged backends keep their generation"
        );
        assert!(second_b.is_draining(), "operator drain intent survives discovery");

        let third = r.apply_discovery_upstreams(&second, vec!["c.example:80".into()]);
        assert!(!old_b.try_acquire(), "a second update fences its newly removed backend");
        let observed = r.discovery_backends("stage");
        assert!(observed.iter().any(|b| Arc::ptr_eq(b, &old_a)));
        assert!(observed.iter().any(|b| b.peer == "c.example:80" && !b.is_draining()));
        assert_eq!(third.backends().len(), 1);
        assert!(
            third.upstream_drain("b.example:80").is_some(),
            "temporary discovery absence must not erase operator intent"
        );

        old_a.release();
        assert!(
            r.discovery_backends("stage").iter().all(|b| !Arc::ptr_eq(b, &old_a)),
            "a quiescent retired generation is pruned",
        );
    }

    #[test]
    fn forget_drops_one_file_and_tolerates_a_missing_one() {
        let state_file = scratch("forget");
        let r = Registry::new(&state_file);
        r.upsert(spec("a", vec![host("a.local")]));
        r.upsert(spec("b", vec![host("b.local")]));
        persist_all(&r);

        r.forget("a").unwrap();
        assert_eq!(files_in(&r.state_dir()), vec!["b.json"]);
        // Deregistering something never persisted is not an error.
        r.forget("never-existed").unwrap();

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    /// A file left behind by a deregistration whose `forget` failed must not
    /// resurrect the deployment on the next start.
    #[test]
    fn the_sweep_removes_files_no_deployment_claims() {
        let state_file = scratch("sweep");
        let r = Registry::new(&state_file);
        r.upsert(spec("a", vec![host("a.local")]));
        r.upsert(spec("b", vec![host("b.local")]));
        persist_all(&r);

        // Deregister without forgetting — the failed-unlink case.
        r.remove("b");
        assert_eq!(r.sweep_orphan_state().unwrap(), 1);
        assert_eq!(files_in(&r.state_dir()), vec!["a.json"]);

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    /// The sweep must stand down when the load it follows could not account for
    /// every file. A spec that stopped validating is still the operator's only
    /// copy, and deleting it would turn a warning into data loss.
    #[test]
    fn the_sweep_refuses_to_run_after_a_load_that_skipped_a_file() {
        let state_file = scratch("sweep-guard");
        let r = Registry::new(&state_file);
        r.upsert(spec("good", vec![host("a.local")]));
        persist_all(&r);
        // A spec app-lb cannot parse — the shape of a forward/backward
        // incompatibility, not of a file that may be thrown away.
        std::fs::write(r.state_dir().join("mystery.json"), b"{\"spec\":{\"nope\":1}}").unwrap();

        let r2 = Registry::new(&state_file);
        assert_eq!(r2.load().unwrap(), 1, "the good one still loads");
        assert_eq!(r2.sweep_orphan_state().unwrap(), 0, "and nothing is deleted");
        assert!(r2.state_dir().join("mystery.json").is_file());

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    /// An id is only required to be non-empty, so it can contain `/` or `..`.
    /// Those must neither escape the state directory nor collide with each
    /// other — the encoding is escaped, not stripped.
    #[test]
    fn ids_that_are_not_filename_safe_stay_inside_and_stay_distinct() {
        let state_file = scratch("unsafe-ids");
        let r = Registry::new(&state_file);
        r.upsert(spec("../escape", vec![host("a.local")]));
        r.upsert(spec("..%2Fescape", vec![host("b.local")]));
        r.upsert(spec("a/b", vec![host("c.local")]));
        persist_all(&r);

        let dir = r.state_dir();
        // Three distinct files, all of them directly inside the state directory.
        assert_eq!(files_in(&dir).len(), 3, "no two ids may share a file");
        assert!(dir.join(state_file_name("../escape")).is_file());

        // And they come back under their original ids.
        let r2 = Registry::new(&state_file);
        assert_eq!(r2.load().unwrap(), 3);
        assert!(r2.get("../escape").is_some());
        assert!(r2.get("..%2Fescape").is_some());
        assert!(r2.get("a/b").is_some());

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    /// Upgrading from the single-file format imports it and moves it aside, so a
    /// second start cannot resurrect deployments deregistered in between.
    #[test]
    fn a_legacy_state_file_is_imported_once_and_moved_aside() {
        let state_file = scratch("legacy");
        let legacy = vec![spec("a", vec![host("a.local")]), spec("b", vec![path("/b")])];
        std::fs::write(&state_file, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();

        let r = Registry::new(&state_file);
        assert_eq!(r.load().unwrap(), 2);
        assert_eq!(r.route(Some("a.local"), "/").unwrap().spec.id, "a");
        assert!(!state_file.exists(), "the legacy file must be moved aside");
        assert!(state_file.with_extension("json.migrated").is_file());

        // Deregister one, restart: the import must not bring it back.
        r.remove("b");
        r.forget("b").unwrap();
        let r2 = Registry::new(&state_file);
        assert_eq!(r2.load().unwrap(), 1);
        assert!(r2.get("b").is_none(), "a migrated file must not re-import");

        std::fs::remove_dir_all(state_file.parent().unwrap()).ok();
    }

    #[test]
    fn static_deployment_routes_and_is_prepopulated() {
        let r = Registry::new("unused.json");
        r.upsert(static_spec(
            "proxy",
            vec![path("/legacy")],
            &["10.0.0.9:8080", "backend.internal:8080"],
        ));
        let d = r.route(None, "/legacy/x").unwrap();
        assert_eq!(d.spec.id, "proxy");
        // Backends come straight from the spec — no autoscaler needed.
        assert_eq!(d.backends().len(), 2);
    }

    #[test]
    fn static_deployment_survives_persist_round_trip() {
        let dir = std::env::temp_dir().join(format!("app-lb-static-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("state.json");

        let r = Registry::new(&state_file);
        r.upsert(static_spec("proxy", vec![path("/legacy")], &["10.0.0.9:8080"]));
        persist_all(&r);

        let r2 = Registry::new(&state_file);
        assert_eq!(r2.load().unwrap(), 1);
        let d = r2.route(None, "/legacy").unwrap();
        assert!(d.spec.is_static());
        assert_eq!(d.backends().len(), 1, "backends rebuilt from upstreams on load");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Libvirt pools follow the same rule as Firecracker ones: a plain pool
    /// rolls, a suspend pool (whose disk overlay is the VM's state) and a
    /// change of driver do not.
    #[test]
    fn libvirt_pools_roll_in_place_only_when_plain() {
        use crate::config::IdleAction;
        let mut fc = spec("demo", vec![]);
        fc.vm.as_mut().unwrap().driver = Driver::Firecracker;
        let mut lv = fc.clone();
        lv.vm.as_mut().unwrap().driver = Driver::Libvirt;
        let mut lv2 = lv.clone();
        lv2.vm.as_mut().unwrap().port += 1;
        assert!(rolls_in_place(&lv, &lv2));
        assert!(!rolls_in_place(&fc, &lv), "a driver change rebuilds");
        let mut suspended = lv2.clone();
        suspended.scaling.idle_action = IdleAction::Suspend;
        assert!(!rolls_in_place(&lv, &suspended));
        assert!(!rolls_in_place(&suspended, &suspended));
    }
}
