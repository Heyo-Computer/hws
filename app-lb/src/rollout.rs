//! Candidate-first replacement. The deployment record is the transaction log.
//! An uncertain create is looked up by its durable name, never blindly repeated.
use crate::{config::{DeploymentSpec, Driver}, deployment::{Deployment, DeploymentState, VmBackend, now_secs}, registry::Registry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};

pub fn revision() -> String {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!("{:x}-{:x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

pub fn fingerprint(spec: &DeploymentSpec) -> String {
    let mut value = serde_json::to_value(spec).expect("serializable spec");
    value.sort_all_objects();
    format!("{:x}", Sha256::digest(serde_json::to_vec(&value).expect("JSON spec")))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation_id: String,
    pub expected_revision: String,
    pub spec: DeploymentSpec,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeRequest {
    pub expected_revision: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupRequest {
    pub expected_revision: String,
    pub retained_source_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Allocation {
    pub name: String,
    pub sandbox_id: Option<String>,
    pub attempted: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Operation {
    pub operation_id: String,
    pub deployment: String,
    pub source_revision: String,
    pub target_spec_sha256: String,
    pub status: String,
    pub phase: String,
    pub readiness_verified: bool,
    pub previous_stopped: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub preparation_stage: Option<String>,
    pub spec: DeploymentSpec,
    pub prepared: Option<DeploymentSpec>,
    pub prefix: String,
    pub allocations: Vec<Allocation>,
    pub previous: Vec<String>,
    pub stopped: Vec<String>,
    pub deadline: u64,
    pub drain_deadline: Option<u64>,
    #[serde(default)]
    pub reclaimed_candidate_ids: Vec<String>,
    #[serde(default)]
    pub failure_settled: bool,
    /// Historical stopped sources retained by explicit source reconciliation.
    /// Cleanup requires explicit selection; confirmed deletions remain in
    /// `stopped` as durable receipts, not silently forgotten history.
    #[serde(default)]
    pub retained_source_ids: Vec<String>,
}

impl Operation {
    pub fn view(&self) -> serde_json::Value {
        let mut view = serde_json::json!({"operation_id":self.operation_id,"deployment":self.deployment,
            "source_revision":self.source_revision,"target_spec_sha256":self.target_spec_sha256,
            "status":self.status,"phase":self.phase,"readiness_verified":self.readiness_verified,
            "previous_stopped":self.previous_stopped,"error":self.error,"preparation_stage":self.preparation_stage,
            "retained_source_ids":self.retained_source_ids,
            "reclaimed_source_ids":self.retained_source_ids.iter().filter(|id| self.stopped.contains(id)).collect::<Vec<_>>()});
        if self.failure_settled {
            view["failure_settlement"] = serde_json::json!({"protocol":"failed-rollout-reclamation-v1",
                "reclaimed_candidate_ids":self.reclaimed_candidate_ids});
        }
        view
    }
}

pub fn reserved(d: &Deployment) -> bool {
    let state = d.state();
    state.retirement.is_some() || state.company_deleted_at.is_some() || state.rollouts.iter().any(|o| matches!(o.status.as_str(), "running" | "reconciliation_required")
        || o.status == "failed" && !o.failure_settled)
        || state.create_attempts.iter().any(|a| a.allocation.is_some() && !a.runtime_observed)
        || state.route_handoff.as_ref().is_some_and(|h| h.phase != crate::registry::RouteHandoffPhase::Committed)
}

pub fn protected_ids(state: &DeploymentState) -> impl Iterator<Item = &String> {
    state.rollouts.iter().flat_map(|o| o.previous.iter().chain(o.retained_source_ids.iter()).chain(o.allocations.iter().filter_map(|a| a.sandbox_id.as_ref())))
}

/// Both startup and continuous adoption must apply this before health or cleanup.
pub fn adoptable(d: &Deployment, name: &str, id: &str) -> bool {
    let state = d.state();
    if state.retirement.is_some() || state.company_deleted_at.is_some() {return false;}
    if state.rollouts.iter().any(|o| o.retained_source_ids.iter().any(|retained| retained == id)) {return false;}
    if state.create_attempts.iter().any(|a| a.allocation.is_some() && !a.runtime_observed) { return false; }
    if let Some(prefix) = &state.active_prefix {
        return name.starts_with(prefix);
    }
    !state.rollouts.iter().any(|o| name.starts_with(&o.prefix) || o.previous.contains(&id.to_string()) && o.readiness_verified)
}

fn digest(s: &str) -> bool { s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) }

pub fn validate(old: &DeploymentSpec, next: &DeploymentSpec) -> Result<(), String> {
    next.validate().map_err(|e| e.to_string())?;
    if old.id != next.id || old.namespace != next.namespace || old.routes != next.routes || old.auth != next.auth
        || old.account_id != next.account_id || old.user_id != next.user_id || old.maintenance != next.maintenance {
        return Err("rollout cannot change identity, namespace, routes, maintenance or request authentication".into());
    }
    for spec in [old, next] {
        let vm = spec.vm.as_ref().ok_or("rollout requires a managed Firecracker service")?;
        if vm.company_policy.is_some() {
            return Err("company policy requires the durable autoscaler allocation path; rollout-candidate creation is not supported".into());
        }
        if vm.driver != Driver::Firecracker || vm.workspace.is_some() || vm.workspace_archive.is_some()
            || vm.mounts.iter().any(|m| !m.read_only) || spec.ingress.as_ref().is_some_and(|i| i.cloud)
            || vm.open_ports.iter().any(|port| *port != vm.port) || spec.routes.is_empty() {
            return Err("rollout supports stateless Firecracker services with read-only mounts and app-lb ingress only".into());
        }
    }
    let vm = next.vm_spec();
    // A blank store is the global one, which `GlobalStore::new` only accepts
    // over HTTPS (or to loopback, which is this host and attests nothing new).
    if !next.artifact.as_ref().is_some_and(|a| digest(&a.artifact_ref) && (a.store.starts_with("https://") || a.store.trim().is_empty())) {
        return Err("pinned HTTPS rootfs artifact required; catalog name/size cannot attest preinstalled images".into());
    }
    if vm.mounts.iter().any(|m| !digest(&m.artifact_ref) || m.digest.as_deref() != Some(m.artifact_ref.as_str())) {
        return Err("every candidate mount must pin ref and digest to the same lowercase SHA256".into());
    }
    if next.health.path.is_none() || next.scaling.max_replicas == 0 {
        return Err("candidate requires HTTP health check and nonzero capacity".into());
    }
    if !next.health.expected_header.as_ref().is_some_and(|h| h.name.eq_ignore_ascii_case("x-heyo-revision")
        && matches!(h.value.len(), 40 | 64) && h.value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())) {
        return Err("rollout requires health.expected_header x-heyo-revision with exact lowercase Git SHA from the immutable service build".into());
    }
    Ok(())
}

#[async_trait::async_trait]
pub trait Runtime: Send + Sync {
    async fn prepare(&self, spec: &DeploymentSpec, generation: &str, progress: tokio::sync::watch::Sender<String>) -> Result<DeploymentSpec, String>;
    async fn list(&self) -> Result<Vec<heyo_sdk::SandboxInfo>, String>;
    /// Err proves no VM was created. Ok(None) requires inventory reconciliation.
    async fn create(&self, spec: &DeploymentSpec, name: &str) -> Result<Option<String>, String>;
    async fn healthy(&self, info: &heyo_sdk::SandboxInfo, spec: &DeploymentSpec) -> Option<std::net::SocketAddr>;
    async fn retire(&self, id: &str, deployment: &str, stopped_only: bool) -> Result<(), String>;
    async fn reclaim(&self, id: &str, name: &str) -> Result<bool, String>;
}

struct Live { scaler: Arc<crate::autoscale::Autoscaler>, jobs: Arc<crate::jobs::Jobs> }

/// Saved operation identities outlive the active autoscaler generation. Settle
/// selection metadata before reclamation or history pruning can lose that link.
pub(crate) fn reconcile_tags(registry: &Registry, operation: &Operation) -> Result<(), String> {
    let spec = operation.prepared.as_ref().unwrap_or(&operation.spec);
    for allocation in &operation.allocations {
        if let Some(id) = &allocation.sandbox_id {
            registry.generated_tags.settle_allocation(spec, &allocation.name, id)?;
        } else if !allocation.attempted {
            registry.generated_tags.cancel_allocation(spec, &allocation.name)?;
        }
    }
    Ok(())
}

/// Whether [`reconcile_tags`] would change nothing.
fn tags_settled(known: &crate::tagging::Known, operation: &Operation) -> bool {
    let spec = operation.prepared.as_ref().unwrap_or(&operation.spec);
    operation.allocations.iter().all(|allocation| match &allocation.sandbox_id {
        Some(id) => known.settled(spec, &allocation.name, id),
        None => allocation.attempted || known.cancelled(spec, &allocation.name),
    })
}

#[async_trait::async_trait]
impl Runtime for Live {
    async fn prepare(&self, spec: &DeploymentSpec, generation: &str, progress: tokio::sync::watch::Sender<String>) -> Result<DeploymentSpec, String> { self.jobs.prepare_candidate(spec, generation, progress).await }
    async fn list(&self) -> Result<Vec<heyo_sdk::SandboxInfo>, String> { self.scaler.vms().list().await.map_err(|e| e.to_string()) }
    async fn create(&self, spec: &DeploymentSpec, name: &str) -> Result<Option<String>, String> { self.scaler.create_candidate(spec, name).await }
    async fn healthy(&self, info: &heyo_sdk::SandboxInfo, spec: &DeploymentSpec) -> Option<std::net::SocketAddr> {
        if !self.scaler.candidate_identity_confirmed(spec, info) { return None; }
        let addr = crate::vm::routable_addr(info, spec.vm_spec().port).ok()?;
        if spec.scaling.idle_action == crate::config::IdleAction::Suspend
            && self.scaler.vms().require_stateful(&info.id, spec.vm_spec().driver).await.ok()? {
            return None;
        }
        crate::health::probe(addr, &spec.health).await.then_some(addr)
    }
    async fn retire(&self, id: &str, deployment: &str, stopped_only: bool) -> Result<(), String> {
        let vms = self.scaler.vms();
        // A lost delete response or record write must be recoverable without
        // recreating the predecessor. NotFound alone cannot prove reclamation.
        if vms.firecracker_reclaimed(id).await? { return Ok(()); }
        let info = vms.connect(id.into()).map_err(|e| e.to_string())?.info().await.map_err(|e| e.to_string())?;
        if info.id != id || crate::vm::owner_of(&info.name) != Some(deployment) {
            return Err("predecessor runtime identity mismatch".into());
        }
        if stopped_only && info.status != heyo_sdk::SandboxStatus::Stopped {
            return Err("retained source is no longer stopped".into());
        }
        if !self.reclaim(id, &info.name).await? {
            return Err("predecessor reclamation is not confirmed".into());
        }
        Ok(())
    }
    async fn reclaim(&self, id: &str, name: &str) -> Result<bool, String> {
        let vms = self.scaler.vms();
        // Also checks capability before deletion on an older backend, and
        // recovers a lost delete response without relying on a missing listing.
        if vms.firecracker_reclaimed(id).await? { return Ok(true); }
        let info = vms.connect(id.into()).map_err(|e| e.to_string())?.info().await.map_err(|e| e.to_string())?;
        if info.id != id || info.name != name { return Err("candidate runtime identity mismatch".into()); }
        if matches!(info.status, heyo_sdk::SandboxStatus::Provisioning | heyo_sdk::SandboxStatus::Unknown) { return Ok(false); }
        if !vms.binds(id).await.map_err(|e| e.to_string())?.is_empty() { return Err("candidate has external proxy references".into()); }
        vms.kill(id).await.map_err(|e| e.to_string())?;
        vms.firecracker_reclaimed(id).await
    }
}

pub struct Rollouts {
    registry: Arc<Registry>,
    runtime: Arc<dyn Runtime>,
    scaler: Option<Arc<crate::autoscale::Autoscaler>>,
    // One worker per process; admission writes only intents. The registry's
    // per-deployment files require a single owning app-lb process, as before.
    worker: tokio::sync::Mutex<HashMap<String, Vec<Arc<VmBackend>>>>,
}

impl Rollouts {
    pub fn new(registry: Arc<Registry>, scaler: Arc<crate::autoscale::Autoscaler>, jobs: Arc<crate::jobs::Jobs>) -> Self {
        Self { registry, runtime: Arc::new(Live { scaler: scaler.clone(), jobs }), scaler: Some(scaler), worker: tokio::sync::Mutex::new(HashMap::new()) }
    }

    /// Caller quiesces autoscale before acquiring the registry writer lock.
    pub fn admit(&self, d: &Arc<Deployment>, request: Request) -> Result<Operation, String> {
        let hash = fingerprint(&request.spec);
        if let Some(o) = d.state().rollouts.iter().find(|o| o.operation_id == request.operation_id) {
            return if o.source_revision == request.expected_revision && o.target_spec_sha256 == hash { Ok(o.clone()) }
                else { Err("operation_id reused with different payload".into()) };
        }
        if request.operation_id.is_empty() || request.operation_id.len() > 128
            || !request.operation_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err("operation_id requires 1-128 ASCII letters, digits, hyphen or underscore".into());
        }
        if reserved(d) || d.state().rollout_revision != request.expected_revision { return Err("deployment reserved or revision changed".into()); }
        validate(&d.spec, &request.spec)?;
        if !d.pending().is_empty() || !d.state().suspending.is_empty() || d.backends().is_empty() || d.backends().iter().any(|b| b.is_draining()) {
            return Err("source must have a stable serving pool without pending or draining replicas".into());
        }
        let prefix = format!("applb-{}-r{:x}", d.spec.id, Sha256::digest(format!("{}:{}", request.expected_revision, request.operation_id)));
        let count = request.spec.scaling.min_replicas.max(request.spec.scaling.warm_pool).max(1);
        let o = Operation { operation_id: request.operation_id, deployment: d.spec.id.clone(), source_revision: request.expected_revision,
            target_spec_sha256: hash, status: "running".into(), phase: "preparing".into(), readiness_verified: false, previous_stopped: false,
            error: None, preparation_stage: None, prefix: prefix.clone(), allocations: (0..count).map(|i| Allocation { name: format!("{prefix}{i:08x}"), sandbox_id: None, attempted: false }).collect(),
            previous: d.backends().iter().map(|b| b.sandbox_id.clone()).chain(d.state().suspended.iter().cloned()).collect(), stopped: vec![],
            deadline: now_secs() + request.spec.scaling.boot_timeout_secs.max(30).min(1800), drain_deadline: None, spec: request.spec, prepared: None,
            reclaimed_candidate_ids: vec![], failure_settled: false, retained_source_ids: vec![] };
        let mut state = (*d.state()).clone(); state.rollouts.push(o.clone());
        self.save(d, state)?;
        Ok(o)
    }

    /// Explicit recovery of the source-inventory fence, never an uncertain create
    /// or cutover. Match the worker's lock order before inspecting live sources.
    pub async fn resume_sources(&self, id: &str, operation: &str, expected_revision: &str) -> Result<Operation, String> {
        let _worker = self.worker.lock().await;
        let _lifecycle = match &self.scaler { Some(s) => Some(s.rollout_guard().await), None => None };
        let _change = self.registry.change_guard().await;
        let d = self.registry.get(id).ok_or("deployment not found")?;
        let state = d.state();
        let index = state.rollouts.iter().position(|o| o.operation_id == operation).ok_or("rollout not found")?;
        let mut o = state.rollouts[index].clone();
        if state.retirement.is_some() || state.rollout_revision != expected_revision || o.source_revision != expected_revision {
            return Err("source revision changed or deployment retiring".into());
        }
        if o.status != "reconciliation_required" || o.phase != "preparing"
            || o.error.as_deref() != Some("untracked source allocations require reconciliation before rollout")
            || o.readiness_verified || o.previous_stopped || o.prepared.is_some() || !o.stopped.is_empty()
            || o.allocations.iter().any(|a| a.attempted || a.sandbox_id.is_some()) {
            return Err("only an unattempted source-inventory fence can be resumed".into());
        }
        if d.backends().is_empty() || d.backends().iter().any(|b| b.is_draining())
            || !d.pending().is_empty() || !state.suspending.is_empty() || !state.adopted.is_empty()
            || state.route_handoff.is_some() {
            return Err("source serving pool is not stable".into());
        }
        validate(&d.spec, &o.spec)?;
        let fleet = self.runtime.list().await?;
        let untracked: Vec<_> = fleet.iter().filter(|s| crate::vm::owner_of(&s.name) == Some(id)
            && (adoptable(&d, &s.name, &s.id) || o.retained_source_ids.contains(&s.id)) && !o.previous.contains(&s.id)).collect();
        for source in untracked {
            if self.registry.allocation_protects(&source.id) || self.registry.adopter_of(&source.id).is_some()
                || self.registry.deployments().values().any(|other|
                other.spec.id != id && (other.backends().iter().any(|b| b.sandbox_id == source.id)
                    || protected_ids(&other.state()).any(|v| v == &source.id))) {
                return Err("source allocation has another owner".into());
            }
            match source.status {
                heyo_sdk::SandboxStatus::Stopped => {
                    if !o.retained_source_ids.contains(&source.id) { o.retained_source_ids.push(source.id.clone()); }
                }
                _ => return Err(format!("untracked source {} is not confirmed stopped", source.id)),
            }
        }
        for backend in d.backends().iter() {
            let source = fleet.iter().find(|s| s.id == backend.sandbox_id && crate::vm::owner_of(&s.name) == Some(id))
                .ok_or("serving source missing from runtime inventory")?;
            if source.status != heyo_sdk::SandboxStatus::Running || self.runtime.healthy(source, &d.spec).await.is_none() {
                return Err("serving source is unhealthy".into());
            }
        }
        o.status = "running".into(); o.error = None;
        o.deadline = now_secs() + o.spec.scaling.boot_timeout_secs.clamp(30, 1800);
        let mut next = (*state).clone(); next.rollouts[index] = o.clone(); self.save(&d, next)?;
        Ok(o)
    }

    /// Recover only a committed generation, recording explicitly selected old
    /// sources before the worker performs any destructive action.
    pub async fn recover_cleanup(&self, id: &str, operation: &str, request: &CleanupRequest) -> Result<Operation, String> {
        let _worker = self.worker.lock().await;
        let _lifecycle = match &self.scaler { Some(s) => Some(s.rollout_guard().await), None => None };
        let _change = self.registry.change_guard().await;
        let d = self.registry.get(id).ok_or("deployment not found")?;
        let state = d.state();
        let index = state.rollouts.iter().position(|o| o.operation_id == operation).ok_or("rollout not found")?;
        let mut o = state.rollouts[index].clone();
        if state.retirement.is_some() || state.rollout_revision != request.expected_revision
            || index + 1 != state.rollouts.len() || state.active_prefix.as_ref() != Some(&o.prefix)
            || !o.readiness_verified || o.prepared.as_ref().map(fingerprint) != Some(fingerprint(&d.spec)) {
            return Err("committed generation or revision does not match".into());
        }
        if !((o.phase == "draining" && (o.status == "running" || o.status == "reconciliation_required"
                && o.error.as_deref() == Some("post-cutover verification/stop deadline elapsed; generations retained")))
            || (o.phase == "complete" && o.status == "succeeded")) {
            return Err("only committed cleanup can be recovered".into());
        }
        if o.allocations.is_empty() || !d.pending().is_empty() || !state.suspending.is_empty()
            || !state.suspended.is_empty() || !state.adopted.is_empty() || state.route_handoff.is_some() {
            return Err("active generation is not stable".into());
        }
        validate(&d.spec, &o.spec)?;
        let fleet = self.runtime.list().await?;
        for a in &o.allocations {
            let info = fleet.iter().find(|s| Some(&s.id) == a.sandbox_id.as_ref() && s.name == a.name)
                .ok_or("active allocation missing")?;
            if info.status != heyo_sdk::SandboxStatus::Running || Some(&info.image) != d.spec.vm_spec().image.as_ref()
                || self.runtime.healthy(info, &d.spec).await.is_none()
                || !d.backends().iter().any(|b| b.sandbox_id == info.id && !b.is_draining()) {
                return Err("active allocation is not healthy and routable".into());
            }
        }
        for source in &request.retained_source_ids {
            if !o.retained_source_ids.contains(source) { return Err("cleanup target is not a retained source".into()); }
            if !o.stopped.contains(source) {
                let Some(info) = fleet.iter().find(|s| &s.id == source) else {
                    // Only an already-persisted cleanup intent may recover a
                    // lost deletion response. The worker still needs a receipt.
                    if o.previous.contains(source) { continue; }
                    return Err("retained source missing from inventory".into());
                };
                if info.status != heyo_sdk::SandboxStatus::Stopped || crate::vm::owner_of(&info.name) != Some(id) {
                    return Err("retained source is not stopped or owned by this deployment".into());
                }
            }
        }
        for source in o.previous.iter().chain(request.retained_source_ids.iter()) {
            if d.backends().iter().any(|b| &b.sandbox_id == source)
                || o.allocations.iter().any(|a| a.sandbox_id.as_ref() == Some(source))
                || self.registry.allocation_protects(source) || self.registry.adopter_of(source).is_some()
                || self.registry.deployments().values().any(|other| other.spec.id != id
                    && (other.backends().iter().any(|b| &b.sandbox_id == source)
                        || protected_ids(&other.state()).any(|v| v == source))) {
                return Err("cleanup target has a serving allocation or another owner".into());
            }
        }
        // Replays do not extend the worker's deadline or add new destruction to
        // an operation already running. A fresh request follows completion.
        if o.status == "running" {
            return if request.retained_source_ids.iter().all(|s| o.previous.contains(s)) { Ok(o) }
                else { Err("cleanup already running with different targets".into()) };
        }
        for source in &request.retained_source_ids {
            if !o.previous.contains(source) { o.previous.push(source.clone()); }
        }
        if o.previous.iter().all(|s| o.stopped.contains(s)) { return Ok(o); }
        o.status = "running".into(); o.phase = "draining".into(); o.previous_stopped = false; o.error = None;
        o.drain_deadline = Some(now_secs());
        let mut next = (*state).clone(); next.rollouts[index] = o.clone(); self.save(&d, next)?;
        Ok(o)
    }

    fn save(&self, d: &Arc<Deployment>, mut state: DeploymentState) -> Result<(), String> {
        for operation in &state.rollouts {
            reconcile_tags(&self.registry, operation)?;
        }
        if let Err(e) = self.registry.persist_snapshot(d, &state) {
            // Rename may already have happened. Freeze in memory, preserve all
            // allocation evidence, and let restart read the durable authority.
            if let Some(o) = state.rollouts.last_mut() {
                if o.status != "failed" { o.status = "reconciliation_required".into(); }
                o.error = Some(format!("persistence outcome uncertain: {e}"));
            }
            let before = d.state();
            for op in &mut state.rollouts {
                if let Some(old) = before.rollouts.iter().find(|old| old.operation_id == op.operation_id) {
                    if op.status == "failed" {
                        op.failure_settled = old.failure_settled;
                        op.reclaimed_candidate_ids = old.reclaimed_candidate_ids.clone();
                    }
                }
            }
            d.set_state(state);
            return Err(e.to_string());
        }
        d.set_state(state); Ok(())
    }

    pub async fn tick(&self) {
        let _retirement=self.registry.pass_lease().await;
        let mut retiring = self.worker.lock().await;
        let deployments = self.registry.deployments();
        // Past rollouts are kept, so read the tags once for all of them.
        let known = deployments.values().any(|d| d.spec.account_id.is_some() && !d.state().rollouts.is_empty())
            .then(|| self.registry.generated_tags.known()).transpose()
            .inspect_err(|error| tracing::warn!(%error, "historical rollout tagging will retry")).ok();
        for d in deployments.values() {
            for operation in d.state().rollouts.iter().filter(|_| known.is_some()) {
                if known.as_ref().and_then(Option::as_ref).is_some_and(|known| tags_settled(known, operation)) { continue; }
                if let Err(error) = reconcile_tags(&self.registry, operation) {
                    tracing::warn!(%error, deployment=%d.spec.id, "historical rollout tagging will retry");
                }
            }
            if d.state().retirement.is_some() {continue;}
            if let Some(index) = d.state().rollouts.iter().position(|o| o.status == "running"
                || o.status == "failed" && !o.failure_settled) {
                if let Err(e) = self.advance(d.clone(), index, &mut retiring).await {
                    tracing::warn!(deployment=%d.spec.id, error=%e, "candidate rollout paused");
                }
            }
        }
    }

    async fn record(&self, d: &Arc<Deployment>, index: usize, o: Operation) -> Result<(), String> {
        let _guard = self.registry.change_guard().await;
        if !self.registry.get(&d.spec.id).is_some_and(|live| Arc::ptr_eq(&live, d)) { return Err("deployment changed".into()); }
        let mut state = (*d.state()).clone(); state.rollouts[index] = o;
        self.save(d, state)
    }

    async fn advance(&self, d: Arc<Deployment>, index: usize, retiring: &mut HashMap<String, Vec<Arc<VmBackend>>>) -> Result<(), String> {
        let mut o = d.state().rollouts[index].clone();
        if o.status == "failed" && !o.failure_settled {
            return self.settle_failure(&d, index, o).await;
        }
        if o.phase != "draining" && now_secs() >= o.deadline {
            o.status = "failed".into();
            o.error = Some(if o.phase == "preparing" {
                format!("candidate artifact preparation deadline expired during {}; source retained",
                    o.preparation_stage.as_deref().unwrap_or("initializing"))
            } else { "candidate readiness deadline elapsed; source retained".into() });
            return self.record(&d, index, o).await;
        }
        if o.phase == "preparing" {
            if self.runtime.list().await?.iter().any(|info| crate::vm::owner_of(&info.name) == Some(&d.spec.id)
                && ((adoptable(&d, &info.name, &info.id) && !o.previous.contains(&info.id))
                    || (o.retained_source_ids.contains(&info.id) && info.status != heyo_sdk::SandboxStatus::Stopped))) {
                o.status = "reconciliation_required".into(); o.error = Some("untracked source allocations require reconciliation before rollout".into());
                return self.record(&d, index, o).await;
            }
            let (progress, mut stages) = tokio::sync::watch::channel("initializing".to_string());
            // Rootfs transfers can legitimately exceed two minutes. Preparation
            // shares the persisted rollout deadline; restart never resets it.
            let result = {
                let preparation = tokio::time::timeout(Duration::from_secs(o.deadline.saturating_sub(now_secs())),
                    self.runtime.prepare(&o.spec, &o.prefix, progress));
                tokio::pin!(preparation);
                let mut progress_open = true;
                loop {
                    tokio::select! {
                        result = &mut preparation => break result,
                        changed = stages.changed(), if progress_open => {
                            if changed.is_err() { progress_open = false; continue; }
                            // Diagnostics must not suspend polling preparation's
                            // HTTP futures while waiting for a durable write.
                            // The phase transition below persists the final stage.
                            let stage = stages.borrow_and_update().clone();
                            d.mutate_state(|state| {
                                state.rollouts[index].preparation_stage = Some(stage);
                            });
                        }
                    }
                }
            };
            o.preparation_stage = Some(stages.borrow().clone());
            let stage = o.preparation_stage.as_deref().unwrap_or("initializing");
            match result {
                Ok(Ok(spec)) if now_secs() < o.deadline => { o.prepared = Some(spec); o.phase = "creating".into(); }
                Ok(Err(_)) => {
                    // Remote errors can echo credentials or response bodies.
                    // Persist our bounded stage/status codes, never that text.
                    o.status = "failed".into();
                    o.error = Some(format!("candidate artifact preparation failed during {stage}; source retained"));
                }
                _ => {
                    o.status = "failed".into();
                    o.error = Some(format!("candidate artifact preparation deadline expired during {stage}; source retained"));
                }
            }
            return self.record(&d, index, o).await;
        }
        if o.phase == "creating" {
            for i in 0..o.allocations.len() {
                if o.allocations[i].sandbox_id.is_some() { continue; }
                if o.allocations[i].attempted {
                    let fleet = self.runtime.list().await?;
                    let matches: Vec<_> = fleet.iter().filter(|info| info.name == o.allocations[i].name).collect();
                    if matches.len() == 1 && self.scaler.as_ref().is_none_or(|s| s.candidate_identity_confirmed(&o.spec, matches[0])) {
                        o.allocations[i].sandbox_id = Some(matches[0].id.clone());
                    }
                    else { o.status = "reconciliation_required".into(); o.error = Some("allocation outcome unknown; create will not be repeated".into()); }
                    return self.record(&d, index, o).await;
                }
                o.allocations[i].attempted = true;
                self.record(&d, index, o.clone()).await?; // durable BEFORE create
                match tokio::time::timeout(Duration::from_secs(120), self.runtime.create(o.prepared.as_ref().ok_or("missing prepared spec")?, &o.allocations[i].name)).await {
                    Ok(Ok(Some(id))) => o.allocations[i].sandbox_id = Some(id),
                    Ok(Err(_)) => {
                        // A local failure, e.g. writing the pending credential, has
                        // no VM to discover or reclaim. Settle any earlier candidates.
                        o.allocations[i].attempted = false;
                        o.status = "failed".into();
                        o.error = Some("candidate creation failed before submission; source retained".into());
                    }
                    Ok(Ok(None)) | Err(_) => { /* uncertain: never repeat the create */ }
                }
                return self.record(&d, index, o).await;
            }
            o.phase = "verifying".into();
            return self.record(&d, index, o).await;
        }
        if o.phase == "verifying" {
            let fleet = self.runtime.list().await?;
            let mut ready = Vec::new();
            for a in &o.allocations {
                let Some(info) = fleet.iter().find(|v| Some(&v.id) == a.sandbox_id.as_ref() && v.name == a.name) else { return Ok(()); };
                if Some(&info.image) != o.prepared.as_ref().and_then(|s| s.vm_spec().image.as_ref()) {
                    o.status = "reconciliation_required".into(); o.error = Some("candidate image identity mismatch".into());
                    return self.record(&d, index, o).await;
                }
                let Some(addr) = self.runtime.healthy(info, &o.spec).await else { return Ok(()); };
                ready.push(Arc::new(VmBackend::from_sandbox(info, addr)));
            }
            let _lifecycle = match &self.scaler { Some(s) => Some(s.rollout_guard().await), None => None };
            let _guard = self.registry.change_guard().await;
            if d.state().rollout_revision != o.source_revision || !self.registry.get(&d.spec.id).is_some_and(|live| Arc::ptr_eq(&live, &d)) {
                return Err("source revision changed before cutover".into());
            }
            let next = Arc::new(Deployment::new(o.prepared.clone().ok_or("missing prepared spec")?));
            let mut state = (*d.state()).clone();
            state.rollout_revision = revision(); state.active_prefix = Some(o.prefix.clone());
            state.suspended.clear(); // previous-generation retained VMs must never resume into the new pool
            o.readiness_verified = true; o.phase = "draining".into();
            o.drain_deadline = Some(now_secs() + d.spec.scaling.drain_timeout_secs);
            state.rollouts[index] = o.clone();
            // Active generation and exact retiring IDs land atomically, before
            // routing changes. On ambiguous persistence preserve BOTH pools.
            if let Err(e) = self.registry.persist_snapshot(&next, &state) {
                let mut frozen = (*d.state()).clone();
                frozen.rollouts[index].status = "reconciliation_required".into();
                frozen.rollouts[index].error = Some(format!("cutover persistence uncertain: {e}"));
                d.set_state(frozen); return Err(e.to_string());
            }
            next.set_state(state); next.set_backends(ready);
            retiring.insert(o.prefix.clone(), (*d.backends()).clone());
            // Fence admission on old Arcs before publication. Already-acquired
            // requests retain their Arc/counter and finish normally.
            for b in d.backends().iter() { b.set_draining(true); }
            self.registry.publish(next);
            d.ready_signal.notify_waiters();
            return Ok(());
        }
        if o.phase == "draining" {
            if now_secs() > o.drain_deadline.unwrap_or(0).saturating_add(300) {
                o.status = "reconciliation_required".into(); o.error = Some("post-cutover verification/stop deadline elapsed; generations retained".into());
                return self.record(&d, index, o).await;
            }
            // Restart may precede startup adoption. Do not stop the old service
            // until the committed active generation is healthy AND routable.
            let fleet = self.runtime.list().await?;
            let mut active = Vec::new();
            for allocation in &o.allocations {
                let Some(info) = fleet.iter().find(|v| Some(&v.id) == allocation.sandbox_id.as_ref() && v.name == allocation.name) else { return Ok(()); };
                if Some(&info.image) != d.spec.vm_spec().image.as_ref() { return Err("active generation image identity mismatch".into()); }
                let Some(addr) = self.runtime.healthy(info, &d.spec).await else { return Ok(()); };
                let backend = d.backends().iter().find(|b| b.sandbox_id == info.id).cloned()
                    .unwrap_or_else(|| Arc::new(VmBackend::from_sandbox(info, addr)));
                active.push(backend);
            }
            {
                let _lifecycle = match &self.scaler { Some(s) => Some(s.rollout_guard().await), None => None };
                d.set_backends(active);
                d.ready_signal.notify_waiters();
            }
            let old = retiring.get(&o.prefix);
            if old.is_some_and(|pool| pool.iter().any(|b| b.in_flight() != 0)) && now_secs() < o.drain_deadline.unwrap_or(u64::MAX) { return Ok(()); }
            for id in &o.previous {
                if o.stopped.contains(id) { continue; }
                // Stateless predecessors retain only their operation history,
                // not disks or TAP reservations. The legacy stopped receipt is
                // written only after the daemon confirms complete reclamation.
                tokio::time::timeout(Duration::from_secs(30), self.runtime.retire(id, &o.deployment, o.retained_source_ids.contains(id))).await.map_err(|e| e.to_string())??;
                o.stopped.push(id.clone());
                self.record(&d, index, o.clone()).await?;
            }
            o.previous_stopped = true; o.status = "succeeded".into(); o.phase = "complete".into();
            retiring.remove(&o.prefix);
            return self.record(&d, index, o).await;
        }
        Ok(())
    }

    async fn settle_failure(&self, d: &Arc<Deployment>, index: usize, mut o: Operation) -> Result<(), String> {
        if o.readiness_verified || !matches!(o.phase.as_str(), "preparing" | "creating" | "verifying") { return Ok(()); }
        validate(&o.spec, &o.spec)?;
        let _lifecycle = match &self.scaler { Some(s) => Some(s.rollout_guard().await), None => None };
        let _change = self.registry.change_guard().await;
        if !self.registry.get(&d.spec.id).is_some_and(|live| Arc::ptr_eq(&live, d)) { return Err("deployment changed".into()); }
        let fleet = self.runtime.list().await?;
        for allocation_index in 0..o.allocations.len() {
            if !o.allocations[allocation_index].attempted {
                if o.allocations[allocation_index].sandbox_id.is_some() { return Err("unattempted allocation has runtime identity".into()); }
                continue;
            }
            if o.allocations[allocation_index].sandbox_id.is_none() {
                let matches: Vec<_> = fleet.iter().filter(|info| info.name == o.allocations[allocation_index].name).collect();
                if matches.len() != 1 || matches!(matches[0].status, heyo_sdk::SandboxStatus::Provisioning | heyo_sdk::SandboxStatus::Unknown) { return Ok(()); }
                if self.scaler.as_ref().is_some_and(|s| !s.candidate_identity_confirmed(&o.spec, matches[0])) { return Ok(()); }
                o.allocations[allocation_index].sandbox_id = Some(matches[0].id.clone());
                let mut state = (*d.state()).clone(); state.rollouts[index] = o.clone(); self.save(d, state)?;
            }
            let allocation = &o.allocations[allocation_index];
            let id = allocation.sandbox_id.as_ref().unwrap().clone();
            self.registry.generated_tags.settle_allocation(o.prepared.as_ref().unwrap_or(&o.spec), &allocation.name, &id)?;
            if o.reclaimed_candidate_ids.contains(&id) { continue; }
            if let Some(info) = fleet.iter().find(|info| info.id == id) {
                if info.name != allocation.name { return Err("candidate runtime identity mismatch".into()); }
            }
            if self.reclamation_protected(&o.deployment, &o.operation_id, &id, &allocation.name) { return Ok(()); }
            if !self.runtime.reclaim(&id, &allocation.name).await? { return Ok(()); }
            o.reclaimed_candidate_ids.push(id);
            let mut state = (*d.state()).clone(); state.rollouts[index] = o.clone(); self.save(d, state)?;
        }
        o.failure_settled = true;
        let mut state = (*d.state()).clone(); state.rollouts[index] = o; self.save(d, state)
    }

    fn reclamation_protected(&self, deployment: &str, operation_id: &str, id: &str, name: &str) -> bool {
        self.registry.deployments().values().any(|d| {
            let state = d.state();
            d.backends().iter().any(|b| b.sandbox_id == id) || d.pending().iter().any(|p| p.sandbox_id == id)
                || state.suspended.iter().any(|v| v == id)
                || state.active_prefix.as_ref().is_some_and(|prefix| name.starts_with(prefix))
                || state.route_handoff.is_some()
                || self.registry.allocation_protects(id)
                || state.create_attempts.iter().any(|a| a.sandbox_id.as_deref() == Some(id))
                || state.retirement.as_ref().is_some_and(|r| r.inventory.iter().any(|v| v == id)
                    || r.request.targets.iter().any(|t| t.backend_sandbox_id == id))
                || state.rollouts.iter().any(|other| other.previous.iter().any(|v| v == id)
                    || (other.operation_id != operation_id || d.spec.id != deployment)
                        && other.allocations.iter().any(|a| a.sandbox_id.as_deref() == Some(id)))
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Mutex, atomic::{AtomicBool, Ordering}};

    #[derive(Default)]
    struct Fake {
        created: Mutex<Vec<(String, String)>>,
        statuses: Mutex<HashMap<String, heyo_sdk::SandboxStatus>>,
        sequence: std::sync::atomic::AtomicUsize,
        stopped: Mutex<Vec<String>>,
        healthy: AtomicBool,
        reject_create: AtomicBool,
        lose_response: AtomicBool,
        hide: AtomicBool,
        stop_failure: AtomicBool,
        reclaim_lose_response: AtomicBool,
        prepare_delay: Mutex<Duration>,
        prepare_failure: AtomicBool,
        prepare_http: Mutex<Option<String>>,
    }
    fn info(id: &str, name: &str) -> heyo_sdk::SandboxInfo {
        serde_json::from_value(serde_json::json!({"id":id,"name":name,"status":"running","image":"verified-rootfs",
            "uptime_secs":1,"is_deployed":true,"status_changed_at":"","urls":[],"guest_ip":"127.0.0.1"})).unwrap()
    }
    #[async_trait::async_trait]
    impl Runtime for Fake {
        async fn prepare(&self, spec: &DeploymentSpec, _: &str, progress: tokio::sync::watch::Sender<String>) -> Result<DeploymentSpec, String> {
            progress.send_replace("blob_download".into());
            let url = self.prepare_http.lock().unwrap().clone();
            if let Some(url) = url {
                reqwest::Client::new().get(url).timeout(Duration::from_secs(1)).send().await
                    .map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?;
            }
            let delay = *self.prepare_delay.lock().unwrap();
            tokio::time::sleep(delay).await;
            if self.prepare_failure.load(Ordering::SeqCst) {
                progress.send_replace("blob_http_403".into());
                return Err("remote response containing credential-super-secret".into());
            }
            let mut prepared = spec.clone(); prepared.vm.as_mut().unwrap().image = Some("verified-rootfs".into()); Ok(prepared)
        }
        async fn list(&self) -> Result<Vec<heyo_sdk::SandboxInfo>, String> {
            if self.hide.load(Ordering::SeqCst) { return Ok(vec![]); }
            Ok(self.created.lock().unwrap().iter().map(|(id,name)| {
                let mut value = info(id,name);
                if let Some(status) = self.statuses.lock().unwrap().get(id) { value.status = status.clone(); }
                value
            }).collect())
        }
        async fn create(&self, spec: &DeploymentSpec, name: &str) -> Result<Option<String>, String> {
            assert_eq!(spec.vm_spec().image.as_deref(), Some("verified-rootfs"));
            if self.reject_create.swap(false, Ordering::SeqCst) { return Err("cannot pin collector credential".into()); }
            let mut created = self.created.lock().unwrap();
            let id = format!("candidate-{}", self.sequence.fetch_add(1, Ordering::SeqCst)); created.push((id.clone(), name.into()));
            Ok((!self.lose_response.swap(false, Ordering::SeqCst)).then_some(id))
        }
        async fn healthy(&self, _: &heyo_sdk::SandboxInfo, _: &DeploymentSpec) -> Option<std::net::SocketAddr> {
            self.healthy.load(Ordering::SeqCst).then(|| "127.0.0.1:4321".parse().unwrap())
        }
        async fn retire(&self, id: &str, deployment: &str, stopped_only: bool) -> Result<(), String> {
            assert_eq!(deployment, "svc");
            if stopped_only && self.statuses.lock().unwrap().get(id) != Some(&heyo_sdk::SandboxStatus::Stopped) {
                return Err("retained source is no longer stopped".into());
            }
            if !self.reclaim(id, "").await? { return Err("reclamation not confirmed".into()); }
            Ok(())
        }
        async fn reclaim(&self, id: &str, _: &str) -> Result<bool, String> {
            if self.stop_failure.load(Ordering::SeqCst) { return Err("delete or receipt failed".into()); }
            self.created.lock().unwrap().retain(|(candidate, _)| candidate != id);
            if self.reclaim_lose_response.swap(false, Ordering::SeqCst) { return Err("lost delete response".into()); }
            self.stopped.lock().unwrap().push(id.into()); Ok(true)
        }
    }
    fn spec() -> DeploymentSpec {
        let mut spec: DeploymentSpec = serde_json::from_value(serde_json::json!({"id":"svc", "vm":{"driver":"firecracker","image":"base","port":4321},
            "routes":[{"host":"svc.test"}],"health":{"path":"/ready","expected_header":{"name":"x-heyo-revision","value":"c".repeat(40)}},"scaling":{"min_replicas":1,"max_replicas":2},
            "artifact":{"store":"https://artifacts.test","ref":"a".repeat(64)}})).unwrap();
        spec.normalize(); spec
    }
    /// An engine over a runtime with no VMs.
    pub(crate) fn idle(registry: Arc<Registry>) -> Rollouts { engine(registry, Arc::new(Fake::default())) }
    /// A finished rollout of `spec` that made one VM.
    pub(crate) fn finished(spec: &DeploymentSpec, name: &str, sandbox: &str) -> Operation {
        serde_json::from_value(serde_json::json!({
            "operation_id":name,"deployment":spec.id,"source_revision":"","target_spec_sha256":"",
            "status":"succeeded","phase":"complete","readiness_verified":true,"previous_stopped":true,"error":null,
            "spec":spec,"prepared":null,"prefix":name,"allocations":[{"name":name,"sandbox_id":sandbox,"attempted":true}],
            "previous":[],"stopped":[],"deadline":0,"drain_deadline":null})).unwrap()
    }
    fn engine(registry: Arc<Registry>, runtime: Arc<Fake>) -> Rollouts {
        Rollouts { registry, runtime, scaler: None, worker: tokio::sync::Mutex::new(HashMap::new()) }
    }
    fn setup() -> (tempfile::TempDir, Arc<Registry>, Arc<Deployment>, Arc<Fake>, Rollouts, Request) {
        let dir = tempfile::tempdir().unwrap(); let registry = Arc::new(Registry::new(dir.path().join("state.json")));
        let d = registry.upsert(spec());
        d.set_backends(vec![Arc::new(VmBackend::new("old-exact-id".into(), "127.0.0.1:1234".parse().unwrap()))]);
        registry.persist_one("svc").unwrap();
        let runtime = Arc::new(Fake::default()); let e = engine(registry.clone(), runtime.clone());
        let mut desired = d.spec.clone(); desired.vm.as_mut().unwrap().start_command = Some("new-service".into());
        let request = Request { operation_id: "release_123".into(), expected_revision: d.state().rollout_revision.clone(), spec: desired };
        (dir, registry, d, runtime, e, request)
    }
    async fn to_verifying(e: &Rollouts) { for _ in 0..3 { e.tick().await; } }

    #[tokio::test]
    async fn source_recovery_preserves_stopped_history_across_restart_and_cutover() {
        let (dir, registry, d, runtime, e, request) = setup();
        runtime.created.lock().unwrap().extend([
            ("old-exact-id".into(), "applb-svc-000000000001".into()),
            ("parked".into(), "applb-svc-000000000002".into()),
        ]);
        runtime.statuses.lock().unwrap().insert("parked".into(), heyo_sdk::SandboxStatus::Stopped);
        runtime.healthy.store(true, Ordering::SeqCst);
        e.admit(&d, request.clone()).unwrap(); e.tick().await;
        assert_eq!(d.state().rollouts[0].status, "reconciliation_required");
        assert!(e.resume_sources("svc", &request.operation_id, "stale").await.is_err());
        let resumed = e.resume_sources("svc", &request.operation_id, &request.expected_revision).await.unwrap();
        assert_eq!(resumed.retained_source_ids, vec!["parked"]);
        assert_eq!(resumed.previous, vec!["old-exact-id"]);
        assert!(runtime.stopped.lock().unwrap().is_empty());
        let reloaded = Arc::new(Registry::new(dir.path().join("state.json")));
        reloaded.load().unwrap();
        let current = reloaded.get("svc").unwrap();
        assert!(!adoptable(&current, "applb-svc-000000000002", "parked"));
        assert!(protected_ids(&current.state()).any(|id| id == "parked"));
        let restarted = engine(reloaded.clone(), runtime.clone());
        for _ in 0..6 { restarted.tick().await; }
        assert_eq!(reloaded.get("svc").unwrap().state().rollouts[0].status, "succeeded");
        assert_eq!(*runtime.stopped.lock().unwrap(), vec!["old-exact-id"]);
        assert!(runtime.created.lock().unwrap().iter().any(|(id,_)| id == "parked"));
        assert!(registry.get("svc").unwrap().select(&[]).is_some());
    }

    #[tokio::test]
    async fn source_recovery_refuses_uncertain_creation_unhealthy_sources_and_revived_history() {
        let (_dir, _registry, d, runtime, e, request) = setup();
        runtime.created.lock().unwrap().extend([
            ("old-exact-id".into(), "applb-svc-000000000001".into()),
            ("parked".into(), "applb-svc-000000000002".into()),
        ]);
        runtime.statuses.lock().unwrap().insert("parked".into(), heyo_sdk::SandboxStatus::Stopped);
        e.admit(&d, request.clone()).unwrap(); e.tick().await;
        assert!(e.resume_sources("svc", &request.operation_id, &request.expected_revision).await.is_err());
        assert!(d.state().rollouts[0].retained_source_ids.is_empty());
        runtime.healthy.store(true, Ordering::SeqCst);
        for status in [heyo_sdk::SandboxStatus::Unknown, heyo_sdk::SandboxStatus::Provisioning,
            heyo_sdk::SandboxStatus::Failed, heyo_sdk::SandboxStatus::Paused, heyo_sdk::SandboxStatus::Running] {
            runtime.statuses.lock().unwrap().insert("parked".into(), status);
            assert!(e.resume_sources("svc", &request.operation_id, &request.expected_revision).await.is_err());
            assert!(d.state().rollouts[0].retained_source_ids.is_empty());
        }
        runtime.statuses.lock().unwrap().insert("parked".into(), heyo_sdk::SandboxStatus::Stopped);
        d.mutate_state(|s| s.rollouts[0].allocations[0].attempted = true);
        assert!(e.resume_sources("svc", &request.operation_id, &request.expected_revision).await.is_err());
        d.mutate_state(|s| s.rollouts[0].allocations[0].attempted = false);
        e.resume_sources("svc", &request.operation_id, &request.expected_revision).await.unwrap();
        runtime.statuses.lock().unwrap().insert("parked".into(), heyo_sdk::SandboxStatus::Running);
        e.tick().await;
        assert_eq!(d.state().rollouts[0].status, "reconciliation_required");
        assert!(e.resume_sources("svc", &request.operation_id, &request.expected_revision).await.is_err());
        assert!(d.select(&[]).is_some());
        assert!(runtime.stopped.lock().unwrap().is_empty());
        assert_eq!(runtime.created.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn progress_recording_does_not_starve_preparation_http() {
        let (dir, registry, d, runtime, e, request) = setup();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        *runtime.prepare_http.lock().unwrap() = Some(format!("http://{}/", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            axum::serve(listener, axum::Router::new().route("/", axum::routing::get(|| async { "ready" }))).await.unwrap();
        });
        e.admit(&d, request).unwrap();
        // An unrelated administrative writer must not consume a healthy
        // artifact request's timeout while the rollout saves diagnostic progress.
        let writer = registry.change_guard().await;
        tokio::join!(e.tick(), async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            drop(writer);
        });
        server.abort();
        let reloaded = Registry::new(dir.path().join("state.json"));
        reloaded.load().unwrap();
        let state = reloaded.get("svc").unwrap().state();
        assert_eq!(state.rollouts[0].phase, "creating", "{:?}", state.rollouts[0].error);
        assert_eq!(state.rollouts[0].status, "running");
        assert!(d.select(&[]).is_some());
        assert!(runtime.created.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn preparation_over_two_minutes_uses_remaining_durable_deadline() {
        let (_dir, _registry, d, runtime, e, request) = setup();
        *runtime.prepare_delay.lock().unwrap() = Duration::from_secs(150);
        e.admit(&d, request).unwrap();
        e.tick().await;
        let state = d.state();
        assert_eq!(state.rollouts[0].phase, "creating");
        assert_eq!(state.rollouts[0].status, "running");
        assert!(runtime.created.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn preparation_failure_and_deadline_preserve_source_and_durable_diagnostics() {
        for timeout in [false, true] {
            let (dir, _registry, d, runtime, e, request) = setup();
            *runtime.prepare_delay.lock().unwrap() = Duration::from_secs(if timeout { 301 } else { 1 });
            runtime.prepare_failure.store(!timeout, Ordering::SeqCst);
            e.admit(&d, request).unwrap();
            // A resumed operation gets only its remaining budget, not a fresh one.
            if timeout { d.mutate_state(|s| s.rollouts[0].deadline = now_secs() + 3); }
            let started = tokio::time::Instant::now();
            e.tick().await;
            assert!(started.elapsed() <= Duration::from_secs(3));
            let reloaded = Registry::new(dir.path().join("state.json"));
            reloaded.load().unwrap();
            let state = reloaded.get("svc").unwrap().state();
            let op = &state.rollouts[0];
            assert_eq!(op.status, "failed");
            assert_eq!(op.preparation_stage.as_deref(), Some(if timeout { "blob_download" } else { "blob_http_403" }));
            assert_eq!(op.error.as_deref().unwrap().contains("deadline expired"), timeout);
            assert!(!serde_json::to_string(op).unwrap().contains("credential-super-secret"));
            assert!(op.allocations.iter().all(|a| !a.attempted));
            assert!(d.select(&[]).is_some());
            assert!(runtime.created.lock().unwrap().is_empty());
            assert!(runtime.stopped.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn operation_ids_accept_ci_prefix_and_enforce_length_and_path_boundaries() {
        for (id, accepted) in [(format!("ci-service-{}", "a".repeat(64)), true),
            ("b".repeat(128), true), ("c".repeat(129), false), (String::new(), false), ("a/b".into(), false)] {
            let (_dir, _registry, d, _runtime, e, mut request) = setup();
            request.operation_id = id;
            assert_eq!(e.admit(&d, request).is_ok(), accepted);
        }
    }

    #[test]
    fn company_policy_rollout_is_refused_without_reserving_deployment() {
        let (dir, registry, _, _, e, _) = setup();
        let mut source = spec();
        source.account_id = Some("acct-one".into());
        source.placement = Some(crate::config::Placement::pinned("us3"));
        source.vm.as_mut().unwrap().correlated_creates = true;
        let d = registry.upsert(source);
        registry.persist_one("svc").unwrap();
        let mut next = d.spec.clone();
        next.vm.as_mut().unwrap().company_policy = Some(serde_json::from_value(
            serde_json::json!({"company":"alpha", "role":"api"})
        ).unwrap());
        next.validate().unwrap();
        let request = Request { operation_id: "policy-rollout".into(),
            expected_revision: d.state().rollout_revision.clone(), spec: next };
        assert!(e.admit(&d, request).unwrap_err().contains("company policy"));
        assert!(!reserved(&d));
        assert!(d.state().rollouts.is_empty());
        let reloaded = Registry::new(dir.path().join("state.json"));
        reloaded.load().unwrap();
        assert!(reloaded.get("svc").unwrap().state().rollouts.is_empty());
    }

    #[tokio::test]
    async fn candidate_first_cutover_drains_then_reclaims_predecessors_and_retains_records() {
        let (_dir, registry, d, runtime, e, request) = setup();
        let backend = d.backends()[0].clone(); assert!(backend.try_acquire());
        let requested_hash = fingerprint(&request.spec);
        e.admit(&d, request.clone()).unwrap();
        let ((),()) = tokio::join!(e.tick(), e.tick());
        e.tick().await;
        assert_eq!(runtime.created.lock().unwrap().len(), 1);
        e.tick().await; // unhealthy candidate cannot replace the source
        assert!(Arc::ptr_eq(&registry.get("svc").unwrap(), &d));
        assert!(runtime.stopped.lock().unwrap().is_empty());
        assert!(d.select(&[]).is_some());
        runtime.healthy.store(true, Ordering::SeqCst); e.tick().await;
        let active = registry.get("svc").unwrap();
        assert!(!Arc::ptr_eq(&active, &d)); assert!(!backend.try_acquire());
        assert_eq!(backend.in_flight(), 1); assert_eq!(active.select(&[]).unwrap().sandbox_id, "candidate-0");
        assert_eq!(active.backends()[0].allocation_name.as_ref(), Some(&active.state().rollouts[0].allocations[0].name));
        assert_eq!(active.state().rollouts[0].target_spec_sha256, requested_hash);
        assert_ne!(fingerprint(&active.spec), requested_hash, "materialized image is separate from requested hash");
        e.tick().await; assert!(runtime.stopped.lock().unwrap().is_empty());
        backend.release(); e.tick().await;
        assert_eq!(*runtime.stopped.lock().unwrap(), vec!["old-exact-id"]);
        let state = active.state(); let op = &state.rollouts[0];
        assert_eq!(op.status, "succeeded"); assert!(op.readiness_verified && op.previous_stopped);
        assert!(protected_ids(&state).any(|id| id == "old-exact-id"));
        assert_eq!(e.admit(&active, request).unwrap().status, "succeeded", "completed exact replay");
    }

    #[tokio::test]
    async fn rejected_create_releases_reservation_after_restart_without_reclaiming_source() {
        let (dir, _registry, d, runtime, e, mut request) = setup();
        runtime.reject_create.store(true, Ordering::SeqCst);
        e.admit(&d, request.clone()).unwrap(); e.tick().await; e.tick().await;
        assert_eq!(d.state().rollouts[0].status, "failed");
        assert!(!d.state().rollouts[0].allocations[0].attempted);
        let restarted = Arc::new(Registry::new(dir.path().join("state.json")));
        assert_eq!(restarted.load().unwrap(), 1);
        let current = restarted.get("svc").unwrap();
        current.set_backends((*d.backends()).clone());
        let e = engine(restarted, runtime.clone()); e.tick().await;
        assert!(!reserved(&current));
        assert!(runtime.created.lock().unwrap().is_empty());
        assert!(runtime.stopped.lock().unwrap().is_empty());
        assert_eq!(current.backends()[0].sandbox_id, "old-exact-id");
        request.operation_id = "retry_after_repair".into();
        e.admit(&current, request).unwrap(); e.tick().await; e.tick().await;
        assert_eq!(runtime.created.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn restart_after_lost_create_uses_exact_name_without_duplicate_allocation() {
        let (dir, registry, d, runtime, e, request) = setup();
        runtime.lose_response.store(true, Ordering::SeqCst);
        e.admit(&d, request).unwrap(); e.tick().await; e.tick().await;
        assert!(d.state().rollouts[0].allocations[0].sandbox_id.is_none());
        let restarted = Arc::new(Registry::new(dir.path().join("state.json"))); assert_eq!(restarted.load().unwrap(), 1);
        let e = engine(restarted.clone(), runtime.clone()); e.tick().await;
        let current = restarted.get("svc").unwrap(); let state = current.state();
        let a = &state.rollouts[0].allocations[0]; assert_eq!(a.sandbox_id.as_deref(), Some("candidate-0"));
        assert!(!adoptable(&current, &a.name, "candidate-0"));
        assert!(adoptable(&current, "applb-svc-old", "old-exact-id"));
        assert_eq!(runtime.created.lock().unwrap().len(), 1);
        assert_eq!(registry.get("svc").unwrap().spec.vm_spec().image.as_deref(), Some("base"));
    }

    #[tokio::test]
    async fn unknown_create_and_failed_candidate_never_replace_source() {
        let (_dir, registry, d, runtime, e, request) = setup();
        runtime.lose_response.store(true, Ordering::SeqCst); runtime.hide.store(true, Ordering::SeqCst);
        e.admit(&d, request).unwrap(); for _ in 0..6 { e.tick().await; }
        assert_eq!(d.state().rollouts[0].status, "reconciliation_required");
        assert!(reserved(&d)); assert_eq!(runtime.created.lock().unwrap().len(), 1);
        assert!(Arc::ptr_eq(&registry.get("svc").unwrap(), &d));
        assert!(runtime.stopped.lock().unwrap().is_empty());

        let (_dir, registry, d, runtime, e, request) = setup();
        e.admit(&d, request).unwrap(); to_verifying(&e).await;
        d.mutate_state(|s| s.rollouts[0].deadline = 0); e.tick().await;
        assert_eq!(d.state().rollouts[0].status, "failed"); assert!(d.select(&[]).is_some());
        assert!(Arc::ptr_eq(&registry.get("svc").unwrap(), &d));
        assert!(runtime.stopped.lock().unwrap().is_empty());
        let a = d.state().rollouts[0].allocations[0].clone(); assert!(!adoptable(&d, &a.name, a.sandbox_id.as_ref().unwrap()));
    }

    #[tokio::test]
    async fn ambiguous_commit_retains_both_and_restart_uses_durable_generation() {
        let (dir, registry, d, runtime, e, request) = setup();
        e.admit(&d, request).unwrap(); to_verifying(&e).await;
        runtime.healthy.store(true, Ordering::SeqCst);
        registry.fail_after_rename.store(true, Ordering::SeqCst); e.tick().await;
        assert!(Arc::ptr_eq(&registry.get("svc").unwrap(), &d));
        assert!(d.select(&[]).is_some()); assert_eq!(d.state().rollouts[0].status, "reconciliation_required");
        assert!(runtime.stopped.lock().unwrap().is_empty());
        let restarted = Arc::new(Registry::new(dir.path().join("state.json"))); assert_eq!(restarted.load().unwrap(), 1);
        let active = restarted.get("svc").unwrap();
        assert_eq!(active.spec.vm_spec().image.as_deref(), Some("verified-rootfs"));
        assert!(!adoptable(&active, "applb-svc-old", "old-exact-id"));
        let op = active.state().rollouts[0].clone(); assert!(adoptable(&active, &op.allocations[0].name, "candidate-0"));
        let e = engine(restarted.clone(), runtime.clone());
        runtime.healthy.store(false, Ordering::SeqCst); e.tick().await;
        assert!(runtime.stopped.lock().unwrap().is_empty(), "restart cannot stop source before active readiness");
        runtime.healthy.store(true, Ordering::SeqCst); e.tick().await;
        assert_eq!(*runtime.stopped.lock().unwrap(), vec!["old-exact-id"]);
        assert_eq!(active.state().rollouts[0].status, "succeeded");
        assert_eq!(active.backends()[0].allocation_name.as_ref(), Some(&active.state().rollouts[0].allocations[0].name));
        assert_eq!(runtime.created.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn admission_persistence_failure_conflicting_replay_and_stale_revision_are_fenced() {
        let (_dir, registry, d, runtime, e, request) = setup();
        let mut stale = request.clone(); stale.expected_revision = "old".into(); assert!(e.admit(&d, stale).is_err());
        registry.fail_after_rename.store(true, Ordering::SeqCst); assert!(e.admit(&d, request.clone()).is_err());
        assert!(reserved(&d)); e.tick().await; assert!(runtime.created.lock().unwrap().is_empty());
        let mut changed = request.clone(); changed.spec.vm.as_mut().unwrap().port = 1111;
        assert!(e.admit(&d, changed).is_err());
        assert_eq!(e.admit(&d, request).unwrap().status, "reconciliation_required");
    }

    #[tokio::test]
    async fn stop_failure_and_restart_do_not_report_success_or_repeat_create() {
        let (dir, registry, d, runtime, e, request) = setup();
        e.admit(&d, request).unwrap(); to_verifying(&e).await;
        runtime.healthy.store(true, Ordering::SeqCst); e.tick().await;
        runtime.stop_failure.store(true, Ordering::SeqCst); e.tick().await;
        let current = registry.get("svc").unwrap(); assert!(!current.state().rollouts[0].previous_stopped);
        let restarted = Arc::new(Registry::new(dir.path().join("state.json"))); restarted.load().unwrap();
        let e = engine(restarted.clone(), runtime.clone()); runtime.stop_failure.store(false, Ordering::SeqCst); e.tick().await;
        assert_eq!(restarted.get("svc").unwrap().state().rollouts[0].status, "succeeded");
        e.tick().await; assert_eq!(runtime.created.lock().unwrap().len(), 1);
        assert_eq!(*runtime.stopped.lock().unwrap(), vec!["old-exact-id"]);
    }

    #[tokio::test]
    async fn cleanup_recovery_reclaims_only_selected_sources_after_restart() {
        let (dir, registry, d, runtime, e, request) = setup();
        e.admit(&d, request.clone()).unwrap(); to_verifying(&e).await;
        runtime.healthy.store(true, Ordering::SeqCst); e.tick().await;
        runtime.created.lock().unwrap().extend([
            ("parked".into(), "applb-svc-000000000002".into()),
            ("keep".into(), "applb-svc-000000000003".into()),
        ]);
        runtime.statuses.lock().unwrap().insert("parked".into(), heyo_sdk::SandboxStatus::Stopped);
        let active = registry.get("svc").unwrap();
        active.mutate_state(|s| {
            s.rollouts[0].retained_source_ids = vec!["parked".into(), "keep".into()];
            s.rollouts[0].drain_deadline = Some(0);
        });
        e.tick().await;
        let mut cleanup = CleanupRequest { expected_revision: active.state().rollout_revision.clone(), retained_source_ids: vec!["parked".into()] };
        let revision = cleanup.expected_revision.clone();
        cleanup.expected_revision = request.expected_revision.clone();
        assert!(e.recover_cleanup("svc", &request.operation_id, &cleanup).await.is_err());
        cleanup.expected_revision = revision;
        runtime.healthy.store(false, Ordering::SeqCst);
        assert!(e.recover_cleanup("svc", &request.operation_id, &cleanup).await.is_err());
        runtime.healthy.store(true, Ordering::SeqCst);
        runtime.statuses.lock().unwrap().insert("parked".into(), heyo_sdk::SandboxStatus::Running);
        assert!(e.recover_cleanup("svc", &request.operation_id, &cleanup).await.is_err());
        runtime.statuses.lock().unwrap().insert("parked".into(), heyo_sdk::SandboxStatus::Stopped);
        cleanup.retained_source_ids = vec!["candidate-0".into()];
        assert!(e.recover_cleanup("svc", &request.operation_id, &cleanup).await.is_err());
        cleanup.retained_source_ids = vec!["parked".into()];
        let mut foreign_spec = spec(); foreign_spec.id = "other".into();
        let foreign = registry.upsert(foreign_spec);
        foreign.set_backends(vec![Arc::new(VmBackend::new("parked".into(), "127.0.0.1:2222".parse().unwrap()))]);
        assert!(e.recover_cleanup("svc", &request.operation_id, &cleanup).await.is_err());
        foreign.set_backends(vec![]);
        let resumed = e.recover_cleanup("svc", &request.operation_id, &cleanup).await.unwrap();
        assert_eq!(e.recover_cleanup("svc", &request.operation_id, &cleanup).await.unwrap(), resumed);
        assert!(runtime.stopped.lock().unwrap().is_empty());
        let restored = Arc::new(Registry::new(dir.path().join("state.json"))); restored.load().unwrap();
        let restarted = engine(restored.clone(), runtime.clone()); restarted.tick().await;
        let done = restored.get("svc").unwrap();
        assert_eq!(done.state().rollouts[0].status, "succeeded");
        assert_eq!(done.state().rollouts[0].view()["reclaimed_source_ids"], serde_json::json!(["parked"]));
        assert_eq!(*runtime.stopped.lock().unwrap(), vec!["old-exact-id", "parked"]);
        assert!(runtime.created.lock().unwrap().iter().any(|(id, _)| id == "keep"));
        assert_eq!(runtime.sequence.load(Ordering::SeqCst), 1);
        assert!(done.select(&[]).is_some());
        runtime.statuses.lock().unwrap().insert("keep".into(), heyo_sdk::SandboxStatus::Stopped);
        cleanup.retained_source_ids = vec!["keep".into()];
        restarted.recover_cleanup("svc", &request.operation_id, &cleanup).await.unwrap();
        runtime.statuses.lock().unwrap().insert("keep".into(), heyo_sdk::SandboxStatus::Running);
        restarted.tick().await;
        assert!(!done.state().rollouts[0].stopped.contains(&"keep".to_string()));
        assert_eq!(done.state().rollouts[0].status, "running");
        runtime.statuses.lock().unwrap().insert("keep".into(), heyo_sdk::SandboxStatus::Stopped);
        restarted.tick().await;
        assert_eq!(done.state().rollouts[0].status, "succeeded");
        assert_eq!(done.state().rollouts[0].view()["reclaimed_source_ids"], serde_json::json!(["parked", "keep"]));
        restarted.recover_cleanup("svc", &request.operation_id, &cleanup).await.unwrap();
        assert_eq!(runtime.sequence.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn lost_predecessor_delete_response_resumes_without_recreating_either_generation() {
        let (dir, registry, d, runtime, e, request) = setup();
        e.admit(&d, request).unwrap(); to_verifying(&e).await;
        runtime.healthy.store(true, Ordering::SeqCst); e.tick().await;
        runtime.reclaim_lose_response.store(true, Ordering::SeqCst); e.tick().await;
        let active = registry.get("svc").unwrap();
        assert_eq!(active.state().rollouts[0].status, "running");
        assert!(!active.state().rollouts[0].previous_stopped);
        assert!(active.state().rollouts[0].stopped.is_empty());
        let restarted = Arc::new(Registry::new(dir.path().join("state.json")));
        restarted.load().unwrap();
        let e = engine(restarted.clone(), runtime.clone()); e.tick().await;
        let state = restarted.get("svc").unwrap().state();
        assert_eq!(state.rollouts[0].status, "succeeded");
        assert_eq!(state.rollouts[0].previous, vec!["old-exact-id"]);
        assert_eq!(*runtime.stopped.lock().unwrap(), vec!["old-exact-id"]);
        assert_eq!(runtime.created.lock().unwrap().len(), 1);
        assert_eq!(runtime.sequence.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pinned_artifacts_and_stateless_ingress_are_required() {
        let old = spec(); let mut next = old.clone(); assert!(validate(&old, &next).is_ok());
        next.health.expected_header = None; assert!(validate(&old, &next).is_err()); next = old.clone();
        next.artifact = None; assert!(validate(&old, &next).unwrap_err().contains("catalog"));
        next = old.clone(); next.artifact.as_mut().unwrap().artifact_ref = "latest".into(); assert!(validate(&old, &next).is_err());
        next = old.clone(); next.vm.as_mut().unwrap().open_ports = vec![9999]; assert!(validate(&old, &next).is_err());
        next = old.clone(); next.vm.as_mut().unwrap().mounts = serde_json::from_value(serde_json::json!([{"path":"/opt/code","store":"https://art.test","ref":"b".repeat(64),"digest":"c".repeat(64)}])).unwrap();
        assert!(validate(&old, &next).is_err());
        next.vm.as_mut().unwrap().mounts[0].digest = Some("b".repeat(64)); assert!(validate(&old, &next).is_ok());
        next.vm.as_mut().unwrap().mounts[0].read_only = false; assert!(validate(&old, &next).is_err());
    }

    #[tokio::test]
    async fn concurrent_admission_and_source_cas_cannot_publish_two_generations() {
        let (_dir, registry, d, runtime, e, request) = setup();
        let mut competing = request.clone(); competing.operation_id = "other".into();
        let (one, two) = tokio::join!(
            async { let _writer = registry.change_guard().await; e.admit(&d, request) },
            async { let _writer = registry.change_guard().await; e.admit(&d, competing) });
        assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
        assert_eq!(d.state().rollouts.len(), 1);
        to_verifying(&e).await;
        // A source revision changing after admission must still fail the commit CAS.
        d.mutate_state(|s| s.rollout_revision = revision());
        runtime.healthy.store(true, Ordering::SeqCst); e.tick().await;
        assert!(Arc::ptr_eq(&registry.get("svc").unwrap(), &d));
        assert!(!d.state().rollouts[0].readiness_verified);
        assert!(runtime.stopped.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn retained_old_vms_are_stopped_but_cannot_resume_in_new_generation() {
        let (_dir, registry, d, runtime, e, request) = setup();
        d.mutate_state(|s| s.suspended.push("retained-old".into()));
        e.admit(&d, request).unwrap(); to_verifying(&e).await;
        runtime.healthy.store(true, Ordering::SeqCst); e.tick().await; e.tick().await;
        let active = registry.get("svc").unwrap(); let state = active.state();
        assert!(state.suspended.is_empty());
        assert!(protected_ids(&state).any(|id| id == "retained-old"));
        assert_eq!(*runtime.stopped.lock().unwrap(), vec!["old-exact-id", "retained-old"]);
        assert!(!adoptable(&active, "applb-svc-retained", "retained-old"));
    }

    #[tokio::test]
    async fn failed_allocation_intent_write_prevents_create_even_after_restart() {
        let (dir, registry, d, runtime, e, request) = setup();
        e.admit(&d, request).unwrap(); e.tick().await;
        registry.fail_after_rename.store(true, Ordering::SeqCst); e.tick().await;
        assert!(runtime.created.lock().unwrap().is_empty());
        let restarted = Arc::new(Registry::new(dir.path().join("state.json"))); restarted.load().unwrap();
        let e = engine(restarted.clone(), runtime.clone()); e.tick().await;
        assert_eq!(restarted.get("svc").unwrap().state().rollouts[0].status, "reconciliation_required");
        assert!(runtime.created.lock().unwrap().is_empty(), "unknown pre-create crash cannot be retried safely");
    }

    #[tokio::test]
    async fn failed_candidates_are_reclaimed_and_zero_create_failure_settles() {
        let (_dir, _registry, d, runtime, e, request) = setup();
        for attempt in 0..70 {
            let mut request = request.clone(); request.operation_id = format!("failure-{attempt}");
            e.admit(&d, request).unwrap(); to_verifying(&e).await;
            d.mutate_state(|s| s.rollouts[attempt].deadline = 0);
            e.tick().await; e.tick().await;
            let op = &d.state().rollouts[attempt];
            assert!(op.failure_settled); assert_eq!(op.reclaimed_candidate_ids, vec![format!("candidate-{attempt}")]);
            assert!(runtime.created.lock().unwrap().is_empty()); assert!(!reserved(&d));
            assert_eq!(d.backends()[0].sandbox_id, "old-exact-id");
        }

        let (_dir, _registry, d, runtime, e, request) = setup();
        runtime.prepare_failure.store(true, Ordering::SeqCst);
        e.admit(&d, request).unwrap(); e.tick().await; e.tick().await;
        assert!(d.state().rollouts[0].failure_settled);
        assert!(d.state().rollouts[0].reclaimed_candidate_ids.is_empty());
        assert!(runtime.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_reclamation_stays_reserved_and_lost_delete_response_recovers_after_restart() {
        let (dir, _registry, d, runtime, e, request) = setup();
        e.admit(&d, request).unwrap(); to_verifying(&e).await;
        d.mutate_state(|s| s.rollouts[0].deadline = 0); e.tick().await;
        runtime.stop_failure.store(true, Ordering::SeqCst); e.tick().await;
        assert!(reserved(&d)); assert_eq!(runtime.created.lock().unwrap().len(), 1);
        runtime.stop_failure.store(false, Ordering::SeqCst);
        runtime.reclaim_lose_response.store(true, Ordering::SeqCst); e.tick().await;
        assert!(reserved(&d)); assert!(!d.state().rollouts[0].failure_settled);
        let restarted = Arc::new(Registry::new(dir.path().join("state.json"))); restarted.load().unwrap();
        let e = engine(restarted.clone(), runtime.clone()); e.tick().await;
        let current = restarted.get("svc").unwrap();
        assert!(current.state().rollouts[0].failure_settled);
        assert_eq!(runtime.created.lock().unwrap().len(), 0, "cleanup never recreates a candidate");
    }

    #[tokio::test]
    async fn ambiguous_or_referenced_failed_candidate_is_never_deleted() {
        let (_dir, _registry, d, runtime, e, request) = setup();
        runtime.lose_response.store(true, Ordering::SeqCst); runtime.hide.store(true, Ordering::SeqCst);
        e.admit(&d, request).unwrap(); e.tick().await; e.tick().await;
        d.mutate_state(|s| { s.rollouts[0].status = "failed".into(); s.rollouts[0].phase = "creating".into(); });
        e.tick().await;
        assert!(reserved(&d)); assert!(runtime.stopped.lock().unwrap().is_empty());

        let (_dir, _registry, d, runtime, e, request) = setup();
        e.admit(&d, request).unwrap(); to_verifying(&e).await;
        let id = d.state().rollouts[0].allocations[0].sandbox_id.clone().unwrap();
        d.mutate_state(|s| { s.rollouts[0].status = "failed".into(); s.rollouts[0].phase = "verifying".into(); });
        d.set_backends(vec![Arc::new(VmBackend::new(id, "127.0.0.1:1234".parse().unwrap()))]);
        e.tick().await;
        assert!(!d.state().rollouts[0].failure_settled);
        assert!(runtime.stopped.lock().unwrap().is_empty());
    }

    #[test]
    fn legacy_failed_operation_is_unsettled_and_has_no_public_receipt() {
        let (_dir, _registry, d, _runtime, e, request) = setup();
        let mut op = e.admit(&d, request).unwrap(); op.status = "failed".into();
        let mut value = serde_json::to_value(&op).unwrap();
        value.as_object_mut().unwrap().remove("failure_settled");
        value.as_object_mut().unwrap().remove("reclaimed_candidate_ids");
        let legacy: Operation = serde_json::from_value(value).unwrap();
        assert!(!legacy.failure_settled);
        assert!(legacy.view().get("failure_settlement").is_none());
    }

    #[tokio::test]
    async fn failed_settlement_persistence_does_not_publish_a_receipt() {
        let (dir, registry, d, runtime, e, request) = setup();
        runtime.prepare_failure.store(true, Ordering::SeqCst);
        e.admit(&d, request).unwrap(); e.tick().await;
        registry.fail_after_rename.store(true, Ordering::SeqCst); e.tick().await;
        assert!(reserved(&d));
        assert!(d.state().rollouts[0].view().get("failure_settlement").is_none());
        let restarted = Arc::new(Registry::new(dir.path().join("state.json"))); restarted.load().unwrap();
        let restored = restarted.get("svc").unwrap();
        assert!(restored.state().rollouts[0].failure_settled);
        assert!(runtime.stopped.lock().unwrap().is_empty());
    }
}
