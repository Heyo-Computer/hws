//! Carries out admitted deletions, away from the admin API.
//!
//! The durable tombstones are the queue: [`scan`] lists what this host still
//! owes and [`process`] does one item, so a restart loses nothing. A handler
//! saves a tombstone and wakes the worker; the tick finds what peers admitted
//! and retries what failed. Nothing else depends on how an item arrives.
//!
//! Requests to artifact stores and to the daemon's tombstone API can take
//! tens of seconds. They are made with no control-plane lock held, which is
//! sound because admission is durable: nothing can start using a tombstoned
//! resource in the meantime. The locks are taken per item, for local checks.
use super::*;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use tokio::task::JoinSet;

/// How long an admission looks for a moment when nothing holds the locks.
/// Below the two minutes Cloud allows a tombstone request.
pub(super) const ADMISSION_PATIENCE: Duration = Duration::from_secs(60);
/// The same for detaching a disk the daemon has confirmed. With the admission
/// and the daemon's 30 seconds, still below those two minutes.
pub(super) const FINISH_PATIENCE: Duration = Duration::from_secs(20);
/// The same for background work, which has another pass coming.
pub(super) const WORKER_PATIENCE: Duration = Duration::from_secs(5);
/// How long the gate may be held while waiting for the locks after it.
const INNER_PATIENCE: Duration = Duration::from_secs(5);
pub(super) const LOCK_POLL: Duration = Duration::from_millis(50);

const TICK: Duration = Duration::from_secs(60);
/// How often finished deletions are checked again, in case a copy reappeared.
const VERIFY: Duration = Duration::from_secs(60 * 60);
/// Deletions in progress at once, so one slow store does not hold up the rest.
const CONCURRENCY: usize = 4;

/// Every lock that keeps creates, edits, rollouts and workspace work from
/// running, in the order all of their holders take them.
pub(super) struct ControlPlaneLocks<'a> {
    _retirement: tokio::sync::RwLockWriteGuard<'a, ()>,
    _rollout: tokio::sync::RwLockWriteGuard<'a, ()>,
    _change: tokio::sync::MutexGuard<'a, ()>,
    _creates: crate::autoscale::WorkspaceReplacementGuard<'a>,
    _workspace: tokio::sync::MutexGuard<'a, ()>,
}

/// Take the control-plane locks, or `None` when the host stays busy for
/// `patience`.
///
/// Never queues on the retirement gate. A queued writer blocks every later
/// reader, and a workspace capture or an open shell can hold the gate for as
/// long as it lasts, so waiting there would stop all admin writes and the
/// autoscaler until it ended.
pub(super) async fn try_control_plane_locks(
    state: &AdminState,
    patience: Duration,
) -> Option<ControlPlaneLocks<'_>> {
    let deadline = tokio::time::Instant::now() + patience;
    let retirement = loop {
        if let Ok(guard) = state.registry.retirement_gate.try_write() {
            break guard;
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(LOCK_POLL).await;
    };
    tokio::time::timeout(INNER_PATIENCE, async {
        ControlPlaneLocks {
            _retirement: retirement,
            _rollout: state.autoscaler.rollout_guard().await,
            _change: state.registry.change_guard().await,
            _creates: state.autoscaler.workspace_recovery_guard().await,
            _workspace: state.autoscaler.workspaces().lifecycle_guard().await,
        }
    })
    .await
    .ok()
}

/// The answer when an admission could not get the locks.
pub(super) fn busy() -> Response {
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "the control plane is busy; retry the same request",
    )
    .into_response()
}

/// One deletion this host has a part in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Item {
    Workspace(crate::workspace::tombstone::Request),
    Image(String),
    Deployment(String),
}

/// What this host still has to do, and with `verify` what it has finished.
/// Deployments come last: theirs waits for their children.
pub(super) fn scan(state: &AdminState, verify: bool) -> Vec<Item> {
    let now = now_secs();
    let mut items = Vec::new();
    match state
        .autoscaler
        .workspaces()
        .outstanding_workspace_tombstones(verify)
    {
        Ok(requests) => items.extend(requests.into_iter().map(Item::Workspace)),
        Err(error) => tracing::warn!(%error, "workspace tombstone inventory unavailable"),
    }
    if state.images.is_some() {
        let tombstones = &state.registry.image_tombstones;
        match tombstones.all() {
            Ok(records) => items.extend(
                records
                    .into_iter()
                    .filter(|r| r.outstanding(tombstones.host(), now, verify))
                    .map(|r| Item::Image(r.name)),
            ),
            Err(error) => tracing::warn!(%error, "image tombstone inventory unavailable"),
        }
    }
    let tombstones = &state.registry.deployment_tombstones;
    match tombstones.all() {
        Ok(records) => items.extend(
            records
                .into_iter()
                .filter(|r| r.outstanding(tombstones.host(), now))
                .map(|r| Item::Deployment(r.deployment)),
        ),
        Err(error) => tracing::warn!(%error, "deployment tombstone inventory unavailable"),
    }
    items
}

/// Do what can be done for one item now. What remains stays in its record,
/// with the reason, for a later pass.
pub(super) async fn process(state: &AdminState, item: &Item) {
    let outcome = match item {
        Item::Workspace(request) => workspace(state, request).await,
        Item::Image(name) => image(state, name).await,
        Item::Deployment(id) => deployment(state, id).await,
    };
    match outcome {
        Ok(true) => {}
        Ok(false) => tracing::info!(?item, "deletion deferred: the control plane is busy"),
        Err(error) => tracing::warn!(?item, %error, "deletion remains pending"),
    }
}

/// `Ok(false)` when the locks were not to be had, here and below.
async fn workspace(
    state: &AdminState,
    request: &crate::workspace::tombstone::Request,
) -> Result<bool, String> {
    let workspaces = state.autoscaler.workspaces();
    let id = &request.owner.resource;
    let planned =
        {
            let Some(_locks) = try_control_plane_locks(state, WORKER_PATIENCE).await else {
                return Ok(false);
            };
            if workspaces.workspace_host_tombstone(id)?.is_none() {
                let local = state
                    .registry
                    .lifecycle_deployment(id)
                    .map_err(|e| e.to_string())?;
                if local.is_some_and(|d| {
                    !d.backends().is_empty()
                        || !d.pending().is_empty()
                        || !d.state().suspending.is_empty()
                }) || state.jobs.records(Some(id)).iter().any(|j| {
                    j.status == crate::jobs::JobStatus::Running || j.reconciliation_required
                }) {
                    return Err("this host's writers have not drained".into());
                }
            }
            workspaces.acknowledge_workspace_tombstone_request(id, request)?;
            workspaces.plan_revocation(id)
        };
    let revoked = match planned {
        Ok(None) => Ok(()),
        Ok(Some(revocation)) => match workspaces.send_revocation(&revocation).await {
            Ok(()) => {
                let _retirement = state.registry.retirement_gate.read().await;
                let _workspace = workspaces.lifecycle_guard().await;
                workspaces.finish_revocation(id, &revocation)
            }
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    if let Err(error) = revoked {
        workspaces.record_revocation_failure(id, &error)?;
        return Err(error);
    }
    let Some(mut receipt) = workspaces.erasable(id)? else {
        return Ok(true);
    };
    let checked = {
        let Some(_locks) = try_control_plane_locks(state, WORKER_PATIENCE).await else {
            return Ok(false);
        };
        workspaces.check_erasure(&receipt).await
    };
    let result = match checked {
        Ok(inventory) => workspaces.erase_checked(&mut receipt, &inventory).await,
        Err(error) => Err(error),
    };
    workspaces.record_erasure(receipt, result).map(|()| true)
}

async fn image(state: &AdminState, name: &str) -> Result<bool, String> {
    let Some(images) = &state.images else {
        return Ok(true);
    };
    let record = {
        let Some(_locks) = try_control_plane_locks(state, WORKER_PATIENCE).await else {
            return Ok(false);
        };
        images.unreferenced_tombstone(name).await?
    };
    match record {
        Some(record) => images.deliver_tombstone(&record).await.map(|()| true),
        None => Ok(true),
    }
}

async fn deployment(state: &AdminState, id: &str) -> Result<bool, String> {
    // Detaching acts on this evidence, so it stays under the locks. Its only
    // calls are inventory reads from the local daemon.
    let Some(_locks) = try_control_plane_locks(state, WORKER_PATIENCE).await else {
        return Ok(false);
    };
    match state.registry.deployment_tombstones.get(id)? {
        Some(record) => reconcile_deployment_tombstone(state, &record)
            .await
            .map(|()| true),
        None => Ok(true),
    }
}

/// Runs as its own service, so on its own thread: the admin API has one.
pub struct TombstoneWorker(AdminState);

#[cfg(test)]
impl TombstoneWorker {
    pub(super) fn for_state(state: AdminState) -> Self {
        Self(state)
    }
}

impl AdminApi {
    pub fn tombstone_worker(&self) -> TombstoneWorker {
        TombstoneWorker(self.state.clone())
    }
}

#[async_trait]
impl BackgroundService for TombstoneWorker {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let state = &self.0;
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut verify = tokio::time::interval_at(tokio::time::Instant::now() + VERIFY, VERIFY);
        verify.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut waiting = VecDeque::new();
        let mut running = JoinSet::new();
        // Never two of the same item: its record has one writer at a time.
        let mut in_flight: HashMap<tokio::task::Id, Item> = HashMap::new();
        loop {
            while running.len() < CONCURRENCY
                && let Some(item) = waiting.pop_front()
            {
                if in_flight.values().any(|other| *other == item) {
                    continue;
                }
                let (state, task) = (state.clone(), item.clone());
                let handle = running.spawn(async move { process(&state, &task).await });
                in_flight.insert(handle.id(), item);
            }
            tokio::select! {
                _ = tick.tick() => waiting = scan(state, false).into(),
                _ = verify.tick() => waiting = scan(state, true).into(),
                _ = state.tombstone_wake.notified() => waiting = scan(state, false).into(),
                Some(done) = running.join_next_with_id(), if !running.is_empty() => {
                    let id = match done {
                        Ok((id, ())) => id,
                        Err(error) => {
                            tracing::error!(%error, "a deletion stopped unexpectedly; it will be retried");
                            error.id()
                        }
                    };
                    in_flight.remove(&id);
                }
                // Dropping what is in progress is safe: every step is
                // repeatable, and the record says which are left.
                _ = shutdown.changed() => return,
            }
        }
    }
}
