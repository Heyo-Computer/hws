//! Carries out admitted deletions, away from the admin API.
//!
//! The durable tombstones are the queue: [`scan`] lists what this host still
//! owes and [`process`] does one item, so a restart loses nothing. A handler
//! saves a tombstone, wakes the worker and tells the other hosts through
//! [`crate::deletion_bus`], which also brings back what failed. While this
//! host is not receiving from it, a scan every [`TICK`] does both. Nothing
//! else depends on how an item arrives.
//!
//! Requests to artifact stores and to the daemon's tombstone API can take
//! tens of seconds. They are made with no control-plane lock held, which is
//! sound because admission is durable: nothing can start using a tombstoned
//! resource in the meantime. The locks are taken per item, for local checks.
use super::*;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use crate::deletion_bus::{Delivery, Kind, Notice};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// How long an admission looks for a moment when nothing holds the locks.
/// Below the two minutes Cloud allows a tombstone request.
pub(super) const ADMISSION_PATIENCE: Duration = Duration::from_secs(60);
/// The same for detaching a disk the daemon has confirmed. With the admission
/// and the daemon's 30 seconds, still below those two minutes.
pub(super) const FINISH_PATIENCE: Duration = Duration::from_secs(20);
/// The same for background work, which has another pass coming. Longer than an
/// autoscaler pass on a busy host, since a deletion's turn comes between two.
pub(super) const WORKER_PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 20 });
/// How long the gate may be held while waiting for the locks after it.
const INNER_PATIENCE: Duration = Duration::from_secs(5);
pub(super) const LOCK_POLL: Duration = Duration::from_millis(50);

const TICK: Duration = Duration::from_secs(60);
/// The longest between scans while the queue delivers. A scan finds what no
/// message will bring: a retention that ended, or a message that was lost.
const BACKSTOP: Duration = Duration::from_secs(10 * 60);
/// When the queue brings back an item that found the control plane busy.
pub(super) const BUSY_AGAIN: Duration = Duration::from_secs(5);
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
/// autoscaler until it ended. Periodic passes give way instead: see
/// [`crate::registry::Registry::pass_lease`].
pub(super) async fn try_control_plane_locks(
    state: &AdminState,
    patience: Duration,
) -> Option<ControlPlaneLocks<'_>> {
    let deadline = tokio::time::Instant::now() + patience;
    let waiting = state.registry.deletion_waiting();
    let retirement = loop {
        if let Ok(guard) = state.registry.retirement_gate.try_write() {
            break guard;
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(LOCK_POLL).await;
    };
    drop(waiting);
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

impl Item {
    fn is(&self, notice: &Notice) -> bool {
        match (self, notice.kind) {
            (Item::Workspace(request), Kind::Workspace) => request.owner.resource == notice.id,
            (Item::Image(name), Kind::Image) => *name == notice.id,
            (Item::Deployment(id), Kind::Deployment) => *id == notice.id,
            _ => false,
        }
    }
}

/// A deletion was durably admitted: start on it here and tell the other hosts.
pub(super) fn admitted(state: &AdminState, kind: Kind, id: &str, operation_id: &str) {
    state.tombstone_wake.notify_one();
    state.deletions.publish(Notice { kind, id: id.into(), operation_id: operation_id.into() });
}

/// How a try at one item ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Done,
    /// The locks were not to be had.
    Busy,
    Failed,
}

/// When to look again at an item that failed on its `attempt`th delivery.
fn backoff(attempt: u32) -> Duration {
    (Duration::from_secs(30) * 2u32.pow(attempt.saturating_sub(1).min(5))).min(BACKSTOP)
}

/// Whether this tick scans: always when nothing else would find the work.
fn scan_due(listening: bool, since_last: Option<Duration>) -> bool {
    !listening || since_last.is_none_or(|since| since >= BACKSTOP)
}

/// Answer the queue. Whether the item is finished is the record's to say, not
/// the outcome's: a step can succeed and leave others.
async fn settle(state: &AdminState, delivery: Delivery, outcome: Outcome) {
    let (items, complete) = inventory(state, false);
    let outstanding = !complete || items.iter().any(|item| item.is(&delivery.notice));
    match outcome {
        _ if !outstanding => delivery.done().await,
        Outcome::Busy => delivery.again_in(BUSY_AGAIN).await,
        Outcome::Done | Outcome::Failed => {
            let delay = backoff(delivery.attempt);
            delivery.again_in(delay).await;
        }
    }
}

/// What this host still has to do, and with `verify` what it has finished.
/// Deployments come last: theirs waits for their children.
pub(super) fn scan(state: &AdminState, verify: bool) -> Vec<Item> {
    inventory(state, verify).0
}

/// [`scan`], and whether every kind of record could be read.
fn inventory(state: &AdminState, verify: bool) -> (Vec<Item>, bool) {
    let now = now_secs();
    let mut complete = true;
    let mut items = Vec::new();
    match state
        .autoscaler
        .workspaces()
        .outstanding_workspace_tombstones(verify)
    {
        Ok(requests) => items.extend(requests.into_iter().map(Item::Workspace)),
        Err(error) => {
            complete = false;
            tracing::warn!(%error, "workspace tombstone inventory unavailable");
        }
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
            Err(error) => {
                complete = false;
                tracing::warn!(%error, "image tombstone inventory unavailable");
            }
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
        Err(error) => {
            complete = false;
            tracing::warn!(%error, "deployment tombstone inventory unavailable");
        }
    }
    (items, complete)
}

/// Do what can be done for one item now. What remains stays in its record,
/// with the reason, for a later pass.
pub(super) async fn process(state: &AdminState, item: &Item) -> Outcome {
    let outcome = match item {
        Item::Workspace(request) => workspace(state, request).await,
        Item::Image(name) => image(state, name).await,
        Item::Deployment(id) => deployment(state, id).await,
    };
    match outcome {
        Ok(true) => Outcome::Done,
        Ok(false) => {
            tracing::info!(?item, "deletion deferred: the control plane is busy");
            Outcome::Busy
        }
        Err(error) => {
            tracing::warn!(?item, %error, "deletion remains pending");
            Outcome::Failed
        }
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
        let deliveries = self.0.deletions.deliveries();
        self.run(deliveries, &mut shutdown).await;
    }
}

impl TombstoneWorker {
    pub(super) async fn run(&self, mut deliveries: mpsc::Receiver<Delivery>, shutdown: &mut ShutdownWatch) {
        let state = &self.0;
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut verify = tokio::time::interval_at(tokio::time::Instant::now() + VERIFY, VERIFY);
        verify.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut scanned: Option<tokio::time::Instant> = None;
        let mut waiting = VecDeque::new();
        // A delivered item, with the answer it still owes the queue. One at a
        // time: the rest wait in the queue.
        let mut delivered: Option<(Item, Delivery)> = None;
        let mut running = JoinSet::new();
        // Never two of the same item: its record has one writer at a time.
        let mut in_flight: HashMap<tokio::task::Id, Item> = HashMap::new();
        loop {
            while running.len() < CONCURRENCY {
                let (item, delivery) = match delivered.take() {
                    Some((item, delivery)) => (item, Some(delivery)),
                    None => match waiting.pop_front() {
                        Some(item) => (item, None),
                        None => break,
                    },
                };
                if in_flight.values().any(|other| *other == item) {
                    // The try in progress may be the last one needed.
                    if let Some(delivery) = delivery {
                        delivery.again_in(BUSY_AGAIN).await;
                    }
                    continue;
                }
                let (state, task) = (state.clone(), item.clone());
                let handle = running.spawn(async move {
                    let outcome = process(&state, &task).await;
                    if let Some(delivery) = delivery {
                        settle(&state, delivery, outcome).await;
                    }
                });
                in_flight.insert(handle.id(), item);
            }
            tokio::select! {
                _ = tick.tick() => {
                    if scan_due(state.deletions.listening(), scanned.map(|at| at.elapsed())) {
                        scanned = Some(tokio::time::Instant::now());
                        waiting = scan(state, false).into();
                    }
                }
                _ = verify.tick() => waiting = scan(state, true).into(),
                _ = state.tombstone_wake.notified() => waiting = scan(state, false).into(),
                Some(delivery) = deliveries.recv(), if delivered.is_none() => {
                    match scan(state, false).into_iter().find(|item| item.is(&delivery.notice)) {
                        Some(item) => delivered = Some((item, delivery)),
                        None => settle(state, delivery, Outcome::Failed).await,
                    }
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_deletion_is_tried_less_and_less_often_but_never_given_up() {
        let waits: Vec<u64> = [0, 1, 2, 3, 5, 6, u32::MAX].map(|n| backoff(n).as_secs()).into();
        assert_eq!(waits, [30, 30, 60, 120, 480, 600, 600]);
    }

    #[test]
    fn every_tick_scans_unless_the_queue_is_delivering() {
        assert!(scan_due(false, Some(TICK)), "nothing else would find it");
        assert!(!scan_due(true, Some(TICK)), "the queue is relied on");
        assert!(scan_due(true, Some(BACKSTOP)), "a lost message only delays it");
        assert!(scan_due(true, None), "what was admitted before this start");
    }
}
