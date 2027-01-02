//! Durable post-execution cleanup. Terminal job status alone never authorizes it.
use crate::{dispatch::Dispatcher, runners::Runners, store::{JobStatus, Store}, vm::{VmError, Vms}};
use anyhow::{Result, ensure};
use heyo_sdk::{HeyoError, SandboxStatus};
use sqlx::Row;
use std::time::Duration;

// One attempt includes connection setup, status, stop, delete, and readback.
// The former 20-second budget could cancel a healthy sequence on every retry.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(90);

/// Why a job goes back to pending instead of finishing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requeue {
    /// The host refused the VM for memory; the runner backs off.
    Capacity,
    /// The VM or the checkout failed for infrastructure reasons before the
    /// first step; bounded per job by `CI_INFRA_RETRIES`.
    Infrastructure,
}

impl Requeue {
    fn as_str(self) -> &'static str {
        match self { Self::Capacity => "capacity", Self::Infrastructure => "infrastructure" }
    }
}

/// Called only after this executor has stopped issuing commands to its owned VM.
/// Publish the job result and cleanup obligation together, before attempting IO.
pub async fn handoff(d: &Dispatcher, job: &str, runner: &str, attempt: i32,
    sandbox: &str, status: JobStatus, error: Option<&str>) -> Result<()> {
    ensure!(status.is_terminal(), "cleanup requires a terminal executor outcome");
    handoff_inner(d, job, runner, attempt, sandbox, status, error, None).await.map(drop)
}

/// Admission was conclusively rejected before checkout or execution. Keep the
/// job nonterminal until cleanup proves it is safe to request another VM.
pub async fn wait_for_capacity(d: &Dispatcher, job: &str, runner: &str, attempt: i32,
    sandbox: &str, error: &str) -> Result<()> {
    handoff_inner(d, job, runner, attempt, sandbox, JobStatus::Running, Some(error), Some(Requeue::Capacity)).await.map(drop)
}

/// The VM or checkout failed for infrastructure reasons before any step ran:
/// nothing of the job's own has executed, so running it again on a fresh VM
/// is safe. Requeues while the job has retries left and returns true; returns
/// false with nothing written once `max` is spent, and the caller fails the
/// job as before.
pub async fn retry_infrastructure(d: &Dispatcher, job: &str, runner: &str, attempt: i32,
    sandbox: &str, error: &str, max: u32) -> Result<bool> {
    handoff_inner(d, job, runner, attempt, sandbox, JobStatus::Running, Some(error),
        Some(Requeue::Infrastructure)).await.map(|n| n.is_some_and(|n| n <= max))
}


#[allow(clippy::too_many_arguments)]
async fn handoff_inner(d: &Dispatcher, job: &str, runner: &str, attempt: i32,
    sandbox: &str, status: JobStatus, error: Option<&str>, reason: Option<Requeue>) -> Result<Option<u32>> {
    let requeue = reason.is_some();
    let mut tx = d.store.pool().begin().await?;
    let j = sqlx::query("SELECT run_id,job_key,attempt,status,executor_boot FROM ci_job WHERE id=$1 FOR UPDATE")
        .bind(job).fetch_one(&mut *tx).await?;
    ensure!(j.get::<i32,_>("attempt") == attempt, "cleanup attempt changed");
    ensure!(j.get::<Option<uuid::Uuid>,_>("executor_boot") == Some(d.executor.boot_id()),
        "cleanup executor ownership changed");
    // Creation recovery may win between attaching the VM and start_job_for_boot.
    // The losing executor must leave that exact cleanup (including its retry
    // decision) intact rather than inserting it again or cancelling the job.
    if reason.is_none() {
        if let Some(existing) = sqlx::query("SELECT job_id,runner_hd_id,attempt,destroy FROM ci_vm_cleanup WHERE sandbox_id=$1")
            .bind(sandbox).fetch_optional(&mut *tx).await? {
            ensure!(existing.get::<String,_>("job_id") == job
                && existing.get::<String,_>("runner_hd_id") == runner
                && existing.get::<i32,_>("attempt") == attempt
                && existing.get::<bool,_>("destroy"), "cleanup handoff identity changed");
            return Ok(None);
        }
    }
    let p = sqlx::query("SELECT status,claimed_by_job,runner_hd_id,leased_by FROM ci_vm_pool WHERE sandbox_id=$1 FOR UPDATE")
        .bind(sandbox).fetch_one(&mut *tx).await?;
    ensure!(p.get::<String,_>("status") == "claimed"
        && p.get::<Option<String>,_>("claimed_by_job").as_deref() == Some(job)
        && p.get::<String,_>("runner_hd_id") == runner
        && p.get::<Option<String>,_>("leased_by").as_deref() == Some(&d.config.instance_id), "cleanup ownership changed");
    let work: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_host_work WHERE job_id=$1 AND runner_hd_id=$2 AND attempt=$3)")
        .bind(job).bind(runner).bind(attempt).fetch_one(&mut *tx).await?;
    ensure!(work, "cleanup has no executor ownership evidence");
    // The retry budget is spent in this transaction, so two executors cannot
    // both take the last one. Past it, nothing is written: the caller hands
    // the VM off with the failure instead.
    let mut retry = None;
    if reason == Some(Requeue::Infrastructure) {
        let n: i32 = sqlx::query_scalar("UPDATE ci_job SET infra_retries=infra_retries+1 WHERE id=$1 RETURNING infra_retries")
            .bind(job).fetch_one(&mut *tx).await?;
        let n = n.max(0) as u32;
        if n > d.config.heyvm.infra_retries {
            return Ok(Some(n));
        }
        retry = Some(n);
    }
    // A capacity wait lets the host drain; an infrastructure retry only needs
    // the dead VM gone before the job is visible again.
    let delay_secs: f64 = match reason { Some(Requeue::Capacity) => 60.0, Some(Requeue::Infrastructure) => 10.0, None => 0.0 };
    sqlx::query("INSERT INTO ci_vm_cleanup(sandbox_id,job_id,runner_hd_id,attempt,destroy,requeue,next_attempt_at,requeue_reason) VALUES($1,$2,$3,$4,true,$5,now()+make_interval(secs=>$6),$7)")
        .bind(sandbox).bind(job).bind(runner).bind(attempt).bind(requeue).bind(delay_secs)
        .bind(reason.map(Requeue::as_str)).execute(&mut *tx).await?;
    if reason == Some(Requeue::Capacity) {
        sqlx::query("INSERT INTO ci_runner_capacity_wait(runner_hd_id,until_at) VALUES($1,now()+interval '5 minutes') ON CONFLICT(runner_hd_id) DO UPDATE SET until_at=EXCLUDED.until_at")
            .bind(runner).execute(&mut *tx).await?;
    }
    // Change the pool tuple too: an orphan UPDATE already waiting on this row
    // must recheck a non-expiring lease, even if its snapshot predates the intent.
    // Cleanup now owns release; process heartbeats no longer own this lease.
    sqlx::query("UPDATE ci_vm_pool SET leased_until='infinity'::timestamptz WHERE sandbox_id=$1")
        .bind(sandbox).execute(&mut *tx).await?;
    // Acquisition may finish after cancellation or another terminal outcome.
    // Cleanup must preserve that outcome, not overwrite it.
    let existing = j.get::<String,_>("status");
    let final_status = if JobStatus::parse(&existing).is_some_and(|s| s.is_terminal()) { existing.as_str() } else { status.as_str() };
    let updated = sqlx::query("UPDATE ci_job SET status=$2,error=COALESCE($3,error),finished_at=CASE WHEN $2='running' THEN NULL ELSE now() END WHERE id=$1 AND attempt=$4 AND executor_boot=$5")
        .bind(job).bind(final_status).bind(error).bind(attempt).bind(d.executor.boot_id())
        .execute(&mut *tx).await?;
    ensure!(updated.rows_affected() == 1, "cleanup executor ownership changed");
    Store::add_event(&mut tx, &j.get::<String,_>("run_id"), Some(job), Some(&j.get::<String,_>("job_key")),
        None, "ci.job.status.v1", final_status, error).await?;
    crate::debug_report::enqueue(&mut tx, job, sandbox).await?;
    tx.commit().await?;
    Ok(retry)
}

pub fn spawn(d: std::sync::Arc<Dispatcher>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let Ok(_effect) = d.executor.effect_permit().await else { continue };
            if let Err(e) = reconcile(&d).await {
                tracing::warn!("could not reconcile VM cleanup: {e}");
            }
        }
    });
}

/// Run during ordinary operation and drain. Independent of the originating
/// process lifetime; the durable handoff is the authority after restart.
pub async fn reconcile(d: &Dispatcher) -> Result<()> {
    if let Err(error) = crate::tracked_creation::reconcile(d).await {
        tracing::warn!(%error, "tracked creation remains owned; recovery will retry");
    }
    let runners: Vec<String> = d.runners.snapshot().all_runners().map(|r| r.id.clone()).collect();
    // Bound pool-lock contention per pass so lease renewal is not held behind
    // a whole batch of unreachable daemons. Retry timestamps keep this fair.
    let pending = sqlx::query("SELECT sandbox_id,job_id,runner_hd_id,attempt FROM ci_vm_cleanup WHERE runner_hd_id=ANY($1) AND next_attempt_at<=now() ORDER BY next_attempt_at LIMIT 1")
        .bind(&runners).fetch_all(d.store.pool()).await?;
    for row in pending {
        let sandbox: String = row.get("sandbox_id");
        // Keep the phase outside the cancelled future so a deadline identifies
        // the blocked operation rather than hiding every failure as verification.
        let mut phase = "begin ownership transaction";
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(CLEANUP_TIMEOUT, finish(&d.store, &d.runners, &d.vms, &sandbox, &mut phase)).await;
        let error = match result { Ok(Ok(_)) => continue, Ok(Err(e)) => format!("{phase}: {e}"), Err(_) => format!("cleanup timed out during {phase}") };
        let runner: String = row.get("runner_hd_id");
        tracing::warn!(%sandbox, %runner, %phase, elapsed_ms = started.elapsed().as_millis() as u64,
            %error, "VM cleanup unresolved; retaining claim and retrying");
        // Existing operations own their tunnel independently (PR77).
        d.runners.evict(&runner).await;
        sqlx::query("UPDATE ci_vm_cleanup SET last_error=$4,next_attempt_at=now()+interval '30 seconds' WHERE sandbox_id=$1 AND job_id=$2 AND attempt=$3")
            .bind(&sandbox).bind(row.get::<String,_>("job_id")).bind(row.get::<i32,_>("attempt")).bind(&error)
            .execute(d.store.pool()).await?;
    }
    Ok(())
}

/// Operator-run use of the same durable cleanup, without starting an executor.
/// A sandbox name alone cannot authorize deletion: the pending handoff must exist.
pub async fn recover(store: &Store, runners: &Runners, vms: &Vms, sandbox: &str) -> Result<()> {
    let mut phase = "begin ownership transaction";
    let result = tokio::time::timeout(CLEANUP_TIMEOUT, finish(store, runners, vms, sandbox, &mut phase)).await;
    match result {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => anyhow::bail!("cleanup intent is missing or busy; inspect its recorded outcome"),
        Ok(Err(error)) => anyhow::bail!("{phase}: {error}"),
        Err(_) => anyhow::bail!("cleanup timed out during {phase}; ownership retained"),
    }
}

async fn finish(store: &Store, runners: &Runners, vms: &Vms, sandbox: &str, phase: &mut &'static str) -> Result<bool> {
    let mut tx = store.pool().begin().await?;
    *phase = "lock cleanup intent";
    let Some(c) = sqlx::query("SELECT * FROM ci_vm_cleanup WHERE sandbox_id=$1 FOR UPDATE SKIP LOCKED")
        .bind(sandbox).fetch_optional(&mut *tx).await? else { return Ok(false) };
    let job: String = c.get("job_id"); let runner: String = c.get("runner_hd_id"); let attempt: i32 = c.get("attempt");
    *phase = "verify pool ownership";
    let p = sqlx::query("SELECT status,claimed_by_job,runner_hd_id FROM ci_vm_pool WHERE sandbox_id=$1 FOR UPDATE")
        .bind(sandbox).fetch_one(&mut *tx).await?;
    ensure!(p.get::<String,_>("status") == "claimed"
        && p.get::<Option<String>,_>("claimed_by_job").as_deref() == Some(job.as_str())
        && p.get::<String,_>("runner_hd_id") == runner, "cleanup pool ownership changed");
    *phase = "verify job ownership";
    let requeue: bool = c.get("requeue");
    // Recovery can unblock a controller upgrade before migration 062 runs.
    // Older handoffs only requeued for capacity; all ownership fields remain required.
    let requeue_reason: Option<String> = match c.try_get("requeue_reason") {
        Ok(reason) => reason,
        Err(sqlx::Error::ColumnNotFound(_)) => None,
        Err(error) => return Err(error.into()),
    };
    let valid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_job WHERE id=$1 AND attempt=$2 AND (status IN ('success','failure','skipped','cancelled') OR ($3 AND status='running'))) AND NOT EXISTS(SELECT 1 FROM ci_service_deployment s JOIN ci_host_maintenance h ON h.id=s.id WHERE s.job_id=$1)")
        .bind(&job).bind(attempt).bind(requeue).fetch_one(&mut *tx).await?;
    ensure!(valid, "cleanup job identity or lifecycle owner changed");
    *phase = "fence tracked VM creation";
    crate::tracked_creation::fence_cleanup(store, runners, &job, sandbox).await?;
    // Covers cleanup intents created by older controllers that requested a
    // stopped warm cache. CI-owned job VMs are now always ephemeral.
    *phase = "retain debug report";
    crate::debug_report::enqueue(&mut tx, &job, sandbox).await?;
    *phase = "open runner connection";
    let vm = vms.open(runners.options_for(&runner).await?, sandbox.to_string()).await?;
    *phase = "read initial VM status";
    let already_removed = match vm.info().await {
        Err(VmError::Daemon { source: HeyoError::NotFound(_), .. }) => true,
        result => {
            let info = result?;
            ensure!(info.id == sandbox, "cleanup daemon returned another VM");
            if info.status != SandboxStatus::Stopped {
                *phase = "stop VM";
                vm.stop().await?;
            }
            *phase = "verify stopped VM";
            let stopped = vm.info().await?;
            ensure!(stopped.id == sandbox && stopped.status == SandboxStatus::Stopped, "daemon has not confirmed the exact VM stopped");
            false
        }
    };
    if !already_removed {
        *phase = "destroy VM";
        vm.destroy().await?;
        *phase = "verify VM removal";
        ensure!(matches!(vm.info().await, Err(VmError::Daemon { source: HeyoError::NotFound(_), .. })), "daemon has not confirmed VM removal");
    }
    *phase = "release verified ownership";
    sqlx::query("DELETE FROM ci_vm_pool WHERE sandbox_id=$1").bind(sandbox).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM ci_host_work WHERE job_id=$1 AND runner_hd_id=$2 AND attempt=$3")
        .bind(&job).bind(&runner).bind(attempt).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM ci_vm_cleanup WHERE sandbox_id=$1").bind(sandbox).execute(&mut *tx).await?;
    if requeue {
        // Cancellation wins. No pending job is visible until its exact VM and
        // executor obligation have both been removed in this transaction.
        let row = sqlx::query("UPDATE ci_job SET status='pending',runner_hd_id=NULL,sandbox_id=NULL,fingerprint=NULL,executor_boot=NULL,finished_at=NULL WHERE id=$1 AND attempt=$2 AND status='running' RETURNING run_id,job_key")
            .bind(&job).bind(attempt).fetch_optional(&mut *tx).await?;
        if let Some(row) = row {
            Store::add_event(&mut tx, &row.get::<String,_>("run_id"), Some(&job), Some(&row.get::<String,_>("job_key")),
                None, "ci.job.status.v1", "pending", Some(match requeue_reason.as_deref() {
                    Some("infrastructure") => "Retrying after an infrastructure failure before the first step; failed VM removed",
                    _ => "Waiting for host memory capacity; rejected VM removed",
                })).await?;
        }
    }
    // Operator recovery also supports schemas predating tracing migration 069.
    let job_row = sqlx::query("SELECT * FROM ci_job WHERE id=$1")
        .bind(&job).fetch_one(&mut *tx).await?;
    let event = Store::add_event(&mut tx, &job_row.get::<String,_>("run_id"), Some(&job), Some(&job_row.get::<String,_>("job_key")),
        None, "ci.vm.cleanup.v1", "passed", None).await?;
    sqlx::query("UPDATE ci_event_outbox SET payload=payload || jsonb_build_object('sandbox_id',$2::text,'runner_hd_id',$3::text,'attempt',$4::int) WHERE id=$1")
        .bind(event).bind(sandbox).bind(&runner).bind(attempt).execute(&mut *tx).await?;
    *phase = "commit cleanup";
    tx.commit().await?;
    // Ending execution is not completion: publish this span only after the
    // exact VM is gone and the durable ownership-release transaction commits.
    // Read the context captured under the lock, not a subsequent retry's parent.
    let trace = crate::telemetry::Span::new(if requeue { "ci.cleanup.complete" } else { "ci.job.complete" },
        opentelemetry::trace::SpanKind::Internal,
        &crate::telemetry::from_json(job_row.try_get("trace_context").unwrap_or_default()));
    trace.attribute("ci.run.id", job_row.get::<String, _>("run_id"));
    trace.attribute("ci.job.id", job.clone());
    trace.attribute("ci.completion.source", "vm_cleanup");
    trace.attribute("ci.attempt", i64::from(attempt));
    trace.attribute("ci.requeue", requeue);
    let outcome: String = job_row.get("status");
    if let Some(status) = JobStatus::parse(&outcome) {
        trace.attribute("ci.outcome", status.as_str());
        if status == JobStatus::Failure { trace.failed(); }
    }
    Ok(true)
}
