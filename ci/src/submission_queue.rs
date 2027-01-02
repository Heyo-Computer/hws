//! Budgeted best-first lookahead. Workers validate immutable combinations; only the
//! oldest unresolved request may land against the currently observed trunk.
use crate::{
    dispatch::{Dispatcher, Submitted},
    plan::Plan,
    release_policy::Policy,
    store::{RunRequest, RunStatus, Store},
    submission::Gate,
    trigger::{GitPatchSource, SubmitRequest},
};
use anyhow::{Result, ensure};
use base64::Engine as _;
use futures::{StreamExt, stream};
use serde_json::Value;
use sqlx::Row;
use std::{cmp::Reverse, collections::{BTreeMap, BTreeSet, BinaryHeap}, sync::Arc, time::Duration};

/// How long a publication waits for its lane. The lane's holder may be waiting
/// out several stalled Git commands, and giving up here throws away finished
/// validations.
const PUBLICATION_PATIENCE: Duration = Duration::from_secs(600);
/// The same for a request someone is waiting on.
const REQUEST_PATIENCE: Duration = Duration::from_secs(120);

/// Take the lane's lock until `tx` ends, waiting up to `patience` whatever the
/// connection's statement timeout is. PostgreSQL grants it in order of arrival,
/// so the reconciler cannot keep taking it first.
async fn lock_lane(tx: &mut sqlx::PgConnection, repository: &str, target: &str, patience: Duration) -> Result<()> {
    let usual: String = sqlx::query_scalar("SELECT current_setting('statement_timeout')").fetch_one(&mut *tx).await?;
    let limit = "SELECT set_config('statement_timeout',$1,true)";
    sqlx::query(limit).bind(patience.as_millis().to_string()).execute(&mut *tx).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 18))")
        .bind(format!("{repository}:{target}"))
        .execute(&mut *tx)
        .await
        .map_err(|error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
            Some("57014") => anyhow::anyhow!(
                "the submission queue for {target} stayed busy for {} seconds, usually because Git is not answering; nothing was published",
                patience.as_secs()),
            _ => error.into(),
        })?;
    sqlx::query(limit).bind(usual).execute(&mut *tx).await?;
    Ok(())
}

pub(crate) async fn admit(
    d: &Dispatcher,
    submitted: &SubmitRequest,
    run: &RunRequest,
    plan: &Plan,
    policy: &Policy,
    source: &[u8],
) -> Result<Submitted> {
    ensure!(
        policy.namespace.as_deref().unwrap_or("") == run.namespace,
        "speculative admission requires an operator policy for the submitting namespace"
    );
    let descriptor: GitPatchSource = serde_json::from_slice(source)?;
    ensure!(
        descriptor.patch_base64.is_empty() && descriptor.base_revision == run.sha,
        "queued submissions require an exact published commit"
    );
    let target = format!(
        "refs/heads/{}",
        run.default_branch
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("queued submission needs a target branch"))?
    );
    ensure!(
        run.release_base_sha.is_some(),
        "queued submission needs its observed trunk base"
    );
    let mut req = submitted.clone();
    req.repository.url = run.repo_url.clone();
    req.source.bytes = None;
    let request = serde_json::to_value(&req)?;
    let policy = serde_json::to_value(policy)?;
    let mut tx = d.store.pool().begin().await?;
    lock_lane(&mut tx, &run.repo_url, &target, REQUEST_PATIENCE).await?;
    let previous: Option<String> = sqlx::query_scalar(
        "SELECT id FROM ci_submission_queue
        WHERE repository=$1 AND target_ref=$2 AND request=$3 AND policy=$4 AND status='pending'",
    )
    .bind(&run.repo_url)
    .bind(&target)
    .bind(&request)
    .bind(&policy)
    .fetch_optional(&mut *tx)
    .await?;
    let id = if let Some(id) = previous {
        id
    } else {
        // A newly submitted head supersedes only this source branch, never a
        // different queued change. Publication holds the same lane lock.
        let superseded = sqlx::query("UPDATE ci_submission_queue q SET status='cancelled',error='superseded by a newer source head'
            FROM ci_run r WHERE q.id=r.id AND q.repository=$1 AND q.target_ref=$2
            AND q.status='pending' AND r.git_ref=$3 AND r.sha<>$4 AND r.namespace=$5
            AND NOT EXISTS(SELECT 1 FROM ci_submission_candidate c JOIN ci_release p ON p.run_id=c.release_run_id WHERE c.request_id=q.id)
            RETURNING q.id")
            .bind(&run.repo_url).bind(&target).bind(&run.git_ref).bind(&run.sha).bind(&run.namespace).fetch_all(&mut *tx).await?;
        for row in superseded {
            let old: &str = row.get("id");
            sqlx::query("UPDATE ci_run SET status='cancelled',finished_at=now(),error='superseded by a newer source head' WHERE id=$1")
                .bind(old).execute(&mut *tx).await?;
            Store::add_event(
                &mut tx,
                old,
                None,
                None,
                None,
                "ci.run.status.v1",
                "cancelled",
                Some("superseded by a newer source head"),
            )
            .await?;
        }
        let id = crate::vm::new_id();
        let mut parent = run.clone();
        parent.source = "submission-queue".into();
        let mut parent_plan = plan.clone();
        parent_plan.workflow_name = Some("Speculative submission queue".into());
        parent_plan.jobs.clear();
        Store::create_run_in(&mut tx, &id, &parent, &parent_plan).await?;
        Store::record_source_in(&mut tx, &id, source).await?;
        sqlx::query(
            "INSERT INTO ci_submission_queue(id,repository,target_ref,request,policy)
            VALUES($1,$2,$3,$4,$5)",
        )
        .bind(&id)
        .bind(&run.repo_url)
        .bind(&target)
        .bind(request)
        .bind(policy)
        .execute(&mut *tx)
        .await?;
        id
    };
    tx.commit().await?;
    Ok(Submitted { run_ids: vec![id.clone()], submission: Some(id),
        warnings: vec!["queued for budgeted speculation; source branch is unchanged; only an exact validated candidate can land".into()] })
}

pub(crate) async fn gate(store: &Store, run: &str) -> Result<Gate> {
    let row = sqlx::query("SELECT c.obsolete,c.base_sha,q.status,r.status AS parent_status,
        EXISTS(SELECT 1 FROM ci_release WHERE run_id=$1 AND status='published') AS published,
        EXISTS(SELECT 1 FROM ci_release p WHERE p.run_id=$1 AND p.status IN ('prepared','unknown')
            AND p.candidate_sha=c.sha AND p.source_sha=c.sha AND p.base_sha=c.base_sha
            AND p.git_ref=q.target_ref AND l.sha=p.candidate_sha) AS exact_replay,
        NOT EXISTS(SELECT 1 FROM ci_submission_queue p WHERE p.repository=q.repository
            AND p.target_ref=q.target_ref AND p.status='pending' AND p.position<q.position) AS first,
        l.sha AS tip
        FROM ci_submission_candidate c JOIN ci_submission_queue q ON q.id=c.request_id
        JOIN ci_run r ON r.id=q.id LEFT JOIN ci_submission_lane l
        ON l.repository=q.repository AND l.target_ref=q.target_ref WHERE c.release_run_id=$1")
        .bind(run).fetch_optional(store.pool()).await?;
    let Some(row) = row else {
        return Ok(Gate::Ready);
    };
    if row.get::<&str, _>("parent_status") == "cancelled" {
        return Ok(Gate::Rejected("speculative submission was cancelled".into()));
    }
    if row.get::<bool, _>("published") {
        return Ok(Gate::Ready);
    }
    if row.get::<bool, _>("obsolete")
        || row.get::<&str, _>("status") != "pending"
    {
        return Ok(Gate::Rejected(
            "speculative candidate was invalidated or cancelled".into(),
        ));
    }
    Ok(
        if row.get::<bool, _>("first")
            && (row.get::<Option<String>, _>("tip").as_deref()
                == Some(row.get::<&str, _>("base_sha")) || row.get::<bool, _>("exact_replay"))
        {
            Gate::Ready
        } else {
            Gate::Waiting
        },
    )
}

/// Fence the final eligibility check and Git side effect against queue changes
/// and cancellation. Ordinary submissions do not acquire queue locks.
pub(crate) async fn publication_guard(
    store: &Store,
    run: &str,
) -> Result<Option<sqlx::Transaction<'static, sqlx::Postgres>>> {
    publication_guard_within(store, run, PUBLICATION_PATIENCE).await
}

pub(crate) async fn publication_guard_within(
    store: &Store,
    run: &str,
    patience: Duration,
) -> Result<Option<sqlx::Transaction<'static, sqlx::Postgres>>> {
    let row = sqlx::query(
        "SELECT q.id,q.repository,q.target_ref FROM ci_submission_candidate c
        JOIN ci_submission_queue q ON q.id=c.request_id WHERE c.release_run_id=$1",
    )
    .bind(run)
    .fetch_optional(store.pool())
    .await?;
    let Some(row) = row else { return Ok(None) };
    let mut tx = store.pool().begin().await?;
    lock_lane(&mut tx, row.get("repository"), row.get("target_ref"), patience).await?;
    sqlx::query("SELECT id FROM ci_run WHERE id=ANY($1) ORDER BY id FOR SHARE")
        .bind(vec![run, row.get::<&str, _>("id")])
        .fetch_all(&mut *tx)
        .await?;
    ensure!(
        matches!(gate(store, run).await?, Gate::Ready),
        "speculative publication is no longer eligible"
    );
    Ok(Some(tx))
}

/// Explicit failed-only retry of the exact queued publication. Replay the
/// normal merge action (including artifact publication), never synthesize its
/// success from a Git ref. Cancelled owners and unresolved workers stay fenced.
pub(crate) async fn recover_publication(d: &Dispatcher, run: &str) -> Result<bool> {
    let recorded: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_release WHERE run_id=$1)")
        .bind(run).fetch_one(d.store.pool()).await?;
    if !recorded { return revive_publication(d, run).await; }
    let Some(mut tx) = publication_guard_within(&d.store, run, REQUEST_PATIENCE).await? else { return Ok(false) };
    // publication_guard holds share locks for cancellation. Upgrade the release
    // row before admitting a retry so two callers cannot both reset its jobs.
    let status: String = sqlx::query_scalar("SELECT status FROM ci_run WHERE id=$1 FOR UPDATE")
        .bind(run).fetch_one(&mut *tx).await?;
    if status != "failure" { return Ok(false); }
    let receipt: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_release WHERE run_id=$1
        AND status IN ('prepared','unknown','published'))")
        .bind(run).fetch_one(&mut *tx).await?;
    if !receipt { return Ok(false); }
    let Some(merge) = failed_merge(d, &mut tx, run).await? else { return Ok(false) };
    let owner = sqlx::query("SELECT q.status,r.status AS parent_status,q.policy,q.repository
        FROM ci_submission_candidate c JOIN ci_submission_queue q ON q.id=c.request_id
        JOIN ci_run r ON r.id=q.id WHERE c.release_run_id=$1")
        .bind(run).fetch_one(&mut *tx).await?;
    ensure!(owner.get::<&str,_>("status") == "pending" && owner.get::<&str,_>("parent_status") != "cancelled",
        "cancelled or completed submissions cannot recover publication");
    let policy = crate::release_policy::select(d.config.release_policies.as_deref(), owner.get("repository"))?
        .ok_or_else(|| anyhow::anyhow!("publication policy was removed"))?;
    ensure!(owner.get::<Value,_>("policy") == serde_json::to_value(policy)?, "publication policy changed");
    requeue_merge(&mut tx, run, &merge, "explicit recovery replays the exact persisted publication").await?;
    tx.commit().await?;
    Ok(true)
}

/// The one job to repeat: a merge-only job that failed when every other job of
/// the run had settled. `None` when the merge itself succeeded.
async fn failed_merge(d: &Dispatcher, tx: &mut sqlx::PgConnection, run: &str) -> Result<Option<String>> {
    ensure!(!d.store.has_unresolved_execution(run).await?, "publication still owns unresolved execution");
    let jobs = sqlx::query("SELECT id,status,plan FROM ci_job WHERE run_id=$1 FOR UPDATE")
        .bind(run).fetch_all(&mut *tx).await?;
    let mut merge = None;
    for job in &jobs {
        let plan: crate::plan::JobPlan = serde_json::from_value(job.get("plan"))?;
        let is_merge = plan.steps.iter().any(|s| s.uses.as_deref() == Some("ci/merge-release"));
        if is_merge {
            if job.get::<&str,_>("status") == "success" { return Ok(None); }
            ensure!(merge.is_none() && plan.steps.len() == 1 && job.get::<&str,_>("status") == "failure",
                "publication recovery requires one failed merge-only job");
            merge = Some(job.get::<String,_>("id"));
        }
    }
    let merge = merge.ok_or_else(|| anyhow::anyhow!("publication has no merge job"))?;
    ensure!(jobs.iter().all(|job| job.get::<&str,_>("id") == merge
        || matches!(job.get::<&str,_>("status"), "success" | "skipped")),
        "other release work must settle before publication recovery");
    ensure!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM ci_submission WHERE retry_of=$1)")
        .bind(run).fetch_one(&mut *tx).await?, "publication already has a retry descendant");
    Ok(Some(merge))
}

async fn requeue_merge(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, run: &str, merge: &str, reason: &str) -> Result<()> {
    sqlx::query("UPDATE ci_step SET status='pending',finished_at=NULL,exit_code=NULL,error=NULL
        WHERE job_id=$1").bind(merge).execute(&mut **tx).await?;
    sqlx::query("UPDATE ci_job SET status='pending',finished_at=NULL,error=NULL,executor_boot=NULL,
        runner_hd_id=NULL,sandbox_id=NULL,fingerprint=NULL WHERE run_id=$1 AND (id=$2 OR status='skipped')")
        .bind(run).bind(merge).execute(&mut **tx).await?;
    sqlx::query("UPDATE ci_run SET status='queued',finished_at=NULL,error=NULL WHERE id=$1")
        .bind(run).execute(&mut **tx).await?;
    Store::add_event(tx, run, Some(merge), None, None, "ci.run.status.v1", "queued",
        Some(reason)).await?;
    Ok(())
}

/// The failed publication of a submission, when `owner` is one that ended
/// before anything was published.
pub(crate) async fn unpublished_attempt(store: &Store, owner: &str) -> Result<Option<String>> {
    Ok(sqlx::query_scalar("SELECT c.release_run_id FROM ci_submission_candidate c
        JOIN ci_submission_queue q ON q.id=c.request_id JOIN ci_run r ON r.id=c.release_run_id
        WHERE q.id=$1 AND q.status='failure' AND r.status='failure'
        AND NOT EXISTS(SELECT 1 FROM ci_release p WHERE p.run_id=r.id)
        ORDER BY r.finished_at DESC NULLS LAST,r.id DESC LIMIT 1")
        .bind(owner).fetch_optional(store.pool()).await?)
}

/// Repeat only the merge of a submission that passed validation and then failed
/// before its intent was recorded, so nothing can have been pushed. By now the
/// queue has usually rejected the submission; it gets its old place back.
///
/// Its validations describe one exact tree on one exact base, so this is
/// refused once the target has moved or a newer head was submitted.
async fn revive_publication(d: &Dispatcher, run: &str) -> Result<bool> {
    let Some(row) = sqlx::query("SELECT q.id,q.repository,q.target_ref,q.policy,c.base_sha,r.workflow_id
        FROM ci_submission_candidate c JOIN ci_submission_queue q ON q.id=c.request_id
        JOIN ci_run r ON r.id=q.id WHERE c.release_run_id=$1")
        .bind(run).fetch_optional(d.store.pool()).await? else { return Ok(false) };
    let (owner, repository, target): (&str, &str, &str) = (row.get("id"), row.get("repository"), row.get("target_ref"));
    let policy = crate::release_policy::select(d.config.release_policies.as_deref(), repository)?
        .ok_or_else(|| anyhow::anyhow!("publication policy was removed"))?;
    ensure!(row.get::<Value,_>("policy") == serde_json::to_value(&policy)?, "publication policy changed");
    registration(d, owner, policy.namespace.as_deref().unwrap_or("")).await?;
    let token = merge_token(d, &policy, row.get("workflow_id")).await?;

    let mut tx = d.store.pool().begin().await?;
    lock_lane(&mut tx, repository, target, REQUEST_PATIENCE).await?;
    sqlx::query("SELECT id FROM ci_run WHERE id=ANY($1) ORDER BY id FOR UPDATE")
        .bind(vec![run, owner]).fetch_all(&mut *tx).await?;
    let state = sqlx::query("SELECT q.status,r.status AS run_status,p.status AS parent_status,
        c.sha IS NOT NULL AND c.ref_cleanup_started_at IS NULL AS retained,
        EXISTS(SELECT 1 FROM ci_release WHERE run_id=r.id) AS recorded,
        EXISTS(SELECT 1 FROM ci_submission_validation v WHERE v.release_run_id=r.id)
            AND NOT EXISTS(SELECT 1 FROM ci_submission_validation v JOIN ci_run x ON x.id=v.validation_run_id
                WHERE v.release_run_id=r.id AND x.status<>'success') AS validated,
        EXISTS(SELECT 1 FROM ci_submission_queue n JOIN ci_run nr ON nr.id=n.id
            WHERE n.repository=q.repository AND n.target_ref=q.target_ref AND n.position>q.position
            AND nr.git_ref=p.git_ref AND nr.namespace=p.namespace) AS superseded,
        EXISTS(SELECT 1 FROM ci_submission_queue o JOIN ci_submission_candidate oc ON oc.request_id=o.id
            WHERE o.repository=q.repository AND o.target_ref=q.target_ref AND o.status='pending' AND o.id<>q.id
            AND (EXISTS(SELECT 1 FROM ci_release p WHERE p.run_id=oc.release_run_id)
                OR EXISTS(SELECT 1 FROM ci_job j WHERE j.run_id=oc.release_run_id
                    AND j.status IN ('queued','running')))) AS publishing
        FROM ci_submission_candidate c JOIN ci_submission_queue q ON q.id=c.request_id
        JOIN ci_run r ON r.id=c.release_run_id JOIN ci_run p ON p.id=q.id WHERE c.release_run_id=$1")
        .bind(run).fetch_one(&mut *tx).await?;
    if state.get::<&str,_>("run_status") != "failure" { return Ok(false); }
    ensure!(!state.get::<bool,_>("recorded"), "publication was recorded meanwhile; retry");
    ensure!(matches!(state.get::<&str,_>("status"), "pending" | "failure")
        && state.get::<&str,_>("parent_status") != "cancelled",
        "cancelled or completed submissions cannot recover publication");
    ensure!(state.get::<bool,_>("validated"), "the submission did not pass validation; submit a fix");
    ensure!(state.get::<bool,_>("retained"), "the validated candidate is no longer retained; submit the source branch again");
    ensure!(!state.get::<bool,_>("superseded"), "this branch has a newer submission; retry that one");
    ensure!(!state.get::<bool,_>("publishing"), "another submission is being published; retry when it has finished");
    let Some(merge) = failed_merge(d, &mut tx, run).await? else { return Ok(false) };
    // Read under the lock: nothing else that publishes through CI can move it.
    let base: &str = row.get("base_sha");
    let head = crate::release_git::tip(repository, target, &token).await.map_err(anyhow::Error::msg)?;
    ensure!(head == base, "{target} moved after this submission was validated; submit the source branch again");

    sqlx::query("INSERT INTO ci_submission_lane(repository,target_ref,sha) VALUES($1,$2,$3)
        ON CONFLICT(repository,target_ref) DO UPDATE SET sha=EXCLUDED.sha")
        .bind(repository).bind(target).bind(&head).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_submission_candidate SET obsolete=false,retired_at=NULL WHERE release_run_id=$1")
        .bind(run).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_submission_queue SET status='pending',error=NULL WHERE id=$1")
        .bind(owner).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_run SET status='queued',finished_at=NULL,error=NULL WHERE id=$1")
        .bind(owner).execute(&mut *tx).await?;
    let reason = "explicit recovery repeats a merge that failed before publishing anything";
    Store::add_event(&mut tx, owner, None, None, None, "ci.run.status.v1", "queued", Some(reason)).await?;
    requeue_merge(&mut tx, run, &merge, reason).await?;
    tx.commit().await?;
    Ok(true)
}

/// Candidate executions belong to the submitted request, but are separate runs.
/// Include release retry descendants so status readers never follow a stale attempt.
pub(crate) async fn progress(store: &Store, owner: &str) -> Result<Option<Value>> {
    let row = sqlx::query("SELECT q.status,q.error,
        (SELECT count(*) FROM ci_submission_queue p WHERE p.repository=q.repository
            AND p.target_ref=q.target_ref AND p.status='pending' AND p.position<q.position) AS ahead
        FROM ci_submission_queue q WHERE q.id=$1")
        .bind(owner).fetch_optional(store.pool()).await?;
    let Some(row) = row else { return Ok(None) };
    let candidates = sqlx::query("WITH RECURSIVE attempts(candidate_id,id) AS (
        SELECT id,release_run_id FROM ci_submission_candidate WHERE request_id=$1 AND NOT obsolete
        UNION ALL SELECT a.candidate_id,s.release_run_id FROM attempts a JOIN ci_submission s ON s.retry_of=a.id)
        SELECT c.id,c.sha,c.base_sha,c.error,a.id AS run_id FROM ci_submission_candidate c
        LEFT JOIN attempts a ON a.candidate_id=c.id
        WHERE c.request_id=$1 AND NOT c.obsolete
        AND NOT EXISTS(SELECT 1 FROM ci_submission s WHERE s.retry_of=a.id)
        ORDER BY c.id")
        .bind(owner).fetch_all(store.pool()).await?;
    Ok(Some(serde_json::json!({
        "status": row.get::<String,_>("status"),
        "ahead": row.get::<i64,_>("ahead"),
        "error": row.get::<Option<String>,_>("error"),
        "candidates": candidates.into_iter().map(|c| serde_json::json!({
            "id": c.get::<String,_>("id"), "sha": c.get::<Option<String>,_>("sha"),
            "base_sha": c.get::<String,_>("base_sha"), "error": c.get::<Option<String>,_>("error"),
            "run_id": c.get::<Option<String>,_>("run_id")
        })).collect::<Vec<_>>()
    })))
}

pub(crate) fn spawn(d: Arc<Dispatcher>) {
    let cleanup = d.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            let Ok(_permit) = cleanup.executor.effect_permit().await else { continue };
            if let Err(error) = cleanup_refs(&cleanup).await {
                tracing::warn!(%error, "candidate ref cleanup deferred");
            }
        }
    });
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let Ok(_permit) = d.executor.effect_permit().await else {
                continue;
            };
            if let Err(error) = reconcile(&d).await {
                tracing::warn!(%error, "submission queue reconciliation deferred");
            }
        }
    });
}

async fn finish(d: &Dispatcher, id: &str, status: RunStatus, error: Option<&str>) -> Result<()> {
    let mut tx = d.store.pool().begin().await?;
    sqlx::query(
        "UPDATE ci_submission_queue SET status=$2,error=$3 WHERE id=$1 AND status='pending'",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(error)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE ci_run SET status=$2,error=$3,finished_at=now() WHERE id=$1")
        .bind(id)
        .bind(status.as_str())
        .bind(error)
        .execute(&mut *tx)
        .await?;
    Store::add_event(
        &mut tx,
        id,
        None,
        None,
        None,
        "ci.run.status.v1",
        status.as_str(),
        error,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn reconcile(d: &Dispatcher) -> Result<()> {
    let lanes = sqlx::query(
        "SELECT DISTINCT repository,target_ref FROM ci_submission_queue q
        WHERE status='pending' OR EXISTS(SELECT 1 FROM ci_submission_candidate c
        JOIN ci_run r ON r.id=c.release_run_id WHERE c.request_id=q.id
        AND r.status IN ('queued','running')) ORDER BY repository,target_ref",
    )
    .fetch_all(d.store.pool())
    .await?;
    // Slow preparation in one repository must not stop unrelated queues. Keep
    // each lane serialized across controllers, with bounded local fan-out.
    // A lane holds one connection for its lock and uses others for admission.
    let concurrency = (d.config.db_max_connections.saturating_sub(2) / 2).clamp(1, 4) as usize;
    stream::iter(lanes).for_each_concurrent(concurrency, |lane| async move {
        let repository: String = lane.get("repository");
        let target: String = lane.get("target_ref");
        if let Err(error) = reconcile_locked_lane(d, &repository, &target).await {
            tracing::warn!(%repository, %target, %error, "submission lane reconciliation deferred");
        }
    }).await;
    Ok(())
}

async fn reconcile_locked_lane(d: &Dispatcher, repository: &str, target: &str) -> Result<()> {
        // Serialize preparation and reconciliation, not the builds. A dropped
        // connection releases the lock; persisted candidates survive restart.
        let mut tx = d.store.pool().begin().await?;
        let locked: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 18))")
                .bind(format!("{repository}:{target}"))
                .fetch_one(&mut *tx)
                .await?;
        if !locked {
            return Ok(());
        }
        if let Err(error) = reconcile_lane(d, &repository, &target).await {
            tracing::warn!(%repository, %target, %error, "speculative lane deferred");
            sqlx::query(
                "UPDATE ci_run SET error=$3 WHERE id IN (SELECT id FROM ci_submission_queue
                WHERE repository=$1 AND target_ref=$2 AND status='pending')",
            )
            .bind(&repository)
            .bind(&target)
            .bind(format!("submission queue paused: {error}"))
            .execute(d.store.pool())
            .await?;
        } else {
            sqlx::query("UPDATE ci_run SET error=NULL WHERE id IN
                (SELECT id FROM ci_submission_queue WHERE repository=$1 AND target_ref=$2 AND status='pending')
                AND error LIKE 'submission queue paused:%'")
                .bind(repository).bind(target).execute(d.store.pool()).await?;
        }
        tx.commit().await?;
    Ok(())
}

async fn reconcile_lane(d: &Dispatcher, repository: &str, target: &str) -> Result<()> {
    // Cancellation must not depend on a policy or credential that an operator
    // has removed. A recorded publication still requires reconciliation.
    let cancelled: Vec<String> = sqlx::query_scalar("SELECT q.id FROM ci_submission_queue q
        JOIN ci_run r ON r.id=q.id WHERE q.repository=$1 AND q.target_ref=$2
        AND q.status='pending' AND r.status='cancelled'
        AND NOT EXISTS(SELECT 1 FROM ci_submission_candidate c JOIN ci_release p
            ON p.run_id=c.release_run_id WHERE c.request_id=q.id)")
        .bind(repository).bind(target).fetch_all(d.store.pool()).await?;
    for id in cancelled {
        finish(d, &id, RunStatus::Cancelled, Some("submission cancelled")).await?;
    }
    let retained: BTreeSet<String> = sqlx::query_scalar("SELECT c.id FROM ci_submission_candidate c
        JOIN ci_submission_queue q ON q.id=c.request_id WHERE q.repository=$1 AND q.target_ref=$2
        AND q.status='pending' AND NOT c.obsolete")
        .bind(repository).bind(target).fetch_all(d.store.pool()).await?.into_iter().collect();
    retire(d, repository, target, &retained).await?;
    let policy =
        crate::release_policy::select(d.config.release_policies.as_deref(), repository)?
            .ok_or_else(|| anyhow::anyhow!("queue repository no longer has a release policy"))?;
    let pending = sqlx::query(
        "SELECT q.*,r.status AS parent_status,r.workflow_id FROM ci_submission_queue q
        JOIN ci_run r ON r.id=q.id WHERE q.repository=$1 AND q.target_ref=$2 AND q.status='pending'
        ORDER BY q.position",
    )
    .bind(repository)
    .bind(target)
    .fetch_all(d.store.pool())
    .await?;
    let Some(first) = pending.first() else {
        return retire(d, repository, target, &BTreeSet::new()).await;
    };
    // Validate authority before reading credentials or pushing candidate refs.
    // A queued tenant must never fall back to the fleet registration for its URL.
    for row in &pending {
        ensure!(row.get::<Value, _>("policy") == serde_json::to_value(&policy)?,
            "queued operator policy changed; cancel and resubmit rather than widening its authority");
        registration(d, row.get("id"), policy.namespace.as_deref().unwrap_or("")).await?;
    }
    let token = merge_token(d, &policy, first.get("workflow_id")).await?;
    let head = crate::release_git::tip(repository, target, &token)
        .await
        .map_err(anyhow::Error::msg)?;
    sqlx::query(
        "INSERT INTO ci_submission_lane(repository,target_ref,sha) VALUES($1,$2,$3)
        ON CONFLICT(repository,target_ref) DO UPDATE SET sha=EXCLUDED.sha",
    )
    .bind(repository)
    .bind(target)
    .bind(&head)
    .execute(d.store.pool())
    .await?;
    for row in &pending {
        let id: &str = row.get("id");
        // Only admitted release retries may complete a candidate. Generic
        // reruns do not carry its frozen validations and publication receipt.
        let publication = sqlx::query("WITH RECURSIVE attempts(id) AS (
            SELECT release_run_id FROM ci_submission_candidate WHERE request_id=$1
            UNION ALL SELECT s.release_run_id FROM ci_submission s JOIN attempts a ON s.retry_of=a.id)
            SELECT r.id,r.status,r.error,p.status AS publication_status FROM attempts a
            JOIN ci_run r ON r.id=a.id JOIN ci_release p ON p.run_id=r.id
            WHERE NOT EXISTS(SELECT 1 FROM ci_submission s WHERE s.retry_of=r.id)")
            .bind(id).fetch_optional(d.store.pool()).await?;
        if let Some(publication) = publication {
            if publication.get::<&str,_>("status") == "success"
                && publication.get::<&str,_>("publication_status") == "published" {
                finish(d, id, RunStatus::Success, None).await?;
            } else if matches!(publication.get::<&str,_>("status"), "failure" | "cancelled") {
                let error = publication.get::<Option<String>,_>("error")
                    .unwrap_or_else(|| "publication needs operator recovery".into());
                anyhow::bail!("{error}; request {id} retains publication attempt {}", publication.get::<String,_>("id"));
            }
            return Ok(());
        }
        if row.get::<&str, _>("parent_status") == "cancelled" {
            finish(d, id, RunStatus::Cancelled, Some("submission cancelled")).await?;
            return Ok(());
        }
    }

    // Keep every still-possible prediction, independent of its new rank or the
    // configured window. A candidate is reachable only through earlier pending
    // changes from the observed trunk. Failed/cancelled predecessors and external
    // trunk movement disconnect their descendants; a landed prefix becomes trunk.
    let rows = sqlx::query("SELECT c.*,q.position,q.status AS owner_status,
        EXISTS(SELECT 1 FROM ci_submission_validation v JOIN ci_run r ON r.id=v.validation_run_id
            WHERE v.release_run_id=c.release_run_id AND r.status IN ('failure','cancelled')) AS failed,
        EXISTS(SELECT 1 FROM ci_submission_validation v WHERE v.release_run_id=c.release_run_id)
        AND NOT EXISTS(SELECT 1 FROM ci_submission_validation v JOIN ci_run r ON r.id=v.validation_run_id
            WHERE v.release_run_id=c.release_run_id AND r.status<>'success') AS passed
        FROM ci_submission_candidate c JOIN ci_submission_queue q ON q.id=c.request_id
        WHERE q.repository=$1 AND q.target_ref=$2 AND NOT c.obsolete ORDER BY q.position")
        .bind(repository).bind(target).fetch_all(d.store.pool()).await?;
    let mut reachable = BTreeMap::from([(head.clone(), -1_i64)]);
    let mut wanted = BTreeSet::new();
    let mut existing = BTreeMap::new();
    let mut outcomes = BTreeMap::new();
    for row in rows {
        let position: i64 = row.get("position");
        let base: String = row.get("base_sha");
        if row.get::<&str, _>("owner_status") != "pending"
            || !reachable.get(&base).is_some_and(|parent| *parent < position) {
            continue;
        }
        let candidate = Candidate {
            id: row.get("id"), sha: row.get("sha"), run: row.get("release_run_id"), error: row.get("error"),
        };
        if !row.get::<bool, _>("failed") && candidate.error.is_none()
            && let Some(sha) = &candidate.sha {
            reachable.entry(sha.clone()).or_insert(position);
        }
        outcomes.insert(candidate.id.clone(), (row.get::<bool, _>("passed"), row.get::<bool, _>("failed")));
        wanted.insert(candidate.id.clone());
        existing.insert((row.get::<String, _>("request_id"), base), candidate);
    }
    retire(d, repository, target, &wanted).await?;

    // Cancellation marks runs terminal before executors necessarily stop. Keep
    // the slot until host work, VM leases and cleanup handoffs are gone as well.
    // One slot is a candidate's validation set, not a VM; ordinary executor and
    // host capacity limits continue to bound its individual workflow jobs.
    let mut occupied: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate c
        JOIN ci_submission_queue q ON q.id=c.request_id
        WHERE q.repository=$1 AND q.target_ref=$2 AND (
            (NOT c.obsolete AND c.error IS NULL AND c.release_run_id IS NULL)
            OR EXISTS(SELECT 1 FROM ci_submission_validation v JOIN ci_run r ON r.id=v.validation_run_id
                WHERE v.release_run_id=c.release_run_id AND r.status NOT IN ('success','failure','cancelled','skipped'))
            OR EXISTS(SELECT 1 FROM ci_job j WHERE
                (j.run_id=c.release_run_id OR j.run_id IN
                    (SELECT validation_run_id FROM ci_submission_validation WHERE release_run_id=c.release_run_id))
                AND (EXISTS(SELECT 1 FROM ci_host_work w WHERE w.job_id=j.id)
                    OR EXISTS(SELECT 1 FROM ci_vm_cleanup w WHERE w.job_id=j.id)
                    OR EXISTS(SELECT 1 FROM ci_vm_pool w WHERE w.claimed_by_job=j.id)
                    OR EXISTS(SELECT 1 FROM ci_native_job w WHERE w.job_id=j.id AND w.state='leased'))))")
        .bind(repository).bind(target).fetch_one(d.store.pool()).await?;
    let budget = i64::from(d.config.speculation_budget);
    let window = &pending[..pending.len().min(d.config.speculation_lookahead as usize)];

    // Freeze evidence before ranking. Like Uber's evidence scorer, only the
    // all-predecessors-succeed path prices that predecessor's outcome. These
    // conservative heuristic estimates rank work; they never authorize landing.
    let mut probabilities = vec![0.9_f64; window.len()];
    let mut prefix = Some(head.clone());
    for (index, row) in window.iter().enumerate() {
        let candidate = prefix.as_ref().and_then(|base|
            existing.get(&(row.get::<String, _>("id"), base.clone())));
        if let Some(candidate) = candidate {
            let (passed, failed) = outcomes[&candidate.id];
            probabilities[index] = if failed || candidate.error.is_some() { 0.2 } else if passed { 0.99 } else { 0.9 };
        }
        prefix = candidate.and_then(|candidate| candidate.sha.clone());
    }

    // Lazy best-first traversal: each prefix offers the next change with and
    // without this predecessor. No eager 2^N combinations, and no incorrect A+C
    // shortcut where the likely candidate should be A+B+C. Positive f64 bit
    // ordering is numeric ordering; ties favor earlier requests deterministically.
    let mut frontier = Lookahead::new(probabilities, head.clone());
    let mut prepared = 0_i64;
    while let Some((index, base, score)) = frontier.next() {
        let row = &window[index];
        let id: &str = row.get("id");
        let key = (id.to_string(), base.clone());
        let root = match existing.get(&key) {
            Some(candidate) if candidate.run.is_some() || candidate.error.is_some() => candidate.clone(),
            reserved => {
                // A crash between reservation and admission already charged a
                // slot. Resume it even when the budget has since filled.
                if prepared >= budget { break; }
                if reserved.is_none() && occupied >= budget {
                    // A lower-ranked reservation may own the entire budget.
                    // Walk past unfunded nodes so it can resume, rather than
                    // waiting for a validation that has not been admitted yet.
                    frontier.expand(index, base, score, None);
                    continue;
                }
                let req: SubmitRequest = serde_json::from_value(row.get("request"))?;
                let candidate = prepare(d, id, &req, &base, &token).await?;
                prepared += 1;
                if reserved.is_none() && candidate.error.is_none() { occupied += 1; }
                if reserved.is_some() && candidate.error.is_some() { occupied -= 1; }
                existing.insert(key, candidate.clone());
                candidate
            }
        };
        if index == 0 {
            if let Some(error) = root.error.as_deref() {
                finish(d, id, RunStatus::Failure, Some(error)).await?;
                return Ok(());
            }
            if let Some(run) = &root.run {
                // Only the front request's actual-base result may reject it.
                // A failed A+B prediction never rejects B while A is pending.
                if let Some(run_row) = d.store.get_run(&run).await? {
                    if matches!(run_row.status.as_str(), "failure" | "cancelled") {
                        finish(
                            d,
                            id,
                            RunStatus::Failure,
                            Some(
                                run_row
                                    .error
                                    .as_deref()
                                    .unwrap_or("candidate validation or publication failed"),
                            ),
                        )
                        .await?;
                        return Ok(());
                    }
                }
                d.advance_run(&run).await?;
            }
        }
        let success = if root.error.is_none() && !outcomes.get(&root.id).is_some_and(|(_, failed)| *failed) {
            root.sha
        } else { None };
        frontier.expand(index, base, score, success);
    }
    Ok(())
}

/// Rank assumption paths lazily. Execution decides whether a successful child
/// actually exists; failed or unfunded candidates offer only the failure path.
struct Lookahead {
    probabilities: Vec<f64>,
    heap: BinaryHeap<(u64, Reverse<usize>, String)>,
}

impl Lookahead {
    fn new(probabilities: Vec<f64>, base: String) -> Self {
        let heap = if probabilities.is_empty() { BinaryHeap::new() }
            else { BinaryHeap::from([(1.0_f64.to_bits(), Reverse(0), base)]) };
        Self { probabilities, heap }
    }

    fn next(&mut self) -> Option<(usize, String, f64)> {
        self.heap.pop().map(|(score, Reverse(index), base)| (index, base, f64::from_bits(score)))
    }

    fn expand(&mut self, index: usize, base: String, score: f64, success: Option<String>) {
        if index + 1 == self.probabilities.len() { return; }
        let probability = self.probabilities[index];
        self.heap.push(((score * (1.0 - probability)).to_bits(), Reverse(index + 1), base));
        if let Some(sha) = success {
            self.heap.push(((score * probability).to_bits(), Reverse(index + 1), sha));
        }
    }
}

async fn retire(
    d: &Dispatcher,
    repository: &str,
    target: &str,
    wanted: &BTreeSet<String>,
) -> Result<()> {
    let obsolete = sqlx::query("UPDATE ci_submission_candidate c SET obsolete=true,retired_at=COALESCE(retired_at,now())
        FROM ci_submission_queue q WHERE q.id=c.request_id AND q.repository=$1 AND q.target_ref=$2
        AND NOT(c.id=ANY($3))
        AND NOT EXISTS(SELECT 1 FROM ci_release r WHERE r.run_id=c.release_run_id AND r.status IN ('prepared','published','unknown'))
        RETURNING c.release_run_id")
        .bind(repository).bind(target).bind(wanted.iter().collect::<Vec<_>>())
        .fetch_all(d.store.pool()).await?;
    for row in obsolete {
        if let Some(run) = row.get::<Option<String>, _>("release_run_id") {
            for validation in crate::submission::validations(&d.store, &run)
                .await
                .map_err(anyhow::Error::msg)?
            {
                d.store.cancel_run(&validation).await?;
            }
            d.store.cancel_run(&run).await?;
        }
    }
    Ok(())
}

async fn merge_token(d: &Dispatcher, policy: &Policy, workflow: &str) -> Result<String> {
    let secrets = d.secrets.resolve_for(policy.namespace.as_deref().unwrap_or(""), workflow, "default").await?;
    let wf = crate::workflow::Workflow::parse(&policy.workflow_path, &policy.workflow)?;
    let plan = Plan::build(&wf)?;
    let expression = plan.jobs.iter().flat_map(|j| &j.steps)
        .find(|s| s.uses.as_deref() == Some("ci/merge-release"))
        .and_then(|s| s.with.get("token"))
        .ok_or_else(|| anyhow::anyhow!("queue needs merge credential"))?;
    let mut context = crate::expr::Context::new();
    context.set("secrets", serde_json::to_value(&secrets.secrets)?);
    let token = context.substitute(expression);
    ensure!(!token.is_empty() && !token.contains("${{"), "queue merge credential is unavailable");
    Ok(token)
}

/// Serialize generic retries with ref retirement. Publication retries have their
/// own lane guard and receipts; cleanup never removes refs with those receipts.
pub(crate) async fn retry_ref_guard(store: &Store, run: &crate::store::Run)
    -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = store.pool().begin().await?;
    let rows = sqlx::query("SELECT c.ref_cleanup_started_at IS NOT NULL AS deleted FROM ci_submission_candidate c
        JOIN ci_submission_queue q ON q.id=c.request_id
        WHERE q.repository=$1 AND c.sha=$2 ORDER BY c.id FOR SHARE OF c")
        .bind(&run.repo_url).bind(&run.sha).fetch_all(&mut *tx).await?;
    ensure!(rows.is_empty() || rows.iter().any(|r| !r.get::<bool,_>("deleted")),
        "this obsolete candidate's seven-day retention expired; submit the source branch again");
    Ok(tx)
}

async fn cleanup_refs(d: &Dispatcher) -> Result<()> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT c.id FROM ci_submission_candidate c
        JOIN ci_submission_queue q ON q.id=c.request_id JOIN ci_run r ON r.id=q.id
        WHERE c.obsolete AND c.sha IS NOT NULL AND c.ref_deleted_at IS NULL
        AND c.retired_at < now()-interval '7 days' AND q.status<>'pending'
        AND r.finished_at < now()-interval '7 days' ORDER BY c.ref_checked_at NULLS FIRST,c.id LIMIT 32")
        .fetch_all(d.store.pool()).await?;
    for id in ids {
        if let Err(error) = cleanup_ref(d, &id).await {
            tracing::warn!(%id, %error, "obsolete candidate ref retained");
        }
        sqlx::query("UPDATE ci_submission_candidate SET ref_checked_at=now() WHERE id=$1")
            .bind(&id).execute(d.store.pool()).await?;
    }
    Ok(())
}

async fn cleanup_ref(d: &Dispatcher, id: &str) -> Result<()> {
    let mut tx = d.store.pool().begin().await?;
    let row = sqlx::query("SELECT c.sha,c.release_run_id,q.id AS owner,q.repository,q.target_ref,q.policy,r.workflow_id
        FROM ci_submission_candidate c JOIN ci_submission_queue q ON q.id=c.request_id
        JOIN ci_run r ON r.id=q.id WHERE c.id=$1 AND c.obsolete AND c.sha IS NOT NULL
        AND c.ref_deleted_at IS NULL AND c.retired_at < now()-interval '7 days'
        AND q.status<>'pending' AND r.finished_at < now()-interval '7 days'
        FOR UPDATE OF c SKIP LOCKED")
        .bind(id).fetch_optional(&mut *tx).await?;
    let Some(row) = row else { return Ok(()) };
    let repository: &str = row.get("repository");
    let sha: &str = row.get("sha");
    // Don't wait for a scheduler holding its lane lock and waiting for this row.
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,18))")
        .bind(format!("{repository}:{}", row.get::<&str,_>("target_ref")))
        .fetch_one(&mut *tx).await?;
    if !locked { return Ok(()) }
    let needed: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_submission_queue
        WHERE repository=$1 AND status='pending') OR EXISTS(SELECT 1 FROM ci_run r
        WHERE r.repo_url=$1 AND r.sha=$2 AND (r.status NOT IN ('success','failure','cancelled','skipped')
            OR r.finished_at IS NULL OR r.finished_at > now()-interval '7 days'
            OR EXISTS(SELECT 1 FROM ci_release p WHERE p.run_id=r.id)
            OR EXISTS(SELECT 1 FROM ci_job j WHERE j.run_id=r.id
                AND j.status NOT IN ('success','failure','cancelled','skipped'))))")
        .bind(repository).bind(sha).fetch_one(&mut *tx).await?;
    if needed { return Ok(()) }
    let runs: Vec<String> = sqlx::query_scalar("SELECT id FROM ci_run WHERE repo_url=$1 AND sha=$2")
        .bind(repository).bind(sha).fetch_all(&mut *tx).await?;
    for run in runs {
        if d.store.has_unresolved_execution(&run).await? { return Ok(()) }
    }
    let policy = crate::release_policy::select(d.config.release_policies.as_deref(), repository)?
        .ok_or_else(|| anyhow::anyhow!("cleanup requires the original repository policy"))?;
    ensure!(row.get::<Value,_>("policy") == serde_json::to_value(&policy)?, "cleanup policy changed");
    registration(d, row.get("owner"), policy.namespace.as_deref().unwrap_or("")).await?;
    let token = merge_token(d, &policy, row.get("workflow_id")).await?;
    // Persist the retry fence before the external side effect. If the process
    // dies after deletion, the next sweep can reconcile the missing ref safely.
    sqlx::query("UPDATE ci_submission_candidate SET ref_cleanup_started_at=COALESCE(ref_cleanup_started_at,now()) WHERE id=$1")
        .bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::release_git::delete_candidate_ref(repository, id, sha, &token).await.map_err(anyhow::Error::msg)?;
    sqlx::query("UPDATE ci_submission_candidate SET ref_deleted_at=now() WHERE id=$1")
        .bind(id).execute(d.store.pool()).await?;
    Ok(())
}

#[derive(Clone)]
struct Candidate {
    id: String,
    sha: Option<String>,
    run: Option<String>,
    error: Option<String>,
}

async fn registration(d: &Dispatcher, owner: &str, namespace: &str) -> Result<Option<crate::store::Repo>> {
    let run = d.store.get_run(owner).await?.ok_or_else(|| anyhow::anyhow!("queue owner is missing"))?;
    ensure!(run.namespace == namespace, "queue namespace changed");
    let repo = match &run.repo_id {
        Some(id) => Some(d.store.get_repo(id).await?.ok_or_else(|| anyhow::anyhow!("queue registration was deleted"))?),
        None => d.store.repo_by_url(&run.repo_url).await?,
    };
    ensure!(repo.as_ref().map(|r| r.namespace.as_str()).unwrap_or("") == namespace
        && repo.as_ref().is_none_or(|r| r.enabled && crate::repos::same_repo(&r.url, &run.repo_url)),
        "queue repository disabled or scope changed");
    ensure!(namespace.is_empty() || d.tenants.is_installed(namespace), "queue namespace no longer has CI installed");
    Ok(repo)
}

async fn prepare(
    d: &Dispatcher,
    owner: &str,
    original: &SubmitRequest,
    base: &str,
    token: &str,
) -> Result<Candidate> {
    let fresh = crate::vm::new_id();
    sqlx::query("INSERT INTO ci_submission_candidate(id,request_id,base_sha) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(&fresh).bind(owner).bind(base).execute(d.store.pool()).await?;
    let row = sqlx::query(
        "SELECT id,sha,release_run_id,error FROM ci_submission_candidate
        WHERE request_id=$1 AND base_sha=$2 AND NOT obsolete",
    )
    .bind(owner)
    .bind(base)
    .fetch_one(d.store.pool())
    .await?;
    let id: String = row.get("id");
    let mut candidate = Candidate {
        id: id.clone(),
        sha: row.get("sha"),
        run: row.get("release_run_id"),
        error: row.get("error"),
    };
    if candidate.run.is_some() || candidate.error.is_some() {
        return Ok(candidate);
    }
    let descriptor = d.store.source_descriptor(owner).await?;
    let reference = format!("refs/heads/ci-candidates/{id}");
    let source = match crate::release_git::speculative_source(
        &original.repository.url,
        &descriptor,
        original
            .repository
            .release_base_sha
            .as_deref()
            .unwrap_or(""),
        base,
        &reference,
        token,
        d.config.max_source_bytes,
    )
    .await
    {
        Ok(source) => source,
        Err(error) if error.starts_with("candidate integration failed") => {
            sqlx::query("UPDATE ci_submission_candidate SET error=$2 WHERE id=$1")
                .bind(&id)
                .bind(&error)
                .execute(d.store.pool())
                .await?;
            candidate.error = Some(error);
            return Ok(candidate);
        }
        Err(error) => return Err(anyhow::Error::msg(error)),
    };
    candidate.sha = Some(source.base_revision.clone());
    sqlx::query(
        "UPDATE ci_submission_candidate SET sha=$2 WHERE id=$1 AND (sha IS NULL OR sha=$2)",
    )
    .bind(&id)
    .bind(&source.base_revision)
    .execute(d.store.pool())
    .await?;
    let mut req = original.clone();
    req.after = source.base_revision.clone();
    req.before = base.into();
    req.repository.release_base_sha = Some(base.into());
    // Keep the user's branch for workflow trigger filters. The immutable
    // candidate ref exists only to make this exact SHA fetchable by workers.
    req.source = crate::trigger::SourceArchive {
        format: "git-patch".into(),
        content_base64: base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&source)?),
        bytes: None,
    };
    let run = d.store.get_run(owner).await?.ok_or_else(|| anyhow::anyhow!("queue owner is missing"))?;
    let repo = registration(d, owner, &run.namespace).await?;
    // A speculative candidate can be admitted by a new controller after restart.
    // Restore the queue owner's trace without changing the serialized request.
    use opentelemetry::trace::FutureExt as _;
    let parent = crate::telemetry::run_context(&d.store, owner).await;
    let accepted = match d.submit_candidate(&req, repo.as_ref(), &id).with_context(parent).await {
        Ok(accepted) => accepted,
        Err(crate::dispatch::DispatchError::BadPlan(error)) => {
            sqlx::query("UPDATE ci_submission_candidate SET error=$2 WHERE id=$1")
                .bind(&id).bind(&error).execute(d.store.pool()).await?;
            candidate.error = Some(error);
            return Ok(candidate);
        }
        Err(error) => return Err(error.into()),
    };
    candidate.run = accepted.submission;
    ensure!(
        candidate.run.is_some(),
        "speculation did not create a full validation and release submission"
    );
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lookahead_matches_exhaustive_paths_with_ties_and_failed_assumptions() {
        // Compare lazy ranking with all predecessor outcome combinations, as
        // upstream SubmitQueue's best-first tests do. The candidate's own
        // probability must not influence its score.
        for probabilities in [vec![], vec![0.9], vec![0.5; 6], vec![0.2, 0.99, 0.9, 0.5, 0.2, 0.99, 0.9, 0.5]] {
            for failed in [None, Some(0), Some(2)] {
                let mut expected = Vec::new();
                for index in 0..probabilities.len() {
                    for mask in 0..(1_usize << index) {
                        if failed.is_some_and(|f| f < index && mask & (1 << f) != 0) { continue; }
                        let mut base = String::new();
                        let mut score = 1.0_f64;
                        for (predecessor, p) in probabilities[..index].iter().enumerate() {
                            if mask & (1 << predecessor) != 0 {
                                base.push(char::from(b'a' + predecessor as u8));
                                score *= p;
                            } else { score *= 1.0 - p; }
                        }
                        expected.push((index, base, score));
                    }
                }
                expected.sort_by(|a,b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)).then(b.1.cmp(&a.1)));
                let mut frontier = Lookahead::new(probabilities.clone(), String::new());
                let mut actual = Vec::new();
                while let Some((index, base, score)) = frontier.next() {
                    let success = (failed != Some(index)).then(|| format!("{base}{}", char::from(b'a' + index as u8)));
                    actual.push((index, base.clone(), score));
                    frontier.expand(index, base, score, success);
                }
                assert_eq!(actual, expected, "probabilities={probabilities:?}, failed={failed:?}");
            }
        }
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL and CI_TEST_NATS_URL; run alone"]
    async fn admission_reconciliation_preserves_predictions_and_rebuilds_on_trunk_movement() {
        exercise_queue("", false).await;
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL and CI_TEST_NATS_URL; run alone"]
    async fn namespace_queue_preserves_registration_secrets_and_publication_isolation() {
        exercise_queue("heyo-ci", false).await;
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL and CI_TEST_NATS_URL; run alone"]
    async fn deeper_predictions_respect_budget_and_wait_for_cancelled_execution() {
        exercise_queue("heyo-ci", true).await;
    }

    async fn exercise_queue(namespace: &str, deep: bool) {
        let root = tempfile::tempdir().unwrap();
        let repository = root.path().join("repository");
        std::fs::create_dir(&repository).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&repository)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Fixture"]);
        git(&["config", "user.email", "fixture@example.invalid"]);
        std::fs::create_dir_all(repository.join(".ci/workflows")).unwrap();
        std::fs::write(
            repository.join(".ci/workflows/build.yml"),
            "on: submit\njobs:\n  build:\n    steps: [{run: 'echo fixture'}]\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        let base = git(&["rev-parse", "HEAD"]);
        let branches: &[&str] = if deep { &["a", "b", "c", "d"] } else { &["a", "b"] };
        for &branch in branches {
            git(&["checkout", "-b", branch, &base]);
            std::fs::write(repository.join(branch), branch).unwrap();
            git(&["add", "."]);
            git(&["commit", "-m", branch]);
        }
        git(&["checkout", "main"]);
        let repository = repository.to_str().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secret_url = format!("http://{}", listener.local_addr().unwrap());
        let tenant = !namespace.is_empty();
        let mock = tokio::spawn(async move {
            let app = axum::Router::new()
                .route(
                    "/v1/secrets",
                    axum::routing::get(move || async move {
                        assert!(!tenant, "namespace queue must never read fleet credentials");
                        axum::Json(
                            json!({"secrets":[{"path":"ci/fixture/default/GIT_TOKEN","tags":[]}]}),
                        )
                    }),
                )
                .route(
                    "/v1/secrets/read",
                    axum::routing::post(|| async {
                        axum::Json(json!({"valueBase64":"Zml4dHVyZQ=="}))
                    }),
                )
                .route(
                    "/api/plugins/ci/machine/secrets/resolve",
                    axum::routing::post(|axum::Json(body): axum::Json<Value>| async move {
                        assert_eq!(body["namespace"], "heyo-ci");
                        assert_eq!(body["environment"], "default");
                        axum::Json(json!({"secrets":{"GIT_TOKEN":"namespace-fixture"}}))
                    }),
                );
            axum::serve(listener, app).await.unwrap();
        });
        let db = std::env::var("CI_TEST_DATABASE_URL").unwrap();
        let admin = sqlx::PgPool::connect(&db).await.unwrap();
        let schema = format!("queue_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .unwrap();
        let mut url = reqwest::Url::parse(&db).unwrap();
        url.query_pairs_mut()
            .append_pair("options", &format!("-c search_path={schema}"));
        unsafe {
            std::env::set_var("CI_TEST_DATABASE_URL", url.as_str());
            std::env::set_var("CI_HEYOSECRET_URL", &secret_url);
            std::env::set_var("CI_HEYOSECRET_TOKEN", "fixture");
            std::env::set_var("CI_APP_LB_URL", &secret_url);
            std::env::set_var("CI_PLUGIN_API_TOKEN", "fixture");
            std::env::set_var("CI_TENANT_ONLY", if tenant { "true" } else { "false" });
            std::env::set_var("CI_RELEASE_SERVICE_ENVIRONMENTS_ENABLED", "true");
            std::env::set_var("CI_RELEASE_POLICIES", json!({repository:{"namespace": if tenant {Some(namespace)} else {None}, "workflow_path":".ci/workflows/release.yml",
                "workflow":"on: release\njobs:\n  merge:\n    steps:\n      - uses: ci/merge-release\n        with:\n          manifests: '[]'\n          token: '${{ secrets.MISSING_TOKEN || secrets.GIT_TOKEN }}'\n",
                "submission_mode":"publish_candidates"}}).to_string());
            std::env::set_var("CI_RELEASE_BUILDS", json!({repository:{"workflow_id":"fixture","git_ref":"refs/heads/main",
                "components":{"fixture":{"workflow":".ci/workflows/build.yml","job":"build","artifact":"fixture"}}}}).to_string());
        }
        let mut d = Arc::try_unwrap(crate::dispatch::tests::test_dispatcher(&root.path().join("work")).await).ok().unwrap();
        let repo = if tenant {
            d.tenants = Arc::new(crate::tenants::Tenants::fixed(crate::tenants::TenantSet {
                enabled: true, installed_in: vec![namespace.into(), "other".into()],
                tenant_network: Some("local".into()), ..Default::default()
            }, true));
            // The same URL in the fleet must not supply a tenant's candidate registration.
            d.store.register_repo(repository, "fleet", None, None, None).await.unwrap();
            Some(d.store.register_repo_in(namespace, repository, "fixture", None, None, None).await.unwrap())
        } else { None };
        let mut owners = Vec::new();
        let mut requests = Vec::new();
        for &branch in branches {
            let source = crate::release_git::build_source(
                repository,
                &format!("refs/heads/{branch}"),
                None,
                &[".ci/workflows/build.yml".into()],
                "",
                10000,
            )
            .await
            .unwrap();
            let req: SubmitRequest = serde_json::from_value(json!({
                "repository":{"name":"fixture","url":repository,"defaultBranch":"main","releaseBaseSha":base},
                "ref":format!("refs/heads/{branch}"),"after":source.base_revision,"queue":false,
                "source":{"format":"git-patch","contentBase64":base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&source).unwrap())}
            })).unwrap();
            if tenant {
                let other = d.store.register_repo_in("other", repository, "other", None, None, None).await.unwrap();
                let mut explicit = req.clone();
                explicit.queue = true;
                assert!(d.submit(&explicit, None, Some(&other)).await.is_err(), "another namespace cannot inherit this queue policy");
            }
            let first = d.submit(&req, None, repo.as_ref()).await.unwrap();
            let again = d.submit(&req, None, repo.as_ref()).await.unwrap();
            assert_eq!(first.submission, again.submission);
            owners.push(first.submission.unwrap());
            requests.push(req);
        }
        if let Some(repo) = &repo {
            d.store.set_repo_enabled(&repo.id, false).await.unwrap();
            reconcile(&d).await.unwrap();
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate").fetch_one(d.store.pool()).await.unwrap();
            assert_eq!(count, 0, "disabled registrations must stop before candidate creation");
            d.store.set_repo_enabled(&repo.id, true).await.unwrap();
        }
        if deep {
            exercise_budget(&mut d, &owners, &base, &git).await;
        } else {
        reconcile(&d).await.unwrap();
        let predictions = sqlx::query("SELECT id,request_id,base_sha,release_run_id FROM ci_submission_candidate WHERE NOT obsolete ORDER BY id")
            .fetch_all(d.store.pool()).await.unwrap();
        assert_eq!(predictions.len(), 3);
        reconcile(&d).await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ci_submission_candidate")
                .fetch_one(d.store.pool())
                .await
                .unwrap(),
            3
        );
        // Rejecting A must preserve B-alone and retire only its conditional run.
        finish(
            &d,
            &owners[0],
            RunStatus::Failure,
            Some("fixture validation failure"),
        )
        .await
        .unwrap();
        reconcile(&d).await.unwrap();
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT base_sha FROM ci_submission_candidate WHERE NOT obsolete")
                .fetch_all(d.store.pool())
                .await
                .unwrap();
        assert_eq!(remaining, [base.clone()]);
        let old_run: String = sqlx::query_scalar(
            "SELECT release_run_id FROM ci_submission_candidate WHERE NOT obsolete",
        )
        .fetch_one(d.store.pool())
        .await
        .unwrap();
        std::fs::write(std::path::Path::new(repository).join("new-trunk"), "new").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "trunk advanced while B validates"]);
        let moved = git(&["rev-parse", "HEAD"]);
        reconcile(&d).await.unwrap();
        let actual: String =
            sqlx::query_scalar("SELECT base_sha FROM ci_submission_candidate WHERE NOT obsolete")
                .fetch_one(d.store.pool())
                .await
                .unwrap();
        assert_eq!(actual, moved);
        assert_eq!(
            d.store.get_run(&old_run).await.unwrap().unwrap().status,
            "cancelled"
        );
        assert_eq!(
            crate::release_git::tip(repository, "refs/heads/main", "")
                .await
                .unwrap(),
            moved
        );
        d.store.cancel_run(&owners[1]).await.unwrap();
        let original_config = d.config.clone();
        let mut no_policy = crate::config::Config::from_env().unwrap();
        no_policy.release_policies = None;
        d.config = Arc::new(no_policy);
        reconcile(&d).await.unwrap();
        reconcile(&d).await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM ci_submission_candidate WHERE NOT obsolete"
            )
            .fetch_one(d.store.pool())
            .await
            .unwrap(),
            0
        );
        assert_eq!(d.store.get_run(&owners[1]).await.unwrap().unwrap().status, "cancelled");
        d.config = original_config;
        let retired: String = sqlx::query_scalar("SELECT id FROM ci_submission_candidate WHERE release_run_id=$1")
            .bind(&old_run).fetch_one(d.store.pool()).await.unwrap();
        let reference = format!("refs/heads/ci-candidates/{retired}");
        cleanup_refs(&d).await.unwrap();
        assert!(!git(&["ls-remote", repository, &reference]).is_empty(), "recent refs must survive cleanup");
        sqlx::query("UPDATE ci_submission_candidate SET retired_at=now()-interval '8 days' WHERE obsolete")
            .execute(d.store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_run SET finished_at=now()-interval '8 days'")
            .execute(d.store.pool()).await.unwrap();
        let validation = crate::submission::validations(&d.store, &old_run).await.unwrap()[0].clone();
        sqlx::query("UPDATE ci_run SET status='running' WHERE id=$1")
            .bind(&validation).execute(d.store.pool()).await.unwrap();
        cleanup_ref(&d, &retired).await.unwrap();
        assert!(!git(&["ls-remote", repository, &reference]).is_empty(), "active execution keeps its source");
        sqlx::query("UPDATE ci_run SET status='cancelled' WHERE id=$1")
            .bind(&validation).execute(d.store.pool()).await.unwrap();
        let validation_run = d.store.get_run(&validation).await.unwrap().unwrap();
        let retry = retry_ref_guard(&d.store, &validation_run).await.unwrap();
        cleanup_ref(&d, &retired).await.unwrap();
        assert!(!git(&["ls-remote", repository, &reference]).is_empty(), "retry admission fences cleanup");
        retry.rollback().await.unwrap();
        cleanup_ref(&d, &retired).await.unwrap();
        cleanup_ref(&d, &retired).await.unwrap();
        assert!(git(&["ls-remote", repository, &reference]).is_empty());
        assert!(retry_ref_guard(&d.store, &validation_run).await.is_err());
        assert_eq!(git(&["rev-parse", "main"]), moved);
        // Both passing changes must publish the prevalidated A+B prediction,
        // without rebuilding B or publishing its B-alone prediction.
        owners.clear();
        for req in &requests {
            owners.push(d.submit(req, None, repo.as_ref()).await.unwrap().submission.unwrap());
        }
        reconcile(&d).await.unwrap();
        let a = sqlx::query("SELECT sha,release_run_id FROM ci_submission_candidate WHERE request_id=$1 AND NOT obsolete")
            .bind(&owners[0]).fetch_one(d.store.pool()).await.unwrap();
        let a_sha: String = a.get("sha");
        let a_run: String = a.get("release_run_id");
        let ab = sqlx::query("SELECT sha,release_run_id FROM ci_submission_candidate WHERE request_id=$1 AND base_sha=$2 AND NOT obsolete")
            .bind(&owners[1]).bind(&a_sha).fetch_one(d.store.pool()).await.unwrap();
        let ab_sha: String = ab.get("sha");
        let ab_run: String = ab.get("release_run_id");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate")
            .fetch_one(d.store.pool())
            .await
            .unwrap();
        // The fixture supplies worker completion, but publication uses the real
        // release path, database locks, and Git transport against this repo.
        git(&["checkout", "--detach"]);
        for run in [&a_run, &ab_run] {
            for validation in crate::submission::validations(&d.store, run).await.unwrap() {
                for job in d.store.jobs_of(&validation).await.unwrap() {
                    let plan: crate::plan::JobPlan =
                        serde_json::from_value(job.plan.clone()).unwrap();
                    for (index, _) in plan.steps.iter().enumerate() {
                        let step = crate::store::step_id(&job.id, index);
                        d.store
                            .create_step(&step, &job.id, index as i32, "fixture", None)
                            .await
                            .unwrap();
                        d.store
                            .finish_step(&step, crate::store::StepStatus::Success, Some(0), None)
                            .await
                            .unwrap();
                    }
                    d.store
                        .set_job_status(&job.id, crate::store::JobStatus::Success, None)
                        .await
                        .unwrap();
                }
                sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
                    .bind(validation)
                    .execute(d.store.pool())
                    .await
                    .unwrap();
            }
        }
        assert_eq!(
            crate::submission::gate(&d.store, &ab_run).await.unwrap(),
            Gate::Waiting
        );
        for (owner, run, expected_sha) in
            [(&owners[0], &a_run, &a_sha), (&owners[1], &ab_run, &ab_sha)]
        {
            assert_eq!(
                crate::submission::gate(&d.store, run).await.unwrap(),
                Gate::Ready
            );
            let jobs = d.store.jobs_of(run).await.unwrap();
            let job = &jobs[0];
            d.store
                .start_job(&job.id, "fixture", "fixture", "fixture", 1)
                .await
                .unwrap();
            let msg = crate::bus::JobMessage {
                run_id: run.clone(),
                job_id: job.id.clone(),
                job_key: job.job_key.clone(),
            };
            let plan = serde_json::from_value(job.plan.clone()).unwrap();
            let release = tokio::time::timeout(
                Duration::from_secs(30),
                crate::release::merge(&d.store, &msg, &plan, &[], &Default::default(), "fixture"),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&release.release_sha, expected_sha);
            assert_eq!(&git(&["rev-parse", "main"]), expected_sha);
            // Simulate losing the receipt after the exact Git push. A changed
            // lane tip must permit replay only with matching persisted intent.
            for status in ["prepared", "unknown"] {
                sqlx::query("UPDATE ci_release SET status=$2 WHERE run_id=$1")
                    .bind(run).bind(status).execute(d.store.pool()).await.unwrap();
                reconcile(&d).await.unwrap();
                assert_eq!(gate(&d.store, run).await.unwrap(), Gate::Ready);
                sqlx::query("UPDATE ci_release SET candidate_sha=$2 WHERE run_id=$1")
                    .bind(run).bind("0".repeat(40)).execute(d.store.pool()).await.unwrap();
                assert_eq!(gate(&d.store, run).await.unwrap(), Gate::Waiting);
                sqlx::query("UPDATE ci_release SET candidate_sha=$2 WHERE run_id=$1")
                    .bind(run).bind(expected_sha).execute(d.store.pool()).await.unwrap();
                sqlx::query("UPDATE ci_job SET status='failure' WHERE id=$1")
                    .bind(&job.id).execute(d.store.pool()).await.unwrap();
                sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
                    .bind(run).execute(d.store.pool()).await.unwrap();
                assert!(recover_publication(&d, run).await.unwrap());
                assert_eq!(d.store.get_run(run).await.unwrap().unwrap().status, "queued");
                let replay = crate::release::merge(&d.store, &msg, &plan, &[], &Default::default(), "fixture").await.unwrap();
                assert_eq!(replay, release);
                assert_eq!(&git(&["rev-parse", "main"]), expected_sha);
            }
            sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
                .bind(run)
                .execute(d.store.pool())
                .await
                .unwrap();
            if owner == &owners[0] {
                let step = crate::store::step_id(&job.id, 0);
                d.store.create_step(&step, &job.id, 0, "merge", Some("ci/merge-release")).await.unwrap();
                d.store.finish_step(&step, crate::store::StepStatus::Success, Some(0), None).await.unwrap();
                d.store.set_job_status(&job.id, crate::store::JobStatus::Success, None).await.unwrap();
                let mut latest = run.clone();
                for _ in 0..2 {
                    sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
                        .bind(&latest).execute(d.store.pool()).await.unwrap();
                    latest = d.rerun(&latest, true, None).await.unwrap().submission.unwrap();
                }
                assert_ne!(&latest, run);
                assert_eq!(d.store.get_run(run).await.unwrap().unwrap().status, "failure");
                assert_eq!(d.store.get_run(&latest).await.unwrap().unwrap().status, "success");
            }
            reconcile(&d).await.unwrap();
            assert_eq!(
                d.store.get_run(owner).await.unwrap().unwrap().status,
                "success"
            );
            reconcile(&d).await.unwrap();
        }
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ci_submission_candidate")
                .fetch_one(d.store.pool())
                .await
                .unwrap(),
            count
        );
        assert_eq!(git(&["show", "main:a"]), "a");
        assert_eq!(git(&["show", "main:b"]), "b");
        assert_eq!(git(&["show", "main:new-trunk"]), "new");
        if let Some(repo) = &repo {
            let wrong_scope: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_run WHERE namespace<>$1 OR repo_id IS DISTINCT FROM $2")
                .bind(namespace).bind(&repo.id).fetch_one(d.store.pool()).await.unwrap();
            assert_eq!(wrong_scope, 0, "parents, validations and publications must retain the tenant registration");
            d.submit(&requests[0], None, Some(repo)).await.unwrap();
            d.store.delete_repo(&repo.id).await.unwrap();
            d.store.register_repo_in(namespace, repository, "replacement", None, None, None).await.unwrap();
            reconcile(&d).await.unwrap();
            let after: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate").fetch_one(d.store.pool()).await.unwrap();
            assert_eq!(after, count, "deleted registration must not fall back to the fleet or a replacement registration");
        } else {
            let invalid = d.submit(&requests[0], None, None).await.unwrap().submission.unwrap();
            git(&["checkout", "main"]);
            std::fs::write(std::path::Path::new(repository).join(".ci/workflows/build.yml"), "jobs: [invalid").unwrap();
            git(&["add", "."]);
            git(&["commit", "-m", "invalid workflow on moved target"]);
            reconcile(&d).await.unwrap();
            assert_eq!(d.store.get_run(&invalid).await.unwrap().unwrap().status, "failure");
            let failed: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate WHERE request_id=$1 AND error IS NOT NULL")
                .bind(&invalid).fetch_one(d.store.pool()).await.unwrap();
            assert_eq!(failed, 1, "deterministic planning failure must settle its reservation");
        }
        let published_tip = git(&["rev-parse", "main"]);
        // Model artifact failure after the Git receipt was saved, then cancel
        // the owner after recovery admission but before normal advancement.
        sqlx::query("UPDATE ci_submission_queue SET status='pending' WHERE id=$1")
            .bind(&owners[1]).execute(d.store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_run SET status='queued' WHERE id=$1")
            .bind(&owners[1]).execute(d.store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
            .bind(&ab_run).execute(d.store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_job SET status='failure' WHERE run_id=$1")
            .bind(&ab_run).execute(d.store.pool()).await.unwrap();
        assert!(recover_publication(&d, &ab_run).await.unwrap());
        assert!(d.store.cancel_run(&owners[1]).await.unwrap().is_some());
        assert!(matches!(gate(&d.store, &ab_run).await.unwrap(), Gate::Rejected(_)));
        assert!(publication_guard(&d.store, &ab_run).await.is_err());
        assert_eq!(d.advance_run(&ab_run).await.unwrap(), crate::store::RunStatus::Failure);
        assert!(d.store.jobs_of(&ab_run).await.unwrap().iter().all(|job|
            job.status == "failure" && job.error.as_deref().unwrap_or("").contains("cancelled")));
        assert_eq!(git(&["rev-parse", "main"]), published_tip);
        if repo.is_none() { exercise_unpublished_recovery(&d, &requests[0], &git).await; }
        }
        let d = Arc::new(d);
        if deep {
            use tower::ServiceExt;
            let owner = &owners[2];
            let progress = progress(&d.store, owner).await.unwrap().unwrap();
            assert!(progress["candidates"].as_array().unwrap().len() > 0);
            let release = progress["candidates"][0]["run_id"].as_str().unwrap();
            let validation = crate::submission::validations(&d.store, release).await.unwrap()[0].clone();
            sqlx::query("UPDATE ci_run SET status='running' WHERE id=$1")
                .bind(&validation).execute(d.store.pool()).await.unwrap();
            let (_, token) = d.store.create_repo_token(&repo.as_ref().unwrap().id, "progress", None).await.unwrap();
            let app = crate::web::router(d.config.clone(), d.runners.clone(), d.store.clone(), d.clone());
            let response = app.clone().oneshot(axum::http::Request::builder().uri(format!("/api/runs/{owner}"))
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let view: Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 1<<20).await.unwrap()).unwrap();
            assert_eq!(view["run"]["id"], *owner);
            assert_eq!(view["run"]["status"], "running");
            assert_eq!(view["run"]["finished"], false);
            assert!(view["validations"].as_array().unwrap().iter().any(|v| v["id"] == validation));
            assert!(view["jobs"].as_array().unwrap().iter().any(|j| j["run_id"] == validation));
            assert!(view["queue"]["waiting_reason"].is_string());
            assert_eq!(d.store.get_run(owner).await.unwrap().unwrap().status, "queued");
            let response = app.oneshot(axum::http::Request::builder().uri(format!("/api/runs/{}", owners[0]))
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty()).unwrap()).await.unwrap();
            let finished: Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 1<<20).await.unwrap()).unwrap();
            assert_eq!(finished["run"]["status"], "failure");
            assert_eq!(finished["run"]["finished"], true);
            assert!(finished["queue"]["waiting_reason"].is_null());
            // Block one lane inside preparation, not at the nonblocking lane
            // lock. Another target must observe its trunk before this is freed.
            git(&["branch", "parallel", "main"]);
            sqlx::query("UPDATE ci_submission_queue SET target_ref='refs/heads/parallel' WHERE id=$1")
                .bind(&owners[3]).execute(d.store.pool()).await.unwrap();
            let mut blocked = d.store.pool().begin().await.unwrap();
            sqlx::query("SELECT id FROM ci_submission_candidate WHERE request_id=$1 FOR UPDATE")
                .bind(owner).fetch_all(&mut *blocked).await.unwrap();
            let observed = async {
                let result = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let tip: Option<String> = sqlx::query_scalar("SELECT sha FROM ci_submission_lane WHERE repository=$1 AND target_ref='refs/heads/parallel'")
                            .bind(repository).fetch_optional(d.store.pool()).await.unwrap();
                        if tip.as_deref() == Some(base.as_str()) { break; }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }).await;
                blocked.rollback().await.unwrap();
                result
            };
            let (reconciled, observed) = tokio::join!(reconcile(&d), observed);
            reconciled.unwrap();
            assert!(observed.is_ok(), "a stalled lane blocked an independent target");
        }
        mock.abort();
        d.store.pool().close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&admin)
            .await
            .unwrap();
    }

    /// The merge fails before recording anything, as when its lane stays busy:
    /// the queue rejects the submission, and a retry repeats only the merge.
    async fn exercise_unpublished_recovery(d: &Dispatcher, like: &SubmitRequest, git: &impl Fn(&[&str]) -> String) {
        // What came before leaves an uncertain publication, which pauses the lane.
        sqlx::query("UPDATE ci_submission_queue SET status='cancelled' WHERE status='pending'")
            .execute(d.store.pool()).await.unwrap();
        let repository = like.repository.url.as_str();
        let workflow = ".ci/workflows/build.yml";
        git(&["checkout", "main"]);
        let valid = git(&["show", &format!("main~1:{workflow}")]);
        std::fs::write(std::path::Path::new(repository).join(workflow), valid + "\n").unwrap();
        git(&["commit", "-am", "repair the workflow"]);
        let trunk = git(&["rev-parse", "main"]);
        git(&["checkout", "-b", "late"]);
        std::fs::write(std::path::Path::new(repository).join("late"), "late").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "late"]);
        git(&["checkout", "--detach", "main"]);
        let source = crate::release_git::build_source(repository, "refs/heads/late", None, &[workflow.into()], "", 10000).await.unwrap();
        let mut request = like.clone();
        request.r#ref = "refs/heads/late".into();
        request.after = source.base_revision.clone();
        request.repository.release_base_sha = Some(trunk.clone());
        request.source.bytes = None;
        request.source.content_base64 = base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&source).unwrap());
        let owner = d.submit(&request, None, None).await.unwrap().submission.unwrap();
        reconcile(d).await.unwrap();
        let candidate = sqlx::query("SELECT sha,release_run_id FROM ci_submission_candidate WHERE request_id=$1 AND NOT obsolete")
            .bind(&owner).fetch_one(d.store.pool()).await.unwrap();
        let (sha, run): (String, String) = (candidate.get("sha"), candidate.get("release_run_id"));
        let validations = crate::submission::validations(&d.store, &run).await.unwrap();
        let validated = async |status: &str| {
            sqlx::query("UPDATE ci_run SET status=$2 WHERE id=ANY($1)")
                .bind(&validations).bind(status).execute(d.store.pool()).await.unwrap();
        };
        for validation in &validations {
            for job in d.store.jobs_of(validation).await.unwrap() {
                let plan: crate::plan::JobPlan = serde_json::from_value(job.plan.clone()).unwrap();
                for (index, _) in plan.steps.iter().enumerate() {
                    let step = crate::store::step_id(&job.id, index);
                    d.store.create_step(&step, &job.id, index as i32, "fixture", None).await.unwrap();
                    d.store.finish_step(&step, crate::store::StepStatus::Success, Some(0), None).await.unwrap();
                }
                d.store.set_job_status(&job.id, crate::store::JobStatus::Success, None).await.unwrap();
            }
        }
        let status = async |id: &str| d.store.get_run(id).await.unwrap().unwrap().status;
        let fail_merge = async || {
            for table in ["UPDATE ci_job SET status='failure' WHERE run_id=$1", "UPDATE ci_run SET status='failure' WHERE id=$1"] {
                sqlx::query(table).bind(&run).execute(d.store.pool()).await.unwrap();
            }
            reconcile(d).await.unwrap();
            assert_eq!(status(&owner).await, "failure");
        };
        let refused = async |why: &str| {
            let error = d.rerun(&owner, true, None).await.err().expect("must be refused").to_string();
            assert!(error.contains(why), "{error}");
            assert_eq!(status(&owner).await, "failure");
        };
        fail_merge().await;

        validated("failure").await;
        refused("did not pass validation").await;
        validated("success").await;
        // Its validations say nothing about a target that moved since.
        git(&["checkout", "main"]);
        git(&["commit", "--allow-empty", "-m", "moved"]);
        refused("moved after this submission was validated").await;
        git(&["reset", "--hard", &trunk]);
        git(&["checkout", "--detach"]);
        // Nor may an older head overtake a newer one of the same branch.
        let mut newer = request.clone();
        newer.before = trunk.clone();
        let newer = d.submit(&newer, None, None).await.unwrap().submission.unwrap();
        assert_ne!(newer, owner);
        refused("newer submission").await;
        sqlx::query("DELETE FROM ci_submission_queue WHERE id=$1").bind(&newer).execute(d.store.pool()).await.unwrap();

        // By either id: the submission's, which people see, or the merge run's.
        let count = async || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ci_run").fetch_one(d.store.pool()).await.unwrap();
        let runs = count().await;
        for id in [&run, &owner] {
            let retried = d.rerun(id, true, None).await.unwrap();
            assert_eq!(retried.run_ids, [run.clone()]);
            assert_eq!(status(&owner).await, "queued");
            reconcile(d).await.unwrap();
            assert_eq!(gate(&d.store, &run).await.unwrap(), Gate::Ready);
            if id == &run { fail_merge().await; }
        }
        assert_eq!(count().await, runs, "nothing is validated or built again");
        let job = d.store.jobs_of(&run).await.unwrap().remove(0);
        d.store.start_job(&job.id, "fixture", "fixture", "fixture", 1).await.unwrap();
        let msg = crate::bus::JobMessage { run_id: run.clone(), job_id: job.id.clone(), job_key: job.job_key.clone() };
        let plan = serde_json::from_value(job.plan.clone()).unwrap();
        crate::release::merge(&d.store, &msg, &plan, &[], &Default::default(), "fixture").await.unwrap();
        assert_eq!(git(&["rev-parse", "main"]), sha);
    }

    async fn exercise_budget(d: &mut Dispatcher, owners: &[String], base: &str, git: &impl Fn(&[&str]) -> String) {
        let configured = |budget| {
            let mut config = crate::config::Config::from_env().unwrap();
            config.speculation_budget = budget;
            Arc::new(config)
        };
        assert_eq!(d.config.speculation_budget, 4);
        assert_eq!(d.config.speculation_lookahead, 8);
        reconcile(d).await.unwrap();
        let predictions = sqlx::query("SELECT c.sha,c.base_sha,c.release_run_id FROM ci_submission_candidate c
            JOIN ci_submission_queue q ON q.id=c.request_id WHERE NOT c.obsolete ORDER BY q.position")
            .fetch_all(d.store.pool()).await.unwrap();
        assert_eq!(predictions.len(), 4, "four slots must produce A, A+B, A+B+C and A+B+C+D");
        let mut prefix = base.to_string();
        for (index, candidate) in predictions.iter().enumerate() {
            assert_eq!(candidate.get::<String, _>("base_sha"), prefix);
            prefix = candidate.get("sha");
            let files = git(&["ls-tree", "--name-only", &prefix]);
            for (position, name) in ["a", "b", "c", "d"].iter().enumerate() {
                assert_eq!(files.lines().any(|file| file == *name), position <= index, "wrong integrated tree at {index}: {files}");
            }
        }
        let original_ids: Vec<String> = predictions.iter().map(|row| row.get("release_run_id")).collect();
        // Reconciliation reconstructs its state from SQL, including after a
        // budget reduction. Valid work is sticky and must not be replaced.
        d.config = configured(1);
        reconcile(d).await.unwrap();
        let retained: Vec<String> = sqlx::query_scalar("SELECT release_run_id FROM ci_submission_candidate WHERE NOT obsolete ORDER BY release_run_id")
            .fetch_all(d.store.pool()).await.unwrap();
        assert_eq!(retained.iter().collect::<BTreeSet<_>>(), original_ids.iter().collect());
        d.config = configured(4);
        // Completing the deepest validation frees one slot. The next-ranked
        // alternative is B alone, not another build of the completed candidate.
        sqlx::query("UPDATE ci_run SET status='success' WHERE id IN
            (SELECT validation_run_id FROM ci_submission_validation WHERE release_run_id=$1)")
            .bind(&original_ids[3]).execute(d.store.pool()).await.unwrap();
        reconcile(d).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate")
            .fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(count, 5);
        let b_alone: String = sqlx::query_scalar("SELECT sha FROM ci_submission_candidate WHERE request_id=$1 AND base_sha=$2 AND NOT obsolete")
            .bind(&owners[1]).bind(base).fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(git(&["ls-tree", "--name-only", &b_alone]), ".ci\nb");

        // Failure of A+B invalidates only descendants of that exact prediction.
        // B-alone stays funded; the next likely path is A+C, then A+C+D.
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id IN
            (SELECT validation_run_id FROM ci_submission_validation WHERE release_run_id=$1)")
            .bind(&original_ids[1]).execute(d.store.pool()).await.unwrap();
        reconcile(d).await.unwrap();
        let a_sha: String = predictions[0].get("sha");
        let ac: String = sqlx::query_scalar("SELECT sha FROM ci_submission_candidate WHERE request_id=$1 AND base_sha=$2 AND NOT obsolete")
            .bind(&owners[2]).bind(&a_sha).fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(git(&["ls-tree", "--name-only", &ac]), ".ci\na\nc");
        let acd: String = sqlx::query_scalar("SELECT sha FROM ci_submission_candidate WHERE request_id=$1 AND base_sha=$2 AND NOT obsolete")
            .bind(&owners[3]).bind(&ac).fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(git(&["ls-tree", "--name-only", &acd]), ".ci\na\nc\nd");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate")
            .fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(count, 7);
        let b_survives: bool = sqlx::query_scalar("SELECT NOT obsolete FROM ci_submission_candidate WHERE sha=$1")
            .bind(&b_alone).fetch_one(d.store.pool()).await.unwrap();
        assert!(b_survives, "a failure on another base must not discard B-alone");

        // A cancelled run with live executor ownership still consumes a slot.
        let held_job: String = sqlx::query_scalar("SELECT j.id FROM ci_job j JOIN ci_submission_validation v
            ON j.run_id=v.validation_run_id WHERE v.release_run_id=$1 LIMIT 1")
            .bind(&original_ids[0]).fetch_one(d.store.pool()).await.unwrap();
        sqlx::query("INSERT INTO ci_host_work(job_id,runner_hd_id,attempt) VALUES($1,'fixture-host',1)")
            .bind(&held_job).execute(d.store.pool()).await.unwrap();
        // Simulate a crash after retirement was persisted but before cancelling
        // the executions. Reconciliation must repeat that unfinished handoff.
        sqlx::query("UPDATE ci_submission_candidate SET obsolete=true WHERE release_run_id=$1")
            .bind(&original_ids[0]).execute(d.store.pool()).await.unwrap();
        finish(d, &owners[0], RunStatus::Failure, Some("fixture failure")).await.unwrap();
        d.store.cancel_run(&owners[1]).await.unwrap();
        d.config = configured(1);
        reconcile(d).await.unwrap();
        reconcile(d).await.unwrap();
        let active: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate WHERE NOT obsolete")
            .fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(active, 0, "invalid prefixes must retire, including a passed prediction");
        let count_while_stopping: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate")
            .fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(count_while_stopping, count, "terminal status alone must not free execution capacity");
        sqlx::query("DELETE FROM ci_host_work WHERE job_id=$1").bind(&held_job).execute(d.store.pool()).await.unwrap();
        // The only reserved slot may belong to a lower-ranked failure path.
        // Missing C must not prevent D-alone from recovering its reservation.
        let lower_reserved = crate::vm::new_id();
        sqlx::query("INSERT INTO ci_submission_candidate(id,request_id,base_sha) VALUES($1,$2,$3)")
            .bind(&lower_reserved).bind(&owners[3]).bind(base).execute(d.store.pool()).await.unwrap();
        reconcile(d).await.unwrap();
        let d_alone: String = sqlx::query_scalar("SELECT sha FROM ci_submission_candidate WHERE id=$1")
            .bind(&lower_reserved).fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(git(&["ls-tree", "--name-only", &d_alone]), ".ci\nd");
        let active: i64 = sqlx::query_scalar("SELECT count(*) FROM ci_submission_candidate WHERE NOT obsolete")
            .fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(active, 1, "recovering a reservation must not allocate another slot");
        sqlx::query("UPDATE ci_submission_candidate SET obsolete=true WHERE id=$1")
            .bind(&lower_reserved).execute(d.store.pool()).await.unwrap();
        // A durable reservation left by a controller crash owns the only slot.
        // Recovery must fill it, rather than wait forever for a second slot.
        let reserved = crate::vm::new_id();
        sqlx::query("INSERT INTO ci_submission_candidate(id,request_id,base_sha) VALUES($1,$2,$3)")
            .bind(&reserved).bind(&owners[2]).bind(base).execute(d.store.pool()).await.unwrap();
        reconcile(d).await.unwrap();
        let c_alone: String = sqlx::query_scalar("SELECT sha FROM ci_submission_candidate WHERE NOT obsolete")
            .fetch_one(d.store.pool()).await.unwrap();
        let recovered: String = sqlx::query_scalar("SELECT id FROM ci_submission_candidate WHERE NOT obsolete")
            .fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(recovered, reserved);
        assert_eq!(git(&["ls-tree", "--name-only", &c_alone]), ".ci\nc");
        d.config = configured(2);
        reconcile(d).await.unwrap();
        let cd: String = sqlx::query_scalar("SELECT sha FROM ci_submission_candidate WHERE request_id=$1 AND base_sha=$2 AND NOT obsolete")
            .bind(&owners[3]).bind(&c_alone).fetch_one(d.store.pool()).await.unwrap();
        assert_eq!(git(&["ls-tree", "--name-only", &cd]), ".ci\nc\nd");
        assert_eq!(git(&["rev-parse", "main"]), base, "predictions must not publish before validation");
    }
}
