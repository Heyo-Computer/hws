//! Two-change lookahead. Workers validate immutable combinations; only the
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
use serde_json::Value;
use sqlx::Row;
use std::{collections::BTreeSet, sync::Arc, time::Duration};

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
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 18))")
        .bind(format!("{}:{target}", run.repo_url))
        .execute(&mut *tx)
        .await?;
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
        warnings: vec!["queued for two-change speculation; source branch is unchanged; only an exact validated candidate can land".into()] })
}

pub(crate) async fn gate(store: &Store, run: &str) -> Result<Gate> {
    let row = sqlx::query("SELECT c.obsolete,c.base_sha,q.status,r.status AS parent_status,
        EXISTS(SELECT 1 FROM ci_release WHERE run_id=$1 AND status='published') AS published,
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
    if row.get::<bool, _>("published") {
        return Ok(Gate::Ready);
    }
    if row.get::<bool, _>("obsolete")
        || row.get::<&str, _>("status") != "pending"
        || row.get::<&str, _>("parent_status") == "cancelled"
    {
        return Ok(Gate::Rejected(
            "speculative candidate was invalidated or cancelled".into(),
        ));
    }
    Ok(
        if row.get::<bool, _>("first")
            && row.get::<Option<String>, _>("tip").as_deref()
                == Some(row.get::<&str, _>("base_sha"))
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
    let row = sqlx::query(
        "SELECT q.id,q.repository,q.target_ref FROM ci_submission_candidate c
        JOIN ci_submission_queue q ON q.id=c.request_id WHERE c.release_run_id=$1",
    )
    .bind(run)
    .fetch_optional(store.pool())
    .await?;
    let Some(row) = row else { return Ok(None) };
    let mut tx = store.pool().begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 18))")
        .bind(format!(
            "{}:{}",
            row.get::<&str, _>("repository"),
            row.get::<&str, _>("target_ref")
        ))
        .execute(&mut *tx)
        .await?;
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

pub(crate) fn spawn(d: Arc<Dispatcher>) {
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
        AND r.status IN ('queued','running'))",
    )
    .fetch_all(d.store.pool())
    .await?;
    for lane in lanes {
        let repository: String = lane.get("repository");
        let target: String = lane.get("target_ref");
        // Serialize preparation and reconciliation, not the builds. A dropped
        // connection releases the lock; persisted candidates survive restart.
        let mut tx = d.store.pool().begin().await?;
        let locked: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 18))")
                .bind(format!("{repository}:{target}"))
                .fetch_one(&mut *tx)
                .await?;
        if !locked {
            continue;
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
        }
        tx.commit().await?;
    }
    Ok(())
}

async fn reconcile_lane(d: &Dispatcher, repository: &str, target: &str) -> Result<()> {
    let policy =
        crate::release_policy::select(d.config.release_policies.as_deref(), repository)?
            .ok_or_else(|| anyhow::anyhow!("queue repository no longer has a release policy"))?;
    ensure!(
        policy.submission_mode == crate::release_policy::SubmissionMode::SpeculativeCandidates,
        "speculative policy disabled; pending queue remains paused"
    );
    let pending = sqlx::query(
        "SELECT q.*,r.status AS parent_status,r.workflow_id FROM ci_submission_queue q
        JOIN ci_run r ON r.id=q.id WHERE q.repository=$1 AND q.target_ref=$2 AND q.status='pending'
        ORDER BY q.position LIMIT 2",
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
    let secrets = d
        .secrets
        .resolve_for(
            policy.namespace.as_deref().unwrap_or(""),
            first.get("workflow_id"),
            "default",
        )
        .await?;
    let wf = crate::workflow::Workflow::parse(&policy.workflow_path, &policy.workflow)?;
    let plan = Plan::build(&wf)?;
    let expression = plan
        .jobs
        .iter()
        .flat_map(|j| &j.steps)
        .find(|s| s.uses.as_deref() == Some("ci/merge-release"))
        .and_then(|s| s.with.get("token"))
        .ok_or_else(|| anyhow::anyhow!("queue needs merge credential"))?;
    let mut context = crate::expr::Context::new();
    context.set("secrets", serde_json::to_value(&secrets.secrets)?);
    let token = context.substitute(expression);
    ensure!(
        !token.is_empty() && !token.contains("${{"),
        "queue merge credential is unavailable"
    );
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
    let mut wanted = BTreeSet::new();
    let mut first_sha = None;
    for (index, row) in pending.iter().enumerate() {
        let id: &str = row.get("id");
        let succeeded: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM ci_submission_candidate c
            JOIN ci_run r ON r.id=c.release_run_id JOIN ci_release rel ON rel.run_id=r.id
            WHERE c.request_id=$1 AND r.status='success' AND rel.status='published')",
        )
        .bind(id)
        .fetch_one(d.store.pool())
        .await?;
        if succeeded {
            finish(d, id, RunStatus::Success, None).await?;
            return Ok(());
        }
        // A publication in flight or with an uncertain outcome must be
        // resolved before constructing another candidate for this request.
        let publishing: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM ci_submission_candidate c
            JOIN ci_release r ON r.run_id=c.release_run_id WHERE c.request_id=$1)",
        )
        .bind(id)
        .fetch_one(d.store.pool())
        .await?;
        if publishing {
            let failed: Option<String> = sqlx::query_scalar("SELECT COALESCE(r.error,'publication needs operator recovery')
                FROM ci_submission_candidate c JOIN ci_run r ON r.id=c.release_run_id
                JOIN ci_release p ON p.run_id=r.id WHERE c.request_id=$1 AND r.status IN ('failure','cancelled') LIMIT 1")
                .bind(id).fetch_optional(d.store.pool()).await?;
            if let Some(error) = failed {
                anyhow::bail!("{error}; request {id} retains its exact publication candidate");
            }
            return Ok(());
        }
        if row.get::<&str, _>("parent_status") == "cancelled" {
            finish(d, id, RunStatus::Cancelled, Some("submission cancelled")).await?;
            return Ok(());
        }
        let req: SubmitRequest = serde_json::from_value(row.get("request"))?;
        let root = prepare(d, id, &req, &head, &token).await?;
        wanted.insert(root.id.clone());
        if index == 0 {
            if let Some(error) = root.error.as_deref() {
                finish(d, id, RunStatus::Failure, Some(error)).await?;
                return Ok(());
            }
            first_sha = root.sha;
            if let Some(run) = root.run {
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
        } else if let Some(base) = &first_sha {
            let combined = prepare(d, id, &req, base, &token).await?;
            wanted.insert(combined.id);
        }
    }
    retire(d, repository, target, &wanted).await
}

async fn retire(
    d: &Dispatcher,
    repository: &str,
    target: &str,
    wanted: &BTreeSet<String>,
) -> Result<()> {
    let obsolete = sqlx::query("UPDATE ci_submission_candidate c SET obsolete=true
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
    let accepted = d.submit_candidate(&req, repo.as_ref(), &id).await?;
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

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL and CI_TEST_NATS_URL; run alone"]
    async fn admission_reconciliation_preserves_predictions_and_rebuilds_on_trunk_movement() {
        exercise_queue("").await;
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL and CI_TEST_NATS_URL; run alone"]
    async fn namespace_queue_preserves_registration_secrets_and_publication_isolation() {
        exercise_queue("heyo-ci").await;
    }

    async fn exercise_queue(namespace: &str) {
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
        for branch in ["a", "b"] {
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
                "submission_mode":"speculative_candidates"}}).to_string());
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
        for branch in ["a", "b"] {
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
                "ref":format!("refs/heads/{branch}"),"after":source.base_revision,"queue":true,
                "source":{"format":"git-patch-queued","contentBase64":base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&source).unwrap())}
            })).unwrap();
            if tenant {
                let other = d.store.register_repo_in("other", repository, "other", None, None, None).await.unwrap();
                assert!(d.submit(&req, None, Some(&other)).await.is_err(), "another namespace cannot inherit this queue policy");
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
            sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
                .bind(run)
                .execute(d.store.pool())
                .await
                .unwrap();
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
        }
        mock.abort();
        d.store.pool().close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&admin)
            .await
            .unwrap();
    }
}
