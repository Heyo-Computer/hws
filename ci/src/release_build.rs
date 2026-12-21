//! Service-scoped build admission. Existing CI jobs do the work; this module
//! freezes their membership and publishes a retained bundle after they succeed.
use crate::{
    dispatch::Dispatcher, plan::Plan, release_catalog::Selection, store::Store,
    trigger::GitPatchSource,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Existing workflow/secrets scope, not a new credential namespace.
    pub workflow_id: String,
    pub git_ref: String,
    pub components: BTreeMap<String, Selection>,
    pub network: Option<String>,
    /// Minutes after midnight UTC. None means manual builds only.
    pub daily_utc_minute: Option<u16>,
    /// Frozen at admission, never trusted from operator configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_identity: Option<String>,
    /// Separate build credentials for explicitly authorized branch testing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_builds: Option<BranchBuilds>,
    /// Admission-owned provenance, retained even after the branch merges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<Branch>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BranchBuilds {
    pub workflow_id: String,
    pub environments: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Branch {
    pub git_ref: String,
    pub environment: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub repository: String,
    pub name: String,
    /// Full SHA on the selected branch. None freezes its tip at admission.
    pub revision: Option<String>,
    /// May be omitted only for a repository configured with one service.
    pub service: Option<String>,
    /// Explicit opt-in to a staging-only branch candidate; never a publication.
    pub branch: Option<Branch>,
    /// Reuse a successful run from an operator-configured receipt source.
    pub import: Option<crate::release_import::Request>,
}

fn select(policy: &Policy, service: Option<&str>) -> Result<Policy> {
    let service = match service {
        Some(service) => service,
        None if policy.components.len() == 1 => policy.components.keys().next().unwrap(),
        None => anyhow::bail!("service is required for a multi-service repository"),
    };
    let selection = policy
        .components
        .get(service)
        .ok_or_else(|| anyhow::anyhow!("service has no release build policy"))?;
    let mut selected = policy.clone();
    selected.components = BTreeMap::from([(service.to_string(), selection.clone())]);
    selected.input_identity = None;
    Ok(selected)
}

fn select_branch(policy: &mut Policy, branch: Option<&Branch>) -> Result<()> {
    let Some(branch) = branch else { return Ok(()); };
    let allowed = policy.branch_builds.as_ref()
        .ok_or_else(|| anyhow::anyhow!("branch builds are not configured for this repository"))?;
    ensure!(allowed.environments.contains(&branch.environment),
        "branch destination is not authorized by the build policy");
    ensure!(branch.git_ref.starts_with("refs/heads/"), "branch builds require a full branch ref");
    policy.workflow_id = allowed.workflow_id.clone();
    policy.git_ref = branch.git_ref.clone();
    policy.branch = Some(branch.clone());
    Ok(())
}

fn check_service(value: &Value, policy: &Policy) -> Result<()> {
    let mut saved: Policy = serde_json::from_value(value["policy"].clone())?;
    ensure!(
        saved.components.keys().eq(policy.components.keys()),
        "release build name already identifies another service"
    );
    let mut requested = policy.clone();
    saved.input_identity = None;
    requested.input_identity = None;
    ensure!(
        serde_json::to_value(saved)? == serde_json::to_value(requested)?,
        "release build name already identifies another selected policy"
    );
    Ok(())
}

fn service_daily_name(service: &str, day: &str) -> String {
    // The maximum service name plus a date exceeds the admission limit.
    // Hashing the full name also avoids truncation collisions.
    let digest = hex::encode(Sha256::digest(service.as_bytes()));
    format!("{day}-{digest}")
}

pub fn policies(raw: Option<&str>) -> Result<BTreeMap<String, Policy>> {
    let policies: BTreeMap<String, Policy> = match raw {
        Some(raw) => serde_yaml::from_str(raw)?,
        None => return Ok(BTreeMap::new()),
    };
    let mut seen = Vec::new();
    for (repository, policy) in &policies {
        ensure!(
            policy.input_identity.is_none() && policy.branch.is_none(),
            "input_identity and branch are admission-owned evidence"
        );
        if let Some(branch) = &policy.branch_builds {
            ensure!(valid_name(&branch.workflow_id)
                && !policies.values().any(|p| p.workflow_id == branch.workflow_id),
                "branch builds require a separate workflow credential scope");
            ensure!(!branch.environments.is_empty() && branch.environments.iter().all(|e| valid_name(e)),
                "branch builds require explicit destination environments");
        }
        ensure!(
            !seen
                .iter()
                .any(|other: &&str| crate::repos::same_repo(other, repository)),
            "duplicate release build repository"
        );
        seen.push(repository.as_str());
        ensure!(
            !policy.workflow_id.trim().is_empty() && policy.git_ref.starts_with("refs/heads/"),
            "release builds require a workflow scope and full branch ref"
        );
        ensure!(
            policy.daily_utc_minute.is_none_or(|minute| minute < 1440),
            "daily_utc_minute must be 0..1439"
        );
        ensure!(
            !policy.components.is_empty() && policy.components.len() <= 256,
            "select 1..256 release components"
        );
        for (component, selection) in &policy.components {
            ensure!(
                valid_name(component)
                    && !selection.workflow.trim().is_empty()
                    && !selection.job.trim().is_empty()
                    && !selection.artifact.trim().is_empty(),
                "each component needs a name, workflow, producer job and artifact"
            );
            ensure!(
                selection.hub.as_ref().is_none_or(|hub|
                    crate::artifacts::valid_release_repository(&hub.repository)),
                "component {component}: hub.repository must be owner/name in the store's tag alphabet"
            );
        }
    }
    Ok(policies)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Build every selected workflow, regardless of submit path filters. Keep job
/// and step conditions: changed() sees unknown/all, while genuine test failures
/// and optional matrix cells retain their normal semantics.
fn plans(policy: &Policy, source: &GitPatchSource) -> Result<Vec<Plan>> {
    let paths: BTreeSet<_> = policy.components.values().map(|s| &s.workflow).collect();
    let mut result = Vec::new();
    for path in paths {
        let text = source
            .workflows
            .get(path)
            .ok_or_else(|| anyhow::anyhow!("missing build workflow {path}"))?;
        let workflow = crate::workflow::Workflow::parse(path, text)?;
        ensure!(
            !workflow.on.iter().any(|on| on == "release"),
            "release publication workflows cannot build a bundle"
        );
        let mut plan = Plan::build(&workflow)?;
        for job in &mut plan.jobs {
            if policy.branch.is_some() {
                let network = policy.network.as_deref().filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("branch builds require an operator-selected build network"))?;
                ensure!(job.native_labels.is_empty() && !job.target.local && job.target.vm.is_none(),
                    "branch builds require fresh managed VMs, not local, native or existing-VM targets");
                ensure!(job.target.network.as_deref().is_none_or(|n| n == network),
                    "branch workflow placement is outside the configured build network");
                job.target.network = Some(network.to_owned());
                job.vm.reuse = false;
                job.controller_artifact_upload = true;
            }
            ensure!(
                !job.continue_on_error,
                "release build jobs must not tolerate failure"
            );
            for step in &mut job.steps {
                ensure!(
                    !step.continue_on_error,
                    "release build steps must not tolerate failure"
                );
                // These are build-only builtins. Arbitrary shell is still trusted
                // repository code, just as it is in ordinary validation jobs.
                ensure!(
                    matches!(step.uses.as_deref(), None | Some("ci/upload-artifact")),
                    "release build workflow contains a non-build action"
                );
                if step.uses.as_deref() == Some("ci/upload-artifact") {
                    // A build is not a deployment or a publication of 'latest'.
                    step.with.remove("alias");
                    // Preserve explicit public downloads: host self-update
                    // consumes digest URLs without artifact-store credentials.
                }
            }
        }
        for selection in policy.components.values().filter(|s| &s.workflow == path) {
            ensure!(
                plan.jobs.iter().any(|j| j.key == selection.job),
                "component producer {} is not an exact expanded job in {path}",
                selection.job
            );
        }
        result.push(plan);
    }
    Ok(result)
}

pub async fn list(store: &Store) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT to_jsonb(b) || jsonb_build_object('runs',
        (SELECT coalesce(jsonb_object_agg(workflow_path,run_id),'{}') FROM ci_release_build_run WHERE build_id=b.id))
        FROM ci_release_build b ORDER BY created_at DESC,id DESC LIMIT 100")
        .fetch_all(store.pool()).await?)
}

async fn existing(
    store: &Store,
    repository: &str,
    name: &str,
    revision: Option<&str>,
) -> Result<Option<Value>> {
    let value: Option<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(b) FROM ci_release_build b WHERE repository=$1 AND name=$2",
    )
    .bind(repository)
    .bind(name)
    .fetch_optional(store.pool())
    .await?;
    if let Some(value) = &value {
        ensure!(
            revision.is_none_or(|sha| value["revision"]
                .as_str()
                .is_some_and(|saved| saved.eq_ignore_ascii_case(sha))),
            "release build name already identifies another revision"
        );
    }
    Ok(value)
}

async fn reusable(store: &Store, repository: &str, policy: &Policy) -> Result<Option<Value>> {
    if policy.input_identity.is_none() {
        return Ok(None);
    }
    Ok(sqlx::query_scalar(
        "SELECT to_jsonb(b) FROM ci_release_build b JOIN ci_release_bundle c ON c.build_id=b.id
         WHERE b.repository=$1 AND b.status='ready' AND b.policy=$2
         AND c.manifest->>'retained'='true' ORDER BY b.created_at DESC LIMIT 1",
    )
    .bind(repository)
    .bind(serde_json::to_value(policy)?)
    .fetch_optional(store.pool())
    .await?)
}

pub async fn admit(d: &Dispatcher, request: Request, actor: &str) -> Result<Value> {
    let _admission = d
        .executor
        .admission_permit()
        .await
        .map_err(anyhow::Error::msg)?;
    ensure!(valid_name(&request.name), "invalid release build name");
    ensure!(
        d.artifacts.kind() == "artifacts",
        "release builds require the artifacts sink with retained GC roots"
    );
    let configured = policies(d.config.release_builds.as_deref())?;
    let (repository, policy) = configured
        .iter()
        .find(|(repo, _)| crate::repos::same_repo(repo, &request.repository))
        .ok_or_else(|| anyhow::anyhow!("repository has no operator release build policy"))?;
    let mut policy = select(policy, request.service.as_deref())?;
    select_branch(&mut policy, request.branch.as_ref())?;
    if let Some(branch) = &policy.branch {
        let environments = crate::release_environment::policies(d.config.release_environments.as_deref())?;
        let environment = environments.get(&branch.environment)
            .ok_or_else(|| anyhow::anyhow!("unknown branch testing environment"))?;
        let (_, environment) = crate::release_environment::select(
            environment, policy.components.keys().next().map(String::as_str))?;
        ensure!(environment.allow_branch_builds,
            "environment does not accept branch testing");
        ensure!(crate::repos::same_repo(repository, &environment.repository),
            "release repository does not own the branch testing environment");
    }
    if let Some(import) = &request.import {
        ensure!(policy.branch.is_some(), "manual import requires an explicit branch testing destination");
        return crate::release_import::admit(d, repository, &request.name,
            request.revision.as_deref(), import, &policy).await;
    }
    if let Some(value) = existing(
        &d.store,
        repository,
        &request.name,
        request.revision.as_deref(),
    )
    .await?
    {
        check_service(&value, &policy)?;
        return Ok(value);
    }
    let resolved = d
        .secrets
        .resolve(&crate::secrets::Secrets::prefix(
            &policy.workflow_id,
            "default",
        ))
        .await?;
    let token = resolved
        .secrets
        .get("CI_GIT_AUTH_TOKEN")
        .or_else(|| resolved.secrets.get("GITHUB_TOKEN"))
        .map(String::as_str)
        .unwrap_or("");
    let paths = policy
        .components
        .values()
        .map(|s| s.workflow.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let (source, identity, commit_message) = crate::release_git::build_source_scoped(
        repository,
        &policy.git_ref,
        request.revision.as_deref(),
        &paths,
        token,
        d.config.max_source_bytes,
    )
    .await
    .map_err(anyhow::Error::msg)?;
    policy.input_identity = Some(identity);
    // Only retained catalog candidates with exactly the frozen selected policy
    // and verified input identity can be reused. Old builds lack this evidence.
    // Branch tests must identify the requested commit, even when scoped inputs
    // happen to match another commit. Never reuse a merged candidate here.
    let reused = if policy.branch.is_none() {
        reusable(&d.store, repository, &policy).await?
    } else { None };
    if let Some(mut value) = reused {
        value["reused"] = json!(true);
        value["requested_revision"] = json!(source.base_revision);
        value["requested_name"] = json!(request.name);
        return Ok(value);
    }
    let mut plans = plans(&policy, &source)?;
    for plan in &mut plans {
        d.assign_network(plan, policy.network.as_deref(), &mut Vec::new())?;
    }
    let value = persist(
        &d.store,
        repository,
        &request.name,
        &policy,
        &source,
        &plans,
        actor,
        &commit_message,
    )
    .await?;
    // Scheduling is deliberately after commit. Existing stalled-run recovery
    // replays this if the instance stops or queue publication fails here.
    let runs: Vec<String> =
        sqlx::query_scalar("SELECT run_id FROM ci_release_build_run WHERE build_id=$1")
            .bind(value["id"].as_str())
            .fetch_all(d.store.pool())
            .await?;
    for run in runs {
        if let Err(error) = d.advance_run(&run).await {
            tracing::warn!(%run, %error, "release build scheduling deferred");
        }
    }
    Ok(value)
}

async fn persist(
    store: &Store,
    repository: &str,
    name: &str,
    policy: &Policy,
    source: &GitPatchSource,
    plans: &[Plan],
    actor: &str,
    commit_message: &str,
) -> Result<Value> {
    let mut tx = store.pool().begin().await?;
    let id = uuid::Uuid::new_v4().to_string();
    let inserted = sqlx::query(
        "INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,commit_message)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(repository,name) DO NOTHING",
    )
    .bind(&id)
    .bind(repository)
    .bind(name)
    .bind(&source.base_revision)
    .bind(&policy.git_ref)
    .bind(serde_json::to_value(policy)?)
    .bind(actor)
    .bind(commit_message)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    let saved: Value = sqlx::query_scalar(
        "SELECT to_jsonb(b) FROM ci_release_build b WHERE repository=$1 AND name=$2",
    )
    .bind(repository)
    .bind(name)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        saved["revision"].as_str() == Some(&source.base_revision),
        "release build name already identifies another revision"
    );
    check_service(&saved, policy)?;
    if inserted {
        let bytes = serde_json::to_vec(source)?;
        for plan in plans {
            let run = crate::vm::new_id();
            let request = crate::store::RunRequest {
                workflow_id: policy.workflow_id.clone(),
                repo_url: repository.into(),
                git_ref: policy.git_ref.clone(),
                sha: source.base_revision.clone(),
                source: "release-build".into(),
                actor_subject: Some(actor.into()),
                changes: source.changes.clone(),
                // Always the fleet: a release build is admitted from an
                // operator policy on the fleet API, never from a namespace,
                // and its secrets are read under the fleet prefix above.
                namespace: String::new(),
                ..Default::default()
            };
            Store::create_run_in(&mut tx, &run, &request, plan).await?;
            if policy.branch.is_some() {
                sqlx::query("UPDATE ci_run SET validation_only=true WHERE id=$1")
                    .bind(&run).execute(&mut *tx).await?;
            }
            Store::record_source_in(&mut tx, &run, &bytes).await?;
            sqlx::query(
                "INSERT INTO ci_release_build_run(build_id,workflow_path,run_id) VALUES($1,$2,$3)",
            )
            .bind(&id)
            .bind(&plan.workflow_path)
            .bind(&run)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(saved)
}

/// Publish only producers present in this submission's frozen validation set.
/// Path-filtered services keep their previous candidate. No deployment history
/// is created here, and retries reuse the same retained build identity.
pub(crate) async fn publish_submission(
    store: &Store,
    sink: &dyn crate::artifacts::ArtifactSink,
    run_id: &str,
    selections: &BTreeMap<String, Selection>,
    configured_builds: Option<&str>,
) -> Result<()> {
    if selections.is_empty() {
        return Ok(());
    }
    let (revision, git_ref) = crate::release::deployment_source(store, run_id)
        .await.map_err(anyhow::Error::msg)?;
    let run = store.get_run(run_id).await?.ok_or_else(|| anyhow::anyhow!("missing submission"))?;
    ensure!(revision == run.sha, "candidate must use the exact published revision");
    // A caller-selected submission target is not necessarily the operator's
    // deployment trunk. Other targets may land, but cannot publish candidates.
    let configured = policies(configured_builds)?;
    let Some((_, trunk)) = configured.iter()
        .find(|(repository, _)| crate::repos::same_repo(repository, &run.repo_url)) else {
        return Ok(());
    };
    if git_ref != trunk.git_ref {
        return Ok(());
    }
    for (service, selection) in selections {
        let included: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_submission_validation m
            JOIN ci_run r ON r.id=m.validation_run_id WHERE m.release_run_id=$1 AND r.workflow_path=$2)")
            .bind(run_id).bind(&selection.workflow).fetch_one(store.pool()).await?;
        if !included {
            continue;
        }
        let producer = crate::submission::artifact_run(store, run_id, &selection.workflow)
            .await.map_err(anyhow::Error::msg)?;
        let source_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_run_source WHERE run_id=$1)")
            .bind(&producer).fetch_one(store.pool()).await?;
        ensure!(source_exists, "candidate producer has no retained source descriptor");
        let id = format!("candidate-{}", hex::encode(Sha256::digest(serde_json::to_vec(
            &json!([run_id, service, selection])
        )?)));
        let name = format!("{}-{}-{}", service.chars().take(90).collect::<String>(),
            run.created_at.format("%Y%m%d"), &id[10..22]);
        let policy = Policy {
            workflow_id: run.workflow_id.clone(), git_ref: git_ref.clone(),
            components: BTreeMap::from([(service.clone(), selection.clone())]),
            network: None, daily_utc_minute: None, input_identity: None,
            branch_builds: None, branch: None,
        };
        let mut tx = store.pool().begin().await?;
        sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,created_at)
            VALUES($1,$2,$3,$4,$5,$6,'submission',$7) ON CONFLICT(id) DO NOTHING")
            .bind(&id).bind(&run.repo_url).bind(&name).bind(&revision).bind(&git_ref)
            .bind(serde_json::to_value(&policy)?).bind(run.created_at).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO ci_release_build_run(build_id,workflow_path,run_id)
            VALUES($1,$2,$3) ON CONFLICT(build_id,workflow_path) DO NOTHING")
            .bind(&id).bind(&selection.workflow).bind(&producer).execute(&mut *tx).await?;
        tx.commit().await?;
        let build: Value = sqlx::query_scalar("SELECT to_jsonb(b) FROM ci_release_build b WHERE id=$1")
            .bind(&id).fetch_one(store.pool()).await?;
        if build["status"] != "ready" {
            ensure!(build["status"] == "building", "candidate preparation failed");
            let manifest = collect(store, &build).await?
                .ok_or_else(|| anyhow::anyhow!("candidate producer has not completed"))?;
            finalize(store, sink, &build, manifest).await?;
        }
        // A merge publishes trunk: this is the one place `latest` moves.
        publish_hub(store, sink, &id, true).await;
    }
    Ok(())
}

/// Name a ready, merged-trunk bundle on the hub for each component whose build
/// selection asks for it: `<repository>:<sha7>`, and `latest` when `latest`.
///
/// Best effort, after the bundle is already retained and recorded: the hub
/// is a public name for the same bytes, not part of what a promotion reads,
/// so a refused tag is logged and never undoes a merge or a build. Branch
/// bundles are never published. Returns what was tagged, for tests.
pub(crate) async fn publish_hub(
    store: &Store,
    sink: &dyn crate::artifacts::ArtifactSink,
    build_id: &str,
    latest: bool,
) -> Vec<String> {
    match try_publish_hub(store, sink, build_id, latest).await {
        Ok(tagged) => tagged,
        Err(error) => {
            tracing::warn!(build = build_id, %error, "hub publication failed; the retained candidate is unaffected");
            Vec::new()
        }
    }
}

async fn try_publish_hub(
    store: &Store,
    sink: &dyn crate::artifacts::ArtifactSink,
    build_id: &str,
    latest: bool,
) -> Result<Vec<String>> {
    let row = sqlx::query("SELECT c.manifest,b.policy FROM ci_release_bundle c JOIN ci_release_build b ON b.id=c.build_id
        WHERE c.build_id=$1 AND b.status='ready'")
        .bind(build_id).fetch_optional(store.pool()).await?;
    let Some(row) = row else { return Ok(Vec::new()) };
    let manifest: Value = row.get("manifest");
    let policy: Policy = serde_json::from_value(row.get("policy"))?;
    if manifest["version"] != 2 || policy.branch.is_some() {
        return Ok(Vec::new());
    }
    let revision = manifest["revision"].as_str().unwrap_or_default();
    ensure!(valid_sha(revision), "bundle revision is not a full commit");
    let mut tagged = Vec::new();
    for (component, selection) in &policy.components {
        let Some(hub) = &selection.hub else { continue };
        let artifact = &manifest["components"][component];
        let mut tags = vec![revision[..7].to_string()];
        if latest {
            tags.push("latest".into());
        }
        sink.publish_release(&crate::artifacts::ReleasePublication {
            repository: &hub.repository,
            name: &selection.artifact,
            digest: artifact["sha256"].as_str().unwrap_or_default(),
            size: artifact["size_bytes"].as_u64().unwrap_or_default(),
            revision,
            run_id: artifact["run_id"].as_str().unwrap_or_default(),
            tags: &tags,
        }).await?;
        tagged.extend(tags.iter().map(|tag| format!("{}:{tag}", hub.repository)));
    }
    Ok(tagged)
}

fn valid_sha(revision: &str) -> bool {
    revision.len() == 40 && revision.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Adopt an ordinary submission's already validated producer before its first
/// deployment effect. Use the same retention, manifest and promotion contracts
/// as a separately requested build; never rebuild or invent a publication.
pub(crate) async fn retain_submission(
    store: &Store,
    sink: &dyn crate::artifacts::ArtifactSink,
    run_id: &str,
    step_id: &str,
    workflow: &str,
    artifact: &str,
) -> Result<()> {
    if crate::release_environment::bundle_for_run(store, run_id).await?.is_some() {
        return Ok(());
    }
    let scopes = sqlx::query("SELECT h.id,h.service,h.status,h.release_identity FROM ci_release_service_deployment h
        JOIN ci_step s ON s.id=$2 JOIN ci_job j ON j.id=s.job_id AND j.run_id=h.run_id
        WHERE h.run_id=$1 AND h.source IN ('ordinary','legacy_import') AND EXISTS(
            SELECT 1 FROM jsonb_array_elements(h.obligations) o
            WHERE o->>'job'=j.job_key AND (o->>'step')::int=s.idx)")
        .bind(run_id).bind(step_id).fetch_all(store.pool()).await?;
    if scopes.is_empty() {
        return Ok(());
    }
    let (revision, git_ref) = crate::release::deployment_source(store, run_id)
        .await.map_err(anyhow::Error::msg)?;
    let run = store.get_run(run_id).await?.ok_or_else(|| anyhow::anyhow!("missing submission"))?;
    ensure!(revision == run.sha, "release must use the exact published revision");
    let stored = crate::submission::artifact(store, run_id, workflow, artifact, None)
        .await.map_err(anyhow::Error::msg)?;
    let producer_run = crate::submission::artifact_run(store, run_id, workflow)
        .await.map_err(anyhow::Error::msg)?;
    // The source must survive so a future rollback can use the normal promotion
    // admission path, including workflow and secret scope validation.
    let source_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_run_source WHERE run_id=$1)")
        .bind(&producer_run).fetch_one(store.pool()).await?;
    ensure!(source_exists, "release producer has no retained source descriptor");
    let producer = sqlx::query("SELECT a.id,j.job_key FROM ci_artifact a JOIN ci_job j ON j.id=a.job_id
        WHERE a.run_id=$1 AND a.name=$2 AND j.status='success' AND a.digest=$3 AND a.uri=$4")
        .bind(&producer_run).bind(artifact).bind(&stored.digest).bind(&stored.uri)
        .fetch_one(store.pool()).await?;
    for scope in scopes {
        if scope.get::<&str,_>("status") != "running" {
            let identity: Value = scope.get::<Option<Value>,_>("release_identity").unwrap_or(Value::Null);
            ensure!(scope.get::<&str,_>("status") == "success"
                && identity["revision"] == revision
                && identity["artifacts"] == json!([stored.digest])
                && identity["unverified_receipts"] == json!([]),
                "historical deployment does not prove this exact retained artifact");
        }
        let service: String = scope.get("service");
        let id = format!("submission-{}", hex::encode(Sha256::digest(serde_json::to_vec(
            &json!([run.repo_url,service,revision,producer.get::<String,_>("id"),stored.digest])
        )?)));
        let name = format!("{}-{}-{}", service.chars().take(90).collect::<String>(),
            run.created_at.format("%Y%m%d"), &id[11..23]);
        let policy = Policy {
            workflow_id: run.workflow_id.clone(), git_ref: git_ref.clone(),
            components: BTreeMap::from([(service.clone(), Selection {
                workflow: workflow.into(), artifact: artifact.into(), job: producer.get("job_key"), hub: None,
            })]), network: None, daily_utc_minute: None, input_identity: None,
            branch_builds: None, branch: None,
        };
        let mut tx = store.pool().begin().await?;
        sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,source_deployment_id,created_at)
            VALUES($1,$2,$3,$4,$5,$6,'submission',$7,$8) ON CONFLICT(id) DO NOTHING")
            .bind(&id).bind(&run.repo_url).bind(&name).bind(&revision).bind(&git_ref)
            .bind(serde_json::to_value(&policy)?).bind(scope.get::<String,_>("id"))
            .bind(run.created_at).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO ci_release_build_run(build_id,workflow_path,run_id)
            VALUES($1,$2,$3) ON CONFLICT(build_id,workflow_path) DO NOTHING")
            .bind(&id).bind(workflow).bind(&producer_run).execute(&mut *tx).await?;
        tx.commit().await?;
        let build: Value = sqlx::query_scalar("SELECT to_jsonb(b) FROM ci_release_build b WHERE id=$1")
            .bind(&id).fetch_one(store.pool()).await?;
        if build["status"] != "ready" {
            ensure!(build["status"] == "building", "retained release preparation failed");
            let manifest = collect(store, &build).await?
                .ok_or_else(|| anyhow::anyhow!("release producer has not completed"))?;
            finalize(store, sink, &build, manifest).await?;
        }
        let retained: Value = sqlx::query_scalar("SELECT manifest FROM ci_release_bundle WHERE id=$1")
            .bind(&id).fetch_one(store.pool()).await?;
        let selected = crate::release_environment::artifact(&retained, workflow, artifact, None)?;
        ensure!(selected.digest == stored.digest && selected.size_bytes == stored.size_bytes,
            "retained release differs from the deployment artifact");
        // Every region and replay must agree on the same release. Attach it
        // before deployment; completion still depends on real rollout receipts.
        let mut tx = store.pool().begin().await?;
        link_submission_release(&mut tx, scope.get("id"), &id).await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn link_submission_release(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, deployment: &str, release: &str,
) -> Result<()> {
    // Follow history settlement's environment-then-deployment lock order.
    sqlx::query("SELECT e.name FROM ci_release_service_environment e
        JOIN ci_release_service_deployment h ON h.environment=e.name AND h.service=e.service
        WHERE h.id=$1 FOR UPDATE OF e")
        .bind(deployment).fetch_one(&mut **tx).await?;
    let linked = sqlx::query("UPDATE ci_release_service_deployment SET bundle_id=$2
        WHERE id=$1 AND (bundle_id IS NULL OR bundle_id=$2)")
        .bind(deployment).bind(release).execute(&mut **tx).await?.rows_affected();
    ensure!(linked == 1, "service deployment selected different release artifacts");
    sqlx::query("UPDATE ci_release_service_environment SET
        current_bundle=CASE WHEN current_deployment=$1 THEN $2 ELSE current_bundle END,
        previous_bundle=CASE WHEN previous_deployment=$1 THEN $2 ELSE previous_bundle END
        WHERE current_deployment=$1 OR previous_deployment=$1")
        .bind(deployment).bind(release).execute(&mut **tx).await?;
    Ok(())
}

/// Return None while work is active. Terminal failures never become a bundle.
async fn collect(store: &Store, build: &Value) -> Result<Option<Value>> {
    let id = build["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("build has no id"))?;
    let policy: Policy = serde_json::from_value(build["policy"].clone())?;
    let runs = sqlx::query(
        "SELECT m.workflow_path,r.id,r.status,r.sha FROM ci_release_build_run m
        JOIN ci_run r ON r.id=m.run_id WHERE m.build_id=$1",
    )
    .bind(id)
    .fetch_all(store.pool())
    .await?;
    ensure!(
        runs.len()
            == policy
                .components
                .values()
                .map(|s| &s.workflow)
                .collect::<BTreeSet<_>>()
                .len(),
        "build membership is incomplete"
    );
    ensure!(
        !runs
            .iter()
            .any(|r| matches!(r.get::<&str, _>("status"), "failure" | "cancelled")),
        "a release build workflow failed or was cancelled"
    );
    if runs.iter().any(|r| r.get::<&str, _>("status") != "success") {
        return Ok(None);
    }
    let mut components = BTreeMap::new();
    for (component, selection) in &policy.components {
        let run = runs
            .iter()
            .find(|r| r.get::<&str, _>("workflow_path") == selection.workflow)
            .ok_or_else(|| anyhow::anyhow!("missing component workflow"))?;
        ensure!(
            Some(run.get::<&str, _>("sha")) == build["revision"].as_str(),
            "build revision mismatch"
        );
        let artifacts = sqlx::query("SELECT a.* FROM ci_artifact a JOIN ci_job j ON j.id=a.job_id
            WHERE a.run_id=$1 AND a.name=$2 AND j.job_key=$3 AND j.status='success' AND j.carried_from IS NULL
            AND NOT EXISTS(SELECT 1 FROM ci_step s WHERE s.job_id=j.id AND s.status IN ('failure','cancelled'))")
            .bind(run.get::<&str,_>("id")).bind(&selection.artifact).bind(&selection.job).fetch_all(store.pool()).await?;
        ensure!(
            artifacts.len() == 1,
            "component {component} needs exactly one successful artifact producer"
        );
        let a = &artifacts[0];
        let digest: Option<String> = a.get("digest");
        let digest =
            digest.ok_or_else(|| anyhow::anyhow!("component {component} has no digest"))?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid component digest"
        );
        let size: i64 = a.get("size_bytes");
        ensure!(
            size >= 0 && a.get::<&str, _>("sink") == "artifacts",
            "component must use retained artifact storage"
        );
        components.insert(
            component.clone(),
            crate::release_catalog::Artifact {
                id: a.get("id"),
                run_id: run.get("id"),
                workflow: selection.workflow.clone(),
                job: selection.job.clone(),
                name: selection.artifact.clone(),
                sink: a.get("sink"),
                uri: a.get("uri"),
                sha256: digest.to_lowercase(),
                size_bytes: size as u64,
            },
        );
    }
    let mut manifest = json!({"version":if policy.branch.is_some() { 3 } else { 2 },
        "repository":build["repository"],"revision":build["revision"],
        "build_id":id,"retained":true,"components":components});
    if let Some(branch) = &policy.branch {
        manifest["branch"] = json!(branch);
    }
    Ok(Some(manifest))
}

async fn finalize(
    store: &Store,
    sink: &dyn crate::artifacts::ArtifactSink,
    build: &Value,
    mut manifest: Value,
) -> Result<()> {
    let id = build["id"].as_str().unwrap();
    for (component, artifact) in manifest["components"].as_object_mut().unwrap() {
        let stored = crate::artifacts::StoredArtifact {
            sink: "artifacts",
            digest: Some(artifact["sha256"].as_str().unwrap().into()),
            uri: artifact["uri"].as_str().unwrap().into(),
            size_bytes: artifact["size_bytes"].as_u64().unwrap(),
            public_url: None,
        };
        // Content belongs in the key too: reusing a release name may never
        // repoint an already-retained blob even before the DB commit.
        let key = format!("{id}:{component}:{}", stored.digest.as_deref().unwrap());
        let retained = sink.retain(&stored, &key).await?;
        artifact["uri"] = json!(retained.uri);
    }
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&manifest)?));
    let mut tx = store.pool().begin().await?;
    // One build's finalization, never a global execution lock. The state change
    // and bundle insertion commit together; external pin retries are idempotent.
    let changed = sqlx::query(
        "UPDATE ci_release_build SET status='ready',error=NULL WHERE id=$1 AND status='building'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        tx.rollback().await?;
        return Ok(());
    }
    sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,build_id,manifest,manifest_sha256,created_by)
        VALUES($1,$2,$3,$1,$4,$5,$6)")
        .bind(id).bind(build["repository"].as_str()).bind(build["name"].as_str())
        .bind(&manifest).bind(digest).bind(build["created_by"].as_str()).execute(&mut *tx).await?;
    for (component, artifact) in manifest["components"].as_object().unwrap() {
        sqlx::query("INSERT INTO ci_release_bundle_artifact(bundle_id,component,artifact_id) VALUES($1,$2,$3)")
            .bind(id).bind(component).bind(artifact["id"].as_str()).execute(&mut *tx).await?;
    }
    if let Some(deployment) = build["source_deployment_id"].as_str() {
        link_submission_release(&mut tx, deployment, id).await?;
    }
    let producer = manifest["components"].as_object().unwrap().values().next().unwrap()["run_id"]
        .as_str().ok_or_else(|| anyhow::anyhow!("candidate has no producer"))?;
    let event = Store::add_event(&mut tx, producer, None, None, None,
        "ci.release.candidate.ready.v1", "ready", None).await?;
    sqlx::query("UPDATE ci_event_outbox SET subject='release.candidate.ready',payload=payload || $2 WHERE id=$1")
        .bind(event).bind(json!({"candidate_id":id,"repository":build["repository"],
            "services":manifest["components"].as_object().unwrap().keys().collect::<Vec<_>>()}))
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

fn daily_name(policy: &Policy, now: DateTime<Utc>) -> Option<String> {
    policy
        .daily_utc_minute
        .filter(|minute| now.hour() * 60 + now.minute() >= u32::from(*minute))
        .map(|_| format!("daily-{}", now.format("%Y-%m-%d")))
}

pub fn spawn(d: Arc<Dispatcher>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let Ok(_effect) = d.executor.effect_permit().await else {
                continue;
            };
            if let Err(error) = reconcile(&d).await {
                tracing::warn!(%error, "release build reconciliation deferred");
            }
            if let Err(error) = crate::release_import::reconcile(&d).await {
                tracing::warn!(%error, "namespace release import deferred");
            }
            if let Err(error) = crate::release_catalog::refresh_pr(&d).await {
                tracing::warn!(%error, "release PR metadata unavailable");
            }
        }
    });
}

async fn reconcile(d: &Dispatcher) -> Result<()> {
    // Repair only the displayed successful deployments whose receipts prove
    // exact bytes. Missing artifacts or provenance never become rollback targets.
    let historical = sqlx::query("SELECT DISTINCT h.run_id,s.id AS step_id,
        j.plan->'steps'->s.idx->'with'->>'workflow' AS workflow,
        j.plan->'steps'->s.idx->'with'->>'artifact' AS artifact
        FROM ci_release_service_environment e
        JOIN ci_release_service_deployment h ON h.id IN (e.current_deployment,e.previous_deployment)
        JOIN ci_job j ON j.run_id=h.run_id
        JOIN ci_step s ON s.job_id=j.id
        WHERE h.source IN ('ordinary','legacy_import') AND h.status='success' AND h.bundle_id IS NULL
        AND h.release_identity->'unverified_receipts'='[]'::jsonb
        AND jsonb_array_length(h.release_identity->'artifacts')=1
        AND EXISTS(SELECT 1 FROM jsonb_array_elements(h.obligations) o
            WHERE o->>'job'=j.job_key AND (o->>'step')::int=s.idx)
        AND j.plan->'steps'->s.idx->'with' ? 'workflow'
        AND j.plan->'steps'->s.idx->'with' ? 'artifact'")
        .fetch_all(d.store.pool()).await?;
    for row in historical {
        let workflow: String = row.get("workflow");
        let artifact: String = row.get("artifact");
        if workflow.contains("${{") || artifact.contains("${{") {
            continue;
        }
        if let Err(error) = retain_submission(&d.store, d.artifacts.as_ref(),
            row.get("run_id"), row.get("step_id"), &workflow, &artifact).await {
            tracing::warn!(run = row.get::<&str,_>("run_id"), %error,
                "historical release retention unavailable; keeping deployment evidence unchanged");
        }
    }
    let builds: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(b) FROM ci_release_build b WHERE status='building' ORDER BY created_at LIMIT 100")
        .fetch_all(d.store.pool()).await?;
    for build in builds {
        let manifest = match collect(&d.store, &build).await {
            Ok(Some(manifest)) => manifest,
            Ok(None) => continue,
            Err(error) => {
                // A DB outage is retryable; invalid completed build evidence is
                // terminal and must not fill the pending reconciliation batch.
                if error.downcast_ref::<sqlx::Error>().is_some() {
                    return Err(error);
                }
                sqlx::query("UPDATE ci_release_build SET status='failure',error=$2 WHERE id=$1 AND status='building'")
                    .bind(build["id"].as_str()).bind(error.to_string()).execute(d.store.pool()).await?;
                continue;
            }
        };
        if let Err(error) = finalize(&d.store, d.artifacts.as_ref(), &build, manifest).await {
            // Pin/storage failures retry without rebuilding or republishing Git.
            sqlx::query("UPDATE ci_release_build SET error=$2 WHERE id=$1 AND status='building'")
                .bind(build["id"].as_str())
                .bind(error.to_string())
                .execute(d.store.pool())
                .await?;
        } else if let Some(id) = build["id"].as_str() {
            // A separately requested build names its revision, never `latest`:
            // it may be older than trunk.
            publish_hub(&d.store, d.artifacts.as_ref(), id, false).await;
        }
    }
    for (repository, policy) in policies(d.config.release_builds.as_deref())? {
        let Some(name) = daily_name(&policy, Utc::now()) else {
            continue;
        };
        for service in policy.components.keys() {
            if let Err(error) = admit(
                d,
                Request {
                    repository: repository.clone(),
                    name: service_daily_name(service, &name),
                    revision: None,
                    service: Some(service.clone()),
                    branch: None,
                    import: None,
                },
                "daily-scheduler",
            )
            .await
            {
                tracing::warn!(%error, "daily release build admission deferred");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_selection_policy_identity_and_daily_names_are_independent() {
        let configured = policy();
        assert!(select(&configured, None).is_err());
        assert!(select(&configured, Some("absent")).is_err());
        let api = select(&configured, Some("api")).unwrap();
        let worker = select(&configured, Some("worker")).unwrap();
        assert_eq!(api.components.len(), 1);
        assert_eq!(plans(&api, &source()).unwrap().len(), 1);
        assert!(select(&api, None).is_ok());
        let saved = json!({"policy":api});
        assert!(check_service(&saved, &worker).is_err());
        assert!(check_service(&saved, &api).is_ok());
        let mut changed = api.clone();
        changed.components.get_mut("api").unwrap().artifact = "other".into();
        assert!(check_service(&saved, &changed).is_err());
        assert_ne!(
            serde_json::to_value(&api).unwrap(),
            serde_json::to_value(&changed).unwrap()
        );
        let day = daily_name(&configured, "2026-10-05T02:00:00Z".parse().unwrap()).unwrap();
        assert_ne!(
            service_daily_name("api", &day),
            service_daily_name("worker", &day)
        );
        assert!(valid_name(&service_daily_name(&"s".repeat(128), &day)));
        let request: Request =
            serde_json::from_value(json!({"repository":"repo","name":"build"})).unwrap();
        assert!(request.service.is_none());
    }

    #[test]
    fn branch_builds_require_separate_credentials_and_explicit_destinations() {
        let branch = Branch { git_ref: "refs/heads/feature".into(), environment: "stage".into() };
        let mut configured = policy();
        assert!(select_branch(&mut configured.clone(), Some(&branch)).is_err());
        configured.branch_builds = Some(BranchBuilds {
            workflow_id: "branch-tests".into(), environments: vec!["stage".into()],
        });
        let parse = |p: &Policy| policies(Some(&serde_yaml::to_string(&BTreeMap::from([("repo", p)])).unwrap()));
        assert!(parse(&configured).is_ok());
        let mut selected = select(&configured, Some("api")).unwrap();
        let merged = selected.clone();
        select_branch(&mut selected, Some(&branch)).unwrap();
        assert_eq!(selected.workflow_id, "branch-tests");
        assert_eq!(selected.git_ref, "refs/heads/feature");
        assert_eq!(selected.branch, Some(branch.clone()));
        assert!(check_service(&json!({"policy":selected}), &merged).is_err());
        assert!(parse(&selected).is_err(), "operators cannot forge admission evidence");
        let production = Branch { environment: "production".into(), ..branch };
        assert!(select_branch(&mut merged.clone(), Some(&production)).is_err());
        configured.branch_builds.as_mut().unwrap().workflow_id = configured.workflow_id.clone();
        assert!(parse(&configured).is_err());
    }

    fn policy() -> Policy {
        Policy {
            workflow_id: "platform".into(),
            git_ref: "refs/heads/main".into(),
            network: None,
            daily_utc_minute: Some(90),
            input_identity: None,
            branch_builds: None,
            branch: None,
            components: BTreeMap::from([
                (
                    "api".into(),
                    Selection {
                        workflow: "api.yml".into(),
                        job: "build".into(),
                        artifact: "binary".into(),
                        hub: None,
                    },
                ),
                (
                    "worker".into(),
                    Selection {
                        workflow: "worker.yml".into(),
                        job: "build".into(),
                        artifact: "binary".into(),
                        hub: None,
                    },
                ),
            ]),
        }
    }

    fn source() -> GitPatchSource {
        let yaml = "on:\n  submit:\n    paths: ['never/**']\njobs:\n  build:\n    if: changed('never/**')\n    steps:\n      - run: echo build\n      - uses: ci/upload-artifact\n        with:\n          name: binary\n          path: out\n          alias: latest\n          public: 'true'\n";
        GitPatchSource {
            base_revision: "a".repeat(40),
            target_tree: "b".repeat(40),
            patch_base64: String::new(),
            workflows: BTreeMap::from([
                ("api.yml".into(), yaml.into()),
                ("worker.yml".into(), yaml.into()),
            ]),
            changes: crate::paths::Changes::unknown("full build"),
        }
    }

    #[test]
    fn release_build_is_complete_and_cannot_move_aliases_or_deploy() {
        let policy = policy();
        let mut source = source();
        let plans = super::plans(&policy, &source).unwrap();
        assert_eq!(plans.len(), 2);
        for plan in plans {
            assert_eq!(plan.jobs.len(), 1);
            assert!(plan.jobs[0].condition.as_ref().unwrap().contains("changed"));
            assert_eq!(plan.jobs[0].steps[1].with.get("public").unwrap(), "true");
            assert!(!plan.jobs[0].steps[1].with.contains_key("alias"));
        }
        source
            .workflows
            .get_mut("api.yml")
            .unwrap()
            .push_str("      - uses: ci/merge-release\n");
        assert!(super::plans(&policy, &source).is_err());
        let mut wrong_job = policy.clone();
        wrong_job.components.get_mut("worker").unwrap().job = "another".into();
        assert!(super::plans(&wrong_job, &self::source()).is_err());
    }

    #[test]
    fn branch_build_placement_cannot_escape_operator_network() {
        let mut policy = policy();
        policy.branch = Some(Branch { git_ref: "refs/heads/test".into(), environment: "stage".into() });
        assert!(plans(&policy, &source()).is_err(), "a branch needs an explicit build network");
        policy.network = Some("stage-builds".into());
        for placement in ["", "    uses: stage-builds\n", "    uses: stage-builds/worker-a\n"] {
            let mut input = source();
            for yaml in input.workflows.values_mut() {
                *yaml = yaml.replace("  build:\n", &format!("  build:\n{placement}"));
            }
            for plan in plans(&policy, &input).unwrap() {
                let job = &plan.jobs[0];
                assert_eq!(job.target.network.as_deref(), Some("stage-builds"));
                assert!(!job.vm.reuse);
                assert!(job.controller_artifact_upload);
                let restored: crate::plan::JobPlan = serde_json::from_value(serde_json::to_value(job).unwrap()).unwrap();
                assert!(restored.controller_artifact_upload, "replay must retain credential isolation");
            }
        }
        for placement in ["uses: production", "uses: default", "uses: stage-builds/worker-a/service-vm", "runs-on: [macos]"] {
            let mut input = source();
            for yaml in input.workflows.values_mut() {
                *yaml = yaml.replace("  build:\n", &format!("  build:\n    {placement}\n"));
            }
            assert!(plans(&policy, &input).is_err(), "accepted {placement}");
        }
        policy.branch = None;
        assert!(!plans(&policy, &source()).unwrap()[0].jobs[0].controller_artifact_upload,
            "ordinary builds keep their existing upload transport");
    }

    #[test]
    fn release_daily_cutoff_is_utc_and_opt_in() {
        let mut policy = policy();
        let before: DateTime<Utc> = "2026-10-05T01:29:59Z".parse().unwrap();
        let at: DateTime<Utc> = "2026-10-05T01:30:00Z".parse().unwrap();
        assert_eq!(daily_name(&policy, before), None);
        assert_eq!(daily_name(&policy, at).as_deref(), Some("daily-2026-10-05"));
        assert_eq!(
            daily_name(&policy, at + chrono::Duration::hours(12)).as_deref(),
            Some("daily-2026-10-05")
        );
        policy.daily_utc_minute = None;
        assert_eq!(daily_name(&policy, at), None);
        assert!(policies(None).unwrap().is_empty());
        policy.daily_utc_minute = Some(1440);
        assert!(
            policies(Some(
                &serde_yaml::to_string(&BTreeMap::from([("repo", policy)])).unwrap()
            ))
            .is_err()
        );
    }

    async fn database() -> (Store, tempfile::TempDir) {
        let base = std::env::var("CI_TEST_DATABASE_URL").expect("disposable database");
        let admin = sqlx::PgPool::connect(&base).await.unwrap();
        let schema = format!("release_build_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
        let mut url = reqwest::Url::parse(&base).unwrap();
        url.query_pairs_mut()
            .append_pair("options", &format!("-c search_path={schema}"));
        let dir = tempfile::tempdir().unwrap();
        let store = Store::connect(
            url.as_str(),
            dir.path().join("logs"),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();
        (store, dir)
    }

    struct Retention {
        fail: bool,
    }
    #[async_trait::async_trait]
    impl crate::artifacts::ArtifactSink for Retention {
        fn kind(&self) -> &'static str {
            "artifacts"
        }
        async fn put(
            &self,
            _: &crate::artifacts::ArtifactRef,
            _: Vec<u8>,
        ) -> Result<crate::artifacts::StoredArtifact, crate::artifacts::ArtifactError> {
            unreachable!()
        }
        async fn get(
            &self,
            _: &crate::artifacts::StoredArtifact,
        ) -> Result<Vec<u8>, crate::artifacts::ArtifactError> {
            unreachable!()
        }
        async fn retain(
            &self,
            stored: &crate::artifacts::StoredArtifact,
            _: &str,
        ) -> Result<crate::artifacts::StoredArtifact, crate::artifacts::ArtifactError> {
            if self.fail {
                return Err(crate::artifacts::ArtifactError::Transport(
                    "store unavailable".into(),
                ));
            }
            Ok(crate::artifacts::StoredArtifact {
                uri: format!("retained-{}", stored.digest.as_deref().unwrap()),
                ..stored.clone()
            })
        }
    }

    /// Records what would be named on the hub.
    #[derive(Default)]
    struct HubRecorder {
        published: std::sync::Mutex<Vec<(String, String, u64, Vec<String>)>>,
    }
    #[async_trait::async_trait]
    impl crate::artifacts::ArtifactSink for HubRecorder {
        fn kind(&self) -> &'static str {
            "artifacts"
        }
        async fn put(
            &self,
            _: &crate::artifacts::ArtifactRef,
            _: Vec<u8>,
        ) -> Result<crate::artifacts::StoredArtifact, crate::artifacts::ArtifactError> {
            unreachable!()
        }
        async fn get(
            &self,
            _: &crate::artifacts::StoredArtifact,
        ) -> Result<Vec<u8>, crate::artifacts::ArtifactError> {
            unreachable!()
        }
        async fn publish_release(
            &self,
            release: &crate::artifacts::ReleasePublication<'_>,
        ) -> Result<String, crate::artifacts::ArtifactError> {
            self.published.lock().unwrap().push((
                release.repository.into(), release.digest.into(), release.size, release.tags.to_vec(),
            ));
            Ok("e".repeat(64))
        }
    }

    #[test]
    fn hub_repositories_are_checked_with_the_build_policy() {
        let mut policy = policy();
        for (repository, ok) in [("heyo/app-lb", true), ("heyo/app-lb/x", false), ("app-lb", false),
            ("Heyo/app-lb", false), ("heyo/.hidden", false), ("heyo/a b", false)] {
            policy.components.get_mut("api").unwrap().hub =
                Some(crate::release_catalog::Hub { repository: repository.into() });
            let raw = serde_yaml::to_string(&BTreeMap::from([("repo", policy.clone())])).unwrap();
            assert_eq!(policies(Some(&raw)).is_ok(), ok, "{repository}");
        }
    }

    /// A ready trunk candidate is named `<repo>:<sha7>` on the hub; only the
    /// merge that published it also moves `latest`. A component without a
    /// hub, and a branch candidate, are never published.
    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL"]
    async fn ready_candidates_are_named_on_the_hub_and_only_a_merge_moves_latest() {
        let (store, _dir) = database().await;
        let revision = "ab".repeat(20);
        for (id, hub, branch) in [("tagged", true, false), ("plain", false, false), ("branch", true, true)] {
            let mut policy = policy();
            policy.components.remove("worker");
            if hub {
                policy.components.get_mut("api").unwrap().hub =
                    Some(crate::release_catalog::Hub { repository: "heyo/api".into() });
            }
            let mut manifest = json!({"version":2,"retained":true,"build_id":id,"repository":"repo",
                "revision":revision,"components":{"api":{"id":"artifact","run_id":"build-run",
                "workflow":"api.yml","job":"build","name":"binary","sink":"artifacts",
                "uri":"retained-api","sha256":"d".repeat(64),"size_bytes":73}}});
            if branch {
                let provenance = Branch { git_ref: "refs/heads/feature".into(), environment: "stage".into() };
                policy.branch = Some(provenance.clone());
                manifest["version"] = json!(3);
                manifest["branch"] = json!(provenance);
            }
            sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,status) VALUES($1,'repo',$1,$2,'refs/heads/main',$3,'test','ready')")
                .bind(id).bind(&revision).bind(serde_json::to_value(&policy).unwrap())
                .execute(store.pool()).await.unwrap();
            sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,manifest,manifest_sha256,created_by,build_id) VALUES($1,'repo',$1,$2,$3,'test',$1)")
                .bind(id).bind(&manifest).bind(hex::encode(Sha256::digest(serde_json::to_vec(&manifest).unwrap())))
                .execute(store.pool()).await.unwrap();
        }
        let hub = HubRecorder::default();
        assert_eq!(publish_hub(&store, &hub, "tagged", false).await, vec!["heyo/api:abababa".to_string()]);
        assert_eq!(publish_hub(&store, &hub, "tagged", true).await,
            vec!["heyo/api:abababa".to_string(), "heyo/api:latest".to_string()]);
        assert!(publish_hub(&store, &hub, "plain", true).await.is_empty(), "no hub configured");
        assert!(publish_hub(&store, &hub, "branch", true).await.is_empty(), "branch candidates are never public");
        assert!(publish_hub(&store, &hub, "missing", true).await.is_empty());
        let published = hub.published.lock().unwrap();
        assert_eq!(published.len(), 2);
        assert!(published.iter().all(|(repo, digest, size, _)|
            repo == "heyo/api" && *digest == "d".repeat(64) && *size == 73));
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL"]
    async fn branch_build_retains_provenance_without_publication_authority() {
        let (store, _dir) = database().await;
        let mut configured = policy();
        configured.network = Some("stage-builds".into());
        configured.branch_builds = Some(BranchBuilds {
            workflow_id: "branch-tests".into(), environments: vec!["stage".into()],
        });
        let mut selected = select(&configured, Some("api")).unwrap();
        let merged = selected.clone();
        let branch = Branch { git_ref: "refs/heads/feature".into(), environment: "stage".into() };
        select_branch(&mut selected, Some(&branch)).unwrap();
        let source = source();
        let plans = plans(&selected, &source).unwrap();
        let build = persist(&store, "repo", "branch-test", &selected, &source, &plans, "admin", "Feature")
            .await.unwrap();
        assert!(persist(&store, "repo", "branch-test", &merged, &source, &plans, "admin", "Feature")
            .await.is_err(), "a name cannot relabel branch bytes as merged");
        let run: String = sqlx::query_scalar("SELECT run_id FROM ci_release_build_run WHERE build_id=$1")
            .bind(build["id"].as_str()).fetch_one(store.pool()).await.unwrap();
        assert_eq!(store.get_run(&run).await.unwrap().unwrap().workflow_id, "branch-tests");
        assert!(crate::submission::authorize_publication(&store, &run).await.is_err());
        assert!(collect(&store, &build).await.unwrap().is_none());
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(&run).execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_job SET status='success' WHERE run_id=$1")
            .bind(&run).execute(store.pool()).await.unwrap();
        assert!(collect(&store, &build).await.is_err(), "success without an artifact must fail");
        sqlx::query("INSERT INTO ci_artifact(id,run_id,job_id,name,sink,digest,size_bytes,uri) VALUES($1,$1,$2,'binary','artifacts',$3,73,'build-tag')")
            .bind(&run).bind(crate::store::job_id(&run, "build")).bind("d".repeat(64))
            .execute(store.pool()).await.unwrap();
        let manifest = collect(&store, &build).await.unwrap().unwrap();
        assert_eq!(manifest["version"], 3);
        assert_eq!(manifest["branch"], json!(branch));
        assert_eq!(manifest["revision"], source.base_revision);
        finalize(&store, &Retention { fail: false }, &build, manifest).await.unwrap();
        let catalog = crate::release_catalog::list(&store, None).await.unwrap();
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog[0]["manifest"]["components"]["api"]["sha256"], "d".repeat(64));
        assert_eq!(catalog[0]["manifest"]["branch"], json!(branch));
        assert!(crate::submission::authorize_publication(&store, &run).await.is_err(),
            "successful branch builds still cannot publish");
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL"]
    async fn services_build_independently_and_reuse_only_verified_retained_policy() {
        let (store, _dir) = database().await;
        let configured = policy();
        let mut api = select(&configured, Some("api")).unwrap();
        api.input_identity = Some("a".repeat(64));
        let mut worker = select(&configured, Some("worker")).unwrap();
        worker.input_identity = Some("b".repeat(64));
        let source = source();
        let api_plans = plans(&api, &source).unwrap();
        let worker_plans = plans(&worker, &source).unwrap();
        let day = "daily-2026-10-05";
        let a = persist(
            &store,
            "repo",
            &service_daily_name("api", day),
            &api,
            &source,
            &api_plans,
            "scheduler",
            "API change",
        )
        .await
        .unwrap();
        let w = persist(
            &store,
            "repo",
            &service_daily_name("worker", day),
            &worker,
            &source,
            &worker_plans,
            "scheduler",
            "Worker change",
        )
        .await
        .unwrap();
        assert_ne!(a["id"], w["id"]);
        assert!(
            persist(
                &store,
                "repo",
                &service_daily_name("api", day),
                &worker,
                &source,
                &worker_plans,
                "scheduler",
                "Worker change"
            )
            .await
            .is_err()
        );
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id IN (SELECT run_id FROM ci_release_build_run WHERE build_id=$1)")
            .bind(a["id"].as_str()).execute(store.pool()).await.unwrap();
        assert!(collect(&store, &a).await.is_err());
        let run: String =
            sqlx::query_scalar("SELECT run_id FROM ci_release_build_run WHERE build_id=$1")
                .bind(w["id"].as_str())
                .fetch_one(store.pool())
                .await
                .unwrap();
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(&run)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("UPDATE ci_job SET status='success' WHERE run_id=$1")
            .bind(&run)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO ci_artifact(id,run_id,job_id,name,sink,digest,size_bytes,uri) VALUES($1,$1,$2,'binary','artifacts',$3,5,'build-tag')")
            .bind(&run).bind(crate::store::job_id(&run, "build")).bind("d".repeat(64)).execute(store.pool()).await.unwrap();
        let manifest = collect(&store, &w).await.unwrap().unwrap();
        assert_eq!(manifest["components"].as_object().unwrap().len(), 1);
        assert!(manifest["components"].get("worker").is_some());
        assert!(reusable(&store, "repo", &worker).await.unwrap().is_none());
        finalize(&store, &Retention { fail: false }, &w, manifest)
            .await
            .unwrap();
        let reused = reusable(&store, "repo", &worker).await.unwrap().unwrap();
        assert_eq!(reused["revision"], source.base_revision);
        assert_eq!(reused["id"], w["id"]);
        assert_eq!(reused["commit_message"], "Worker change");
        let catalog = crate::release_catalog::list(&store, None).await.unwrap();
        let candidate = catalog.iter().find(|r| r["id"] == w["id"]).unwrap();
        assert_eq!(candidate["commit_message"], "Worker change");
        for field in ["inputs", "artifact", "network", "evidence"] {
            let mut different = worker.clone();
            match field {
                "inputs" => different.input_identity = Some("c".repeat(64)),
                "artifact" => {
                    different.components.get_mut("worker").unwrap().artifact = "new".into()
                }
                "network" => different.network = Some("new-network".into()),
                _ => different.input_identity = None,
            }
            assert!(
                reusable(&store, "repo", &different)
                    .await
                    .unwrap()
                    .is_none(),
                "{field}"
            );
        }
        assert!(reusable(&store, "repo", &api).await.unwrap().is_none());
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL"]
    async fn release_build_atomic_duplicate_admission_and_retained_completion() {
        let (store, _dir) = database().await;
        let policy = policy();
        let source = source();
        let plans = plans(&policy, &source).unwrap();
        let (a, b) = tokio::join!(
            persist(&store, "repo", "daily", &policy, &source, &plans, "a", "Source commit"),
            persist(&store, "repo", "daily", &policy, &source, &plans, "b", "Source commit")
        );
        let build = a.unwrap();
        assert_eq!(build["id"], b.unwrap()["id"]);
        assert_eq!(build["commit_message"], "Source commit");
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ci_run")
                .fetch_one(store.pool())
                .await
                .unwrap(),
            2
        );
        let mut changed = source.clone();
        changed.base_revision = "c".repeat(40);
        assert!(
            persist(&store, "repo", "daily", &policy, &changed, &plans, "a", "Different commit")
                .await
                .is_err()
        );
        assert!(collect(&store, &build).await.unwrap().is_none());
        let runs = sqlx::query(
            "SELECT run_id,workflow_path FROM ci_release_build_run ORDER BY workflow_path",
        )
        .fetch_all(store.pool())
        .await
        .unwrap();
        for (index, row) in runs.iter().enumerate() {
            let run = row.get::<&str, _>("run_id");
            let descriptor = store.source_descriptor(run).await.unwrap();
            assert_eq!(descriptor.base_revision, "a".repeat(40));
            assert!(descriptor.patch().unwrap().is_empty());
            assert_eq!(descriptor.workflows.len(), 2);
            sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
                .bind(run)
                .execute(store.pool())
                .await
                .unwrap();
            sqlx::query("UPDATE ci_job SET status='success' WHERE run_id=$1")
                .bind(run)
                .execute(store.pool())
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO ci_artifact(id,run_id,job_id,name,sink,digest,size_bytes,uri)
                VALUES($1,$1,$2,'binary','artifacts',$3,$4,'build-tag')",
            )
            .bind(run)
            .bind(crate::store::job_id(run, "build"))
            .bind(if index == 0 {
                "d".repeat(64)
            } else {
                "e".repeat(64)
            })
            .bind(if index == 0 { 37i64 } else { 59i64 })
            .execute(store.pool())
            .await
            .unwrap();
        }
        sqlx::query("UPDATE ci_artifact SET name='missing' WHERE id=$1")
            .bind(runs[1].get::<&str, _>("run_id"))
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            collect(&store, &build)
                .await
                .unwrap_err()
                .to_string()
                .contains("exactly one")
        );
        sqlx::query("UPDATE ci_artifact SET name='binary'")
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO ci_artifact(id,run_id,job_id,name,sink,digest,size_bytes,uri)
            SELECT 'duplicate',run_id,job_id,name,sink,digest,size_bytes,uri FROM ci_artifact WHERE id=$1")
            .bind(runs[0].get::<&str,_>("run_id")).execute(store.pool()).await.unwrap();
        assert!(
            collect(&store, &build)
                .await
                .unwrap_err()
                .to_string()
                .contains("exactly one")
        );
        sqlx::query("DELETE FROM ci_artifact WHERE id='duplicate'")
            .execute(store.pool())
            .await
            .unwrap();
        let manifest = collect(&store, &build).await.unwrap().unwrap();
        assert_eq!(manifest["components"]["api"]["sha256"], "d".repeat(64));
        assert_eq!(manifest["components"]["worker"]["size_bytes"], 59);
        assert!(
            finalize(&store, &Retention { fail: true }, &build, manifest.clone())
                .await
                .is_err()
        );
        assert!(
            crate::release_catalog::list(&store, None)
                .await
                .unwrap()
                .is_empty()
        );
        let (a, b) = tokio::join!(
            finalize(&store, &Retention { fail: false }, &build, manifest.clone()),
            finalize(&store, &Retention { fail: false }, &build, manifest)
        );
        a.unwrap();
        b.unwrap();
        let catalog = crate::release_catalog::list(&store, None).await.unwrap();
        assert!(catalog.is_empty(), "historical multi-service builds must not be deployable candidates");
        let retained: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(b) FROM ci_release_bundle b")
            .fetch_all(store.pool()).await.unwrap();
        assert_eq!(retained.len(), 1, "concurrent completion must retain one historical record");
        assert_eq!(
            retained[0]["manifest"]["components"]["api"]["uri"],
            format!("retained-{}", "d".repeat(64))
        );
        assert_eq!(retained[0]["manifest"]["retained"], true);
        assert!(retained[0]["publication_run_id"].is_null());
        assert_eq!(
            existing(&store, "repo", "daily", None)
                .await
                .unwrap()
                .unwrap()["status"],
            "ready"
        );
        assert!(
            sqlx::query("DELETE FROM ci_artifact")
                .execute(store.pool())
                .await
                .is_err()
        );
        // A successful run label alone must not disguise a different source.
        sqlx::query("UPDATE ci_run SET sha='wrong'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            collect(&store, &build)
                .await
                .unwrap_err()
                .to_string()
                .contains("revision")
        );
        sqlx::query("UPDATE ci_run SET sha=$1,status='failure'")
            .bind("a".repeat(40))
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            collect(&store, &build)
                .await
                .unwrap_err()
                .to_string()
                .contains("failed")
        );
    }
}
