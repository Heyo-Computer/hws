//! Environment policy selects an existing release. CI's ordinary persisted DAG
//! and managed rollout actions execute it; there is no second rollout engine.
use crate::{dispatch::Dispatcher, plan::Plan, store::Store};
use anyhow::{Result, ensure};
use futures::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Manual,
    Automatic,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Legacy default; new environments put source ownership on each service.
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub workflow_id: String,
    /// Operator-selected credential scope, not tenant deployment authority.
    #[serde(default)]
    pub secret_namespace: Option<String>,
    /// The same bundle must have completed successfully in these environments.
    #[serde(default)]
    pub requires: Vec<String>,
    /// Optional trusted receipt API for a prerequisite hosted by another CI.
    #[serde(default)]
    pub prerequisite_sources: BTreeMap<String, crate::release_receipt::Source>,
    /// Written only by authenticated admission, never accepted from policy input.
    #[serde(default, deserialize_with = "ignore_supplied_receipts")]
    pub prerequisite_receipts: BTreeMap<String, crate::release_receipt::Receipt>,
    /// Promotions sharing a resource must settle before another is admitted.
    /// Scoped to this environment, and frozen with each promotion.
    #[serde(default)]
    pub serialization_group: Option<String>,
    #[serde(default)]
    pub mode: Mode,
    /// Explicit non-production opt-in. Branch candidates remain bound to this
    /// exact environment and are never selected by automatic promotion.
    #[serde(default)]
    pub allow_branch_builds: bool,
    pub network: Option<String>,
    /// Migration switch: old policies remain readable, new admissions fail closed.
    #[serde(default)]
    pub require_verification: bool,
    #[serde(default)]
    pub verification: BTreeMap<String, crate::release_verification::Suite>,
    #[serde(default)]
    pub workflow: String,
    #[serde(default)]
    pub services: BTreeMap<String, Rollout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_observation: Option<crate::controller_rollout::RunnerObservation>,
    #[serde(default)]
    pub service_targets: BTreeMap<String, crate::service_rollout::Target>,
    #[serde(default)]
    pub pooler_targets: BTreeMap<String, crate::pooler_rollout::Target>,
    #[serde(default)]
    pub site_targets: BTreeMap<String, crate::site_rollout::Target>,
    #[serde(default)]
    pub stateful_targets: BTreeMap<String, crate::stateful_rollout::Target>,
    #[serde(default)]
    pub placements: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rollout {
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub mode: Option<Mode>,
    #[serde(default)]
    pub requires: Option<Vec<String>>,
    #[serde(default)]
    pub serialization_group: Option<String>,
    /// Existing CI secrets scope; inherits the environment's legacy scope.
    #[serde(default)]
    pub workflow_id: String,
    #[serde(default)]
    pub secret_namespace: Option<String>,
    pub workflow: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_observation: Option<crate::controller_rollout::RunnerObservation>,
    #[serde(default)]
    pub verification: BTreeMap<String, crate::release_verification::Suite>,
    #[serde(default)]
    pub service_targets: BTreeMap<String, crate::service_rollout::Target>,
    #[serde(default)]
    pub pooler_targets: BTreeMap<String, crate::pooler_rollout::Target>,
    #[serde(default)]
    pub site_targets: BTreeMap<String, crate::site_rollout::Target>,
    #[serde(default)]
    pub stateful_targets: BTreeMap<String, crate::stateful_rollout::Target>,
    #[serde(default)]
    pub placements: BTreeMap<String, String>,
}

fn ignore_supplied_receipts<'de, D: serde::Deserializer<'de>>(deserializer: D)
    -> std::result::Result<BTreeMap<String, crate::release_receipt::Receipt>, D::Error>
{
    serde::de::IgnoredAny::deserialize(deserializer)?;
    Ok(BTreeMap::new())
}

pub(crate) fn select(policy: &Policy, service: Option<&str>) -> Result<(String, Policy)> {
    if policy.services.is_empty() {
        // Legacy workflows are safe only if every deployment consumes the same
        // artifact. The manifest supplies its actual component name at admission.
        let p = plan("legacy", policy)?;
        let mut inputs = std::collections::BTreeSet::new();
        for step in p.jobs.iter().flat_map(|j| &j.steps) {
            if !matches!(step.uses.as_deref(), Some("ci/host-heyvm-maintenance" | "ci/verify-deployment")) {
                inputs.insert((
                    step.with.get("workflow"),
                    step.with.get("artifact"),
                    step.with.get("job"),
                ));
            }
        }
        ensure!(
            inputs.len() == 1,
            "legacy policy must select one service artifact"
        );
        return Ok((service.unwrap_or("").to_owned(), policy.clone()));
    }
    let service = match service {
        Some(s) => s,
        None if policy.services.len() == 1 => policy.services.keys().next().unwrap(),
        None => anyhow::bail!("service is required for a multi-service environment"),
    };
    let rollout = policy
        .services
        .get(service)
        .ok_or_else(|| anyhow::anyhow!("unknown environment service"))?;
    let mut resolved = policy.clone();
    resolved.services.clear();
    if let Some(repository) = &rollout.repository {
        resolved.repository = repository.clone();
    }
    if let Some(mode) = rollout.mode {
        resolved.mode = mode;
    }
    if let Some(requires) = &rollout.requires {
        resolved.requires = requires.clone();
    }
    if rollout.serialization_group.is_some() {
        resolved.serialization_group = rollout.serialization_group.clone();
    }
    if !rollout.workflow_id.is_empty() {
        resolved.workflow_id = rollout.workflow_id.clone();
    }
    if rollout.secret_namespace.is_some() {
        resolved.secret_namespace = rollout.secret_namespace.clone();
    }
    resolved.workflow = rollout.workflow.clone();
    resolved.runner_observation = rollout.runner_observation.clone();
    resolved.verification = rollout.verification.clone();
    resolved.service_targets = rollout.service_targets.clone();
    resolved.pooler_targets = rollout.pooler_targets.clone();
    resolved.site_targets = rollout.site_targets.clone();
    resolved.stateful_targets = rollout.stateful_targets.clone();
    resolved.placements = rollout.placements.clone();
    Ok((service.to_owned(), resolved))
}

fn candidate_service(manifest: &Value, selected: Option<&str>) -> Result<String> {
    let components = manifest["components"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("release has no components"))?;
    ensure!(
        components.len() == 1,
        "promotion requires a singleton service release"
    );
    let service = components.keys().next().unwrap();
    ensure!(!service.is_empty(), "release service is empty");
    ensure!(
        manifest
            .get("service")
            .is_none_or(|s| s.as_str() == Some(service.as_str())),
        "release service identity mismatch"
    );
    ensure!(
        selected.is_none_or(|s| s == service),
        "release belongs to another service"
    );
    Ok(service.clone())
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub environment: String,
    #[serde(default)]
    pub service: Option<String>,
    pub bundle_id: String,
    pub request_id: String,
    #[serde(default)]
    pub recover: bool,
}

/// What `POST /release-promotions` accepts: a retained bundle to deploy, or a
/// trunk revision to deploy, built first if no retained candidate has it.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionRequest {
    pub environment: String,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub bundle_id: Option<String>,
    /// A full commit on the build policy's branch.
    #[serde(default)]
    pub revision: Option<String>,
    pub request_id: String,
    #[serde(default)]
    pub recover: bool,
}

/// Admit a manual promotion. A bundle goes straight to [`admit`]. A revision
/// does too when a ready, retained candidate already has it; otherwise a
/// release build is admitted and the promotion waits for it, and
/// reconciliation admits it once the build is ready (see
/// [`admit_requested`]). Either way the deployment itself is the ordinary
/// promotion, with every check it always had: nothing is built inside one.
pub async fn promote(d: &Dispatcher, request: PromotionRequest, actor: &str) -> Result<Value> {
    match (request.bundle_id, request.revision) {
        (Some(bundle_id), None) => admit(d, Request {
            environment: request.environment, service: request.service, bundle_id,
            request_id: request.request_id, recover: request.recover,
        }, actor, false).await,
        (None, Some(revision)) => admit_revision(d, RevisionRequest {
            environment: request.environment,
            service: request.service.ok_or_else(|| anyhow::anyhow!(
                "service is required; environment-wide deployments are no longer supported"))?,
            revision, request_id: request.request_id, recover: request.recover,
        }, actor).await,
        _ => anyhow::bail!("name exactly one of bundle_id or revision"),
    }
}

struct RevisionRequest {
    environment: String,
    service: String,
    revision: String,
    request_id: String,
    recover: bool,
}

async fn admit_revision(d: &Dispatcher, request: RevisionRequest, actor: &str) -> Result<Value> {
    ensure!(
        d.config.release_service_environments_enabled,
        "service promotions are disabled until all original executors are retired"
    );
    ensure!(!request.recover, "recovery names the bundle it recovers, not a revision");
    ensure!(
        !request.request_id.is_empty() && request.request_id.len() <= 128,
        "promotion request_id requires 1..128 characters"
    );
    let revision = request.revision.to_ascii_lowercase();
    ensure!(
        revision.len() == 40 && revision.bytes().all(|b| b.is_ascii_hexdigit()),
        "revision must be a full 40-character commit"
    );
    if let Some(saved) = requested(&d.store, &request.environment, &request.service, &request.request_id).await? {
        ensure!(saved["revision"] == revision.as_str(), "request_id already selects another revision");
        return Ok(saved);
    }
    let configured = policies(d.config.release_environments.as_deref())?;
    let policy = configured
        .get(&request.environment)
        .ok_or_else(|| anyhow::anyhow!("unknown environment"))?;
    ensure!(
        service_names(d, policy)?.contains(&request.service),
        "unknown environment service"
    );
    let (_, resolved) = select(policy, Some(&request.service))?;
    let now = |bundle_id: String| Request {
        environment: request.environment.clone(), service: Some(request.service.clone()),
        bundle_id, request_id: request.request_id.clone(), recover: false,
    };
    // One request at a time decides whether this service needs a build, across
    // CI processes: two that both saw none open would each start one. The lock
    // lives as long as this transaction, which writes nothing.
    let mut admission = d.store.pool().begin().await?;
    ensure!(
        lock_requests(&mut admission, &request.environment, &request.service).await?,
        "another deployment of this service is being requested; refresh before retrying"
    );
    let open = building(&d.store, &request.environment, &request.service).await?;
    if let Some(mut same) = open.iter().find(|r| r["revision"] == revision.as_str()).cloned() {
        // Asked for again under a new request id: follow the one under way.
        same["joined"] = json!(true);
        return Ok(same);
    }
    if let Some(bundle_id) = ready_at(&d.store, &resolved.repository, &request.service, &revision).await? {
        return admit(d, now(bundle_id), actor, false).await;
    }
    if let Some(other) = open.first() {
        anyhow::bail!(
            "revision {} is already being built for {}/{}; cancel it or let it finish first",
            other["revision"].as_str().unwrap_or("unknown"), request.environment, request.service
        );
    }
    // Scoped to the request, so a failed build never blocks a later request
    // for the same revision, and a retried request never builds twice.
    let key = hex::encode(Sha256::digest(request.request_id.as_bytes()));
    let build = crate::release_build::admit(d, crate::release_build::Request {
        repository: resolved.repository.clone(),
        name: format!("release-{}-{}-{}", request.service, &revision[..12], &key[..8]),
        revision: Some(revision.clone()),
        service: Some(request.service.clone()),
        branch: None,
        import: None,
    }, actor).await?;
    let build_id = build["id"].as_str().ok_or_else(|| anyhow::anyhow!("release build has no id"))?;
    if build["status"] == "ready" {
        // Reused: an identical, already retained build.
        if let Some(bundle_id) = bundle_of(&d.store, build_id).await? {
            return admit(d, now(bundle_id), actor, false).await;
        }
    }
    sqlx::query("INSERT INTO ci_release_promotion_request(environment,service,request_id,revision,build_id,actor)
        VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
        .bind(&request.environment).bind(&request.service).bind(&request.request_id)
        .bind(&revision).bind(build_id).bind(actor)
        .execute(d.store.pool()).await?;
    let saved = requested(&d.store, &request.environment, &request.service, &request.request_id).await?
        .ok_or_else(|| anyhow::anyhow!("promotion request was not recorded"))?;
    ensure!(saved["revision"] == revision.as_str(), "request_id already selects another revision");
    Ok(saved)
}

/// A recorded revision request, as the API reports it.
async fn requested(store: &Store, environment: &str, service: &str, request_id: &str) -> Result<Option<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT to_jsonb(r) || jsonb_build_object('build_status',b.status,'build_error',b.error)
         FROM ci_release_promotion_request r JOIN ci_release_build b ON b.id=r.build_id
         WHERE r.environment=$1 AND r.service=$2 AND r.request_id=$3")
        .bind(environment).bind(service).bind(request_id)
        .fetch_optional(store.pool()).await?)
}

/// Take the per-service turn to admit a revision request, or report that
/// somebody else has it. Never waits: admission fetches source from Git.
async fn lock_requests(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, environment: &str, service: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(serde_json::to_string(&("release-request", environment, service))?)
        .fetch_one(&mut **tx).await?)
}

/// Revision requests of a service that have not started deploying, oldest first.
async fn building(store: &Store, environment: &str, service: &str) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT to_jsonb(r) || jsonb_build_object('build_status',b.status,'build_error',b.error)
         FROM ci_release_promotion_request r JOIN ci_release_build b ON b.id=r.build_id
         WHERE r.environment=$1 AND r.service=$2 AND r.status='building' ORDER BY r.created_at")
        .bind(environment).bind(service).fetch_all(store.pool()).await?)
}

/// What `POST /release-cancellations` accepts: the revision request to stop.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub environment: String,
    pub service: String,
    pub request_id: String,
}

/// Stop a revision request before it deploys, and the build it was waiting for.
///
/// Only a request still waiting can be cancelled. Once its promotion exists,
/// hosts may already be changing, and stopping that is a decision about the
/// rollout's own run. [`persist`] locks the same row, so exactly one of the
/// two wins. Repeating a cancellation finishes stopping the build.
pub async fn cancel(store: &Store, request: CancelRequest, actor: &str) -> Result<Value> {
    let mut tx = store.pool().begin().await?;
    let row = sqlx::query("SELECT status,build_id FROM ci_release_promotion_request
        WHERE environment=$1 AND service=$2 AND request_id=$3 FOR UPDATE")
        .bind(&request.environment).bind(&request.service).bind(&request.request_id)
        .fetch_optional(&mut *tx).await?
        .ok_or_else(|| anyhow::anyhow!("unknown revision request"))?;
    match row.get::<&str, _>("status") {
        "building" => {
            let run: Option<String> = sqlx::query_scalar("SELECT run_id FROM ci_release_service_promotion
                WHERE environment=$1 AND service=$2 AND request_id=$3")
                .bind(&request.environment).bind(&request.service).bind(&request.request_id)
                .fetch_optional(&mut *tx).await?;
            if let Some(run) = run {
                anyhow::bail!("this revision is already deploying in run {run}");
            }
            sqlx::query("UPDATE ci_release_promotion_request SET status='cancelled',error=$4,updated_at=now()
                WHERE environment=$1 AND service=$2 AND request_id=$3")
                .bind(&request.environment).bind(&request.service).bind(&request.request_id)
                .bind(format!("cancelled by {actor}")).execute(&mut *tx).await?;
        }
        "cancelled" => {}
        "admitted" => anyhow::bail!("this revision is already past its build and was handed to a deployment"),
        other => anyhow::bail!("this request has already {other}"),
    }
    let build_id: String = row.get("build_id");
    // Only runs started for a release build, and only if nobody else waits for it.
    let runs: Vec<String> = sqlx::query_scalar("SELECT r.id FROM ci_release_build_run m
        JOIN ci_release_build b ON b.id=m.build_id JOIN ci_run r ON r.id=m.run_id
        WHERE m.build_id=$1 AND b.status='building' AND r.source='release-build'
        AND NOT EXISTS(SELECT 1 FROM ci_release_promotion_request o WHERE o.build_id=b.id AND o.status='building')")
        .bind(&build_id).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    for run in runs {
        store.cancel_run(&run).await?;
    }
    requested(store, &request.environment, &request.service, &request.request_id).await?
        .ok_or_else(|| anyhow::anyhow!("unknown revision request"))
}

/// Revision requests still building, and those that failed or were cancelled
/// in the last day, each with the CI runs of its build.
async fn open_requests(store: &Store, environment: &str, service: &str) -> Result<Value> {
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(r) || jsonb_build_object('build_status',b.status,'cancellable',r.status='building',
            'runs',(SELECT coalesce(jsonb_agg(m.run_id ORDER BY m.workflow_path),'[]') FROM ci_release_build_run m WHERE m.build_id=b.id))
         FROM ci_release_promotion_request r JOIN ci_release_build b ON b.id=r.build_id
         WHERE r.environment=$1 AND r.service=$2
         AND (r.status='building' OR (r.status IN ('failed','cancelled') AND r.updated_at > now() - interval '1 day'))
         ORDER BY r.created_at DESC LIMIT 20")
        .bind(environment).bind(service).fetch_all(store.pool()).await?;
    Ok(json!(rows))
}

/// The newest ready, retained, trunk candidate of `service` built from exactly
/// `revision`. Branch candidates never qualify.
async fn ready_at(store: &Store, repository: &str, service: &str, revision: &str) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT c.id FROM ci_release_bundle c JOIN ci_release_build b ON b.id=c.build_id
        WHERE c.repository=$1 AND b.status='ready' AND c.manifest->>'retained'='true'
        AND c.manifest->>'version'='2' AND lower(c.manifest->>'revision')=$3
        AND jsonb_typeof(c.manifest->'components')='object'
        AND (SELECT count(*) FROM jsonb_object_keys(CASE WHEN jsonb_typeof(c.manifest->'components')='object' THEN c.manifest->'components' ELSE '{}'::jsonb END))=1
        AND c.manifest->'components' ? $2
        AND (NOT c.manifest ? 'service' OR c.manifest->>'service'=$2)
        ORDER BY b.created_at DESC,b.id DESC LIMIT 1",
    )
    .bind(repository)
    .bind(service)
    .bind(revision)
    .fetch_optional(store.pool())
    .await?)
}

async fn bundle_of(store: &Store, build_id: &str) -> Result<Option<String>> {
    Ok(sqlx::query_scalar("SELECT id FROM ci_release_bundle WHERE build_id=$1")
        .bind(build_id).fetch_optional(store.pool()).await?)
}

/// Admit the promotions that were waiting for their builds. A build that
/// failed fails its request; a ready one is admitted as an ordinary manual
/// promotion by the actor who asked. A busy environment waits for the next
/// pass; any other refusal is final and recorded, so nothing retries forever.
pub(crate) async fn admit_requested(d: &Dispatcher) -> Result<()> {
    settle_requests(
        &d.store,
        |environment, service| async move { environment_busy(d, &environment, &service).await },
        |request, actor| async move { admit(d, request, &actor, false).await },
    )
    .await
}

async fn settle_requests<B, BF, A, AF>(store: &Store, busy: B, admit: A) -> Result<()>
where
    B: Fn(String, String) -> BF,
    BF: std::future::Future<Output = Result<bool>>,
    A: Fn(Request, String) -> AF,
    AF: std::future::Future<Output = Result<Value>>,
{
    let rows = sqlx::query(
        "SELECT r.environment,r.service,r.request_id,r.build_id,r.actor,b.status AS build_status,b.error AS build_error
         FROM ci_release_promotion_request r JOIN ci_release_build b ON b.id=r.build_id
         WHERE r.status='building' ORDER BY r.created_at LIMIT 50")
        .fetch_all(store.pool()).await?;
    for row in rows {
        let environment: String = row.get("environment");
        let service: String = row.get("service");
        let request_id: String = row.get("request_id");
        let settle = |status: &'static str, run: Option<String>, error: Option<String>| {
            sqlx::query("UPDATE ci_release_promotion_request SET status=$4,run_id=$5,error=$6,updated_at=now()
                WHERE environment=$1 AND service=$2 AND request_id=$3 AND status='building'")
                .bind(environment.clone()).bind(service.clone()).bind(request_id.clone())
                .bind(status).bind(run).bind(error)
                .execute(store.pool())
        };
        match row.get::<&str, _>("build_status") {
            "building" => continue,
            "ready" => {}
            other => {
                let error = row.get::<Option<String>, _>("build_error")
                    .unwrap_or_else(|| format!("release build {other}"));
                settle("failed", None, Some(format!("release build failed: {error}"))).await?;
                continue;
            }
        }
        let Some(bundle_id) = bundle_of(store, row.get("build_id")).await? else {
            settle("failed", None, Some("release build is ready but retained no bundle".into())).await?;
            continue;
        };
        if busy(environment.clone(), service.clone()).await? {
            continue;
        }
        match admit(Request {
            environment: environment.clone(), service: Some(service.clone()), bundle_id,
            request_id: request_id.clone(), recover: false,
        }, row.get("actor")).await {
            Ok(value) => {
                settle("admitted", value["run_id"].as_str().map(str::to_string), None).await?;
            }
            Err(error) if error.downcast_ref::<sqlx::Error>().is_some() => return Err(error),
            Err(error) => {
                settle("failed", None, Some(error.to_string())).await?;
            }
        }
    }
    Ok(())
}

/// Whether a promotion of `service` in `environment` would be refused only
/// because another deployment is still running there or in its group.
async fn environment_busy(d: &Dispatcher, environment: &str, service: &str) -> Result<bool> {
    let configured = policies(d.config.release_environments.as_deref())?;
    let Some(policy) = configured.get(environment) else { return Ok(false) };
    let Ok((_, resolved)) = select(policy, Some(service)) else { return Ok(false) };
    let active: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_release_service_environment
        WHERE name=$1 AND service=$2 AND active_run IS NOT NULL)")
        .bind(environment).bind(service).fetch_one(d.store.pool()).await?;
    if active {
        return Ok(true);
    }
    let Some(group) = &resolved.serialization_group else { return Ok(false) };
    Ok(sqlx::query_scalar("SELECT EXISTS(
        SELECT 1 FROM ci_release_service_environment e
        JOIN ci_release_service_promotion p ON p.run_id=e.active_run
        WHERE e.name=$1 AND p.policy->>'serialization_group'=$2)")
        .bind(environment).bind(group).fetch_one(d.store.pool()).await?)
}

pub fn policies(raw: Option<&str>) -> Result<BTreeMap<String, Policy>> {
    let policies: BTreeMap<String, Policy> = match raw {
        Some(raw) => serde_yaml::from_str(raw)?,
        None => BTreeMap::new(),
    };
    for (name, policy) in &policies {
        ensure!(
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "environment name requires ASCII letters, digits, '-' or '_'"
        );
        if policy.services.is_empty() {
            ensure!(
                !policy.repository.is_empty(),
                "environment requires repository"
            );
            ensure!(
                !policy.workflow_id.is_empty(),
                "environment requires workflow scope"
            );
            // Historical workflows may deploy several components. Singleton
            // selection is an admission rule, not a startup/history rule.
            plan(name, policy)?;
        } else {
            ensure!(
                policy.workflow.is_empty()
                    && policy.runner_observation.is_none()
                    && policy.service_targets.is_empty()
                    && policy.pooler_targets.is_empty()
                    && policy.site_targets.is_empty()
                    && policy.stateful_targets.is_empty()
                    && policy.verification.is_empty()
                    && policy.placements.is_empty(),
                "do not mix legacy rollout and services"
            );
            for service in policy.services.keys() {
                ensure!(
                    !service.is_empty() && service.len() <= 128,
                    "invalid service name"
                );
                let (_, resolved) = select(policy, Some(service))?;
                ensure!(
                    !resolved.repository.is_empty(),
                    "service requires repository"
                );
                ensure!(
                    !resolved.workflow_id.is_empty(),
                    "service requires workflow scope"
                );
                plan(name, &resolved)?;
            }
        }
        let services: Vec<Option<&str>> = if policy.services.is_empty() {
            vec![None]
        } else {
            policy.services.keys().map(|s| Some(s.as_str())).collect()
        };
        for service in services {
            let resolved = match service {
                Some(service) => select(policy, Some(service))?.1,
                None => policy.clone(),
            };
            let mut pending = resolved.requires.clone();
            for (prerequisite, source) in &resolved.prerequisite_sources {
                ensure!(resolved.requires.contains(prerequisite), "receipt source must name a prerequisite");
                source.validate()?;
            }
            let mut visited = std::collections::BTreeSet::new();
            while let Some(dependency) = pending.pop() {
                ensure!(dependency != *name, "environment prerequisite cycle");
                if !visited.insert(dependency.clone()) {
                    continue;
                }
                if resolved.prerequisite_sources.contains_key(&dependency) {
                    continue;
                }
                let prerequisite = policies
                    .get(&dependency)
                    .ok_or_else(|| anyhow::anyhow!("unknown prerequisite {dependency}"))?;
                let prerequisite = if prerequisite.services.is_empty() {
                    prerequisite.clone()
                } else {
                    select(prerequisite, service)?.1
                };
                ensure!(
                    crate::repos::same_repo(&resolved.repository, &prerequisite.repository),
                    "prerequisite must use the same repository"
                );
                pending.extend(prerequisite.requires.clone());
            }
        }
    }
    Ok(policies)
}

fn plan(name: &str, policy: &Policy) -> Result<Plan> {
    if let Some(namespace) = &policy.secret_namespace {
        ensure!(crate::tenancy::valid_namespace(namespace), "invalid promotion secret namespace");
    }
    if let Some(group) = &policy.serialization_group {
        ensure!(
            !group.is_empty() && group.len() <= 128
                && group.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "serialization group requires 1..128 ASCII letters, digits, '-' or '_'"
        );
    }
    let wf = crate::workflow::Workflow::parse(&format!("@environment/{name}"), &policy.workflow)?;
    ensure!(
        wf.on == ["promotion"],
        "environment workflow must use only on: promotion"
    );
    let mut plan = Plan::build(&wf)?;
    ensure!(!plan.jobs.is_empty(), "promotion needs deployment jobs");
    if let Some(obs) = &policy.runner_observation {
        ensure!(plan.jobs.iter().flat_map(|job| &job.steps).any(|step| step.uses.as_deref() == Some("ci/deploy-controller")),
            "runner_observation requires ci/deploy-controller");
        obs.validate()?;
    }
    let mut previous = None;
    for job in &plan.jobs {
        ensure!(
            job.key == job.base_id
                && job.condition.is_none()
                && !job.continue_on_error
                && !job.steps.is_empty(),
            "promotion jobs must be unconditional, non-matrix and must not tolerate errors"
        );
        ensure!(
            job.needs == previous.into_iter().collect::<Vec<_>>(),
            "promotion jobs must form one sequential chain; finish a region before changing the next"
        );
        previous = Some(job.base_id.clone());
        for step in &job.steps {
            ensure!(
                step.condition.is_none() && !step.continue_on_error && step.run.is_none(),
                "promotion steps must be unconditional rollout actions, not shell builds"
            );
            ensure!(
                matches!(
                    step.uses.as_deref(),
                    Some(
                        "ci/rollout-service"
                            | "ci/rollout-pooler"
                            | "ci/rollout-site"
                            | "ci/rollout-stateful-service"
                            | "ci/rollout-host-app-lb"
                            | "ci/rollout-host-heyvmd"
                            | "ci/rollout-host-heyvm"
                            | "ci/promote-service-archive"
                            | "ci/host-heyvm-maintenance"
                            | "ci/deploy-controller"
                    )
                ),
                "promotion action must consume an existing bundle; merge, build and bootstrap are not allowed"
            );
        }
    }
    ensure!(
        policy
            .placements
            .keys()
            .all(|id| plan.jobs.iter().any(|j| &j.base_id == id)),
        "unknown promotion placement job"
    );
    ensure!(policy.verification.keys().all(|key| plan.jobs.iter().any(|j| &j.key == key)),
        "verification names an unknown deployment job");
    // Separate jobs are necessary: host maintenance hands its whole job to a
    // reconciler, so appending a step there would silently skip verification.
    let mut jobs = Vec::new();
    let mut previous = None;
    for mut job in plan.jobs {
        job.needs = previous.into_iter().collect();
        previous = Some(job.key.clone());
        let suite = policy.verification.get(&job.key);
        jobs.push(job.clone());
        if let Some(suite) = suite {
            suite.validate()?;
            job.key = format!("verify-{}", job.key);
            ensure!(!wf.jobs.iter().any(|(key, _)| key == &job.key), "verification job name collides with deployment job");
            job.base_id = job.key.clone();
            job.display = job.key.clone();
            job.needs = previous.into_iter().collect();
            previous = Some(job.key.clone());
            job.outputs.clear();
            job.timeout = std::time::Duration::from_secs(if suite.runtime.is_some() { 180 } else { 60 });
            job.steps = vec![serde_json::from_value(json!({
                "uses":"ci/verify-deployment", "with":{"suite":serde_json::to_string(suite)?}
            }))?];
            jobs.push(job);
        }
    }
    plan.jobs = jobs;
    Ok(plan)
}

fn fully_verified(policy: &Policy, plan: &Plan) -> bool {
    plan.jobs.iter()
        .filter(|j| j.steps[0].uses.as_deref() != Some("ci/verify-deployment"))
        .all(|j| policy.verification.contains_key(&j.key))
}

fn verification_ready(policy: &Policy, plan: &Plan) -> Result<()> {
    ensure!(!policy.require_verification || fully_verified(policy, plan),
        "post-deployment verification must be configured for every deployment job before promotion");
    Ok(())
}

async fn bundle(store: &Store, id: &str) -> Result<Value> {
    let row = sqlx::query("SELECT c.manifest,c.manifest_sha256,c.repository,b.git_ref,b.status,b.policy FROM ci_release_bundle c
        JOIN ci_release_build b ON b.id=c.build_id WHERE c.id=$1").bind(id).fetch_optional(store.pool()).await?
        .ok_or_else(|| anyhow::anyhow!("release is not a retained build bundle"))?;
    let manifest: Value = row.get("manifest");
    ensure!(
        row.get::<&str, _>("status") == "ready"
            && matches!(manifest["version"].as_u64(), Some(2 | 3))
            && manifest["retained"] == true,
        "release build is not ready and retained"
    );
    ensure!(
        hex::encode(Sha256::digest(serde_json::to_vec(&manifest)?))
            == row.get::<String, _>("manifest_sha256"),
        "release manifest integrity mismatch"
    );
    ensure!(
        manifest["repository"].as_str() == Some(row.get::<&str, _>("repository")),
        "release repository mismatch"
    );
    let policy: Value = row.get("policy");
    ensure!(manifest["branch"] == policy["branch"], "release branch provenance mismatch");
    ensure!((manifest["version"] == 3) == !manifest["branch"].is_null(),
        "branch releases require version 3 provenance");
    if !manifest["branch"].is_null() {
        let branch: crate::release_build::Branch = serde_json::from_value(manifest["branch"].clone())?;
        ensure!(branch.git_ref == row.get::<String, _>("git_ref"), "release branch ref mismatch");
    }
    Ok(json!({"manifest":manifest,"git_ref":row.get::<String,_>("git_ref")}))
}

fn authorize_branch(manifest: &Value, environment: &str, policy: &Policy, automatic: bool) -> Result<()> {
    if manifest["branch"].is_null() {
        ensure!(manifest["version"] != 3, "branch provenance is missing");
        return Ok(());
    }
    let branch: crate::release_build::Branch = serde_json::from_value(manifest["branch"].clone())?;
    ensure!(manifest["version"] == 3 && policy.allow_branch_builds
        && branch.environment == environment && !automatic,
        "branch candidate is restricted to manual promotion in its authorized testing environment");
    Ok(())
}

/// An admitted promotion is its own provenance, never a fabricated Git receipt.
pub async fn bundle_for_run(store: &Store, run_id: &str) -> Result<Option<Value>> {
    let promotion =
        sqlx::query("SELECT bundle_id,service,environment,policy FROM ci_release_service_promotion WHERE run_id=$1")
            .bind(run_id)
            .fetch_optional(store.pool())
            .await?;
    let Some(promotion) = promotion else {
        let historical: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_release_promotion WHERE run_id=$1)")
                .bind(run_id)
                .fetch_one(store.pool())
                .await?;
        ensure!(
            !historical,
            "legacy bundled deployments are archived and cannot execute; select a service release"
        );
        return Ok(None);
    };
    let id: String = promotion.get("bundle_id");
    let value = bundle(store, &id).await?;
    if !value["manifest"]["branch"].is_null() {
        let policy: Policy = serde_json::from_value(promotion.get("policy"))?;
        authorize_branch(&value["manifest"], promotion.get("environment"), &policy, false)?;
    }
    let service: &str = promotion.get("service");
    candidate_service(&value["manifest"], Some(service))?;
    let run = store
        .get_run(run_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing promotion run"))?;
    ensure!(
        value["manifest"]["revision"].as_str() == Some(&run.sha)
            && value["manifest"]["repository"].as_str() == Some(&run.repo_url),
        "promotion source differs from its release"
    );
    Ok(Some(value))
}

pub fn artifact(
    manifest: &Value,
    workflow: &str,
    name: &str,
    producer: Option<&str>,
) -> Result<crate::artifacts::StoredArtifact> {
    let components = manifest["components"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("release has no components"))?;
    let matches = components
        .values()
        .filter(|a| {
            a["workflow"] == workflow
                && a["name"] == name
                && producer.is_none_or(|job| a["job"] == job)
        })
        .collect::<Vec<_>>();
    ensure!(
        matches.len() == 1,
        "release component is missing or ambiguous: {workflow}:{name}"
    );
    let a: crate::release_catalog::Artifact = serde_json::from_value(matches[0].clone())?;
    ensure!(
        a.sink == "artifacts"
            && a.size_bytes > 0
            && a.sha256.len() == 64
            && a.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "release artifact identity is invalid"
    );
    Ok(crate::artifacts::StoredArtifact {
        sink: "artifacts",
        digest: Some(a.sha256),
        size_bytes: a.size_bytes,
        uri: a.uri,
        public_url: None,
    })
}

pub async fn admit(
    d: &Dispatcher,
    mut request: Request,
    actor: &str,
    automatic: bool,
) -> Result<Value> {
    ensure!(
        d.config.release_service_environments_enabled,
        "service promotions are disabled until all original executors are retired"
    );
    ensure!(
        request.service.is_some(),
        "service is required; environment-wide deployments are no longer supported"
    );
    let _admission = d
        .executor
        .admission_permit()
        .await
        .map_err(anyhow::Error::msg)?;
    ensure!(
        !request.request_id.is_empty() && request.request_id.len() <= 128,
        "promotion request_id requires 1..128 characters"
    );
    let configured = policies(d.config.release_environments.as_deref())?;
    let policy = configured
        .get(&request.environment)
        .ok_or_else(|| anyhow::anyhow!("unknown environment"))?;
    let (selected, mut policy) = select(policy, request.service.as_deref())?;
    let selected = if configured[&request.environment].services.is_empty() {
        let names = service_names(d, &policy)?;
        ensure!(
            selected.is_empty() || selected == names[0],
            "unknown legacy environment service"
        );
        names[0].clone()
    } else {
        selected
    };
    policy.mode = effective_mode(&d.store, &request.environment, &selected, policy.mode).await?;
    ensure!(!automatic || policy.mode == Mode::Automatic, "environment requires manual promotion");
    let bundle = bundle(&d.store, &request.bundle_id).await?;
    authorize_branch(&bundle["manifest"], &request.environment, &policy, automatic)?;
    if bundle["manifest"]["branch"].is_null() {
        let builds = crate::release_build::policies(d.config.release_builds.as_deref())?;
        let trunk = builds.iter()
            .find(|(repository, _)| crate::repos::same_repo(repository, &policy.repository))
            .map(|(_, build)| build.git_ref.as_str());
        ensure!(trunk.is_some() && bundle["git_ref"].as_str() == trunk,
            "release candidate is not from the configured deployment trunk");
    }
    request.service = Some(candidate_service(
        &bundle["manifest"],
        (!selected.is_empty()).then_some(selected.as_str()),
    )?);
    ensure!(
        crate::repos::same_repo(
            &policy.repository,
            bundle["manifest"]["repository"].as_str().unwrap_or("")
        ),
        "release repository does not own this environment"
    );
    let mut plan = plan(&request.environment, &policy)?;
    verification_ready(&policy, &plan)?;
    if !request.recover && !policy.prerequisite_sources.is_empty() {
        let credentials = d.secrets.resolve_for(policy.secret_namespace.as_deref().unwrap_or(""),
            &policy.workflow_id, &request.environment).await?;
        let service = request.service.as_deref().unwrap();
        for (environment, source) in &policy.prerequisite_sources {
            let token = credentials.secrets.get(&source.token_secret)
                .ok_or_else(|| anyhow::anyhow!("missing prerequisite receipt credential"))?;
            let selection = crate::release_receipt::Selection {
                environment: environment.clone(), service: service.into(),
                repository: bundle["manifest"]["repository"].as_str().unwrap().into(),
                revision: bundle["manifest"]["revision"].as_str().unwrap_or("").into(),
                artifact_sha256: bundle["manifest"]["components"][service]["sha256"].as_str()
                    .ok_or_else(|| anyhow::anyhow!("release artifact digest missing"))?.into(),
            };
            let receipt = crate::release_receipt::fetch(source, token, &selection).await?;
            policy.prerequisite_receipts.insert(environment.clone(), receipt);
        }
    }
    // Prove every input exists before admitting any deployment job.
    for job in &plan.jobs {
        for step in &job.steps {
            if !matches!(step.uses.as_deref(), Some("ci/host-heyvm-maintenance" | "ci/verify-deployment")) {
                let field = |key: &str| {
                    step.with
                        .get(key)
                        .filter(|v| !v.is_empty() && !v.contains("${{"))
                        .ok_or_else(|| anyhow::anyhow!("promotion requires literal with.{key}"))
                };
                artifact(
                    &bundle["manifest"],
                    field("workflow")?,
                    field("artifact")?,
                    if step.uses.as_deref() == Some("ci/promote-service-archive") {
                        step.with.get("job").map(String::as_str)
                    } else {
                        None
                    },
                )?;
            }
        }
    }
    let target_policy = crate::release_policy::Policy {
        workflow_path: plan.workflow_path.clone(),
        workflow: policy.workflow.clone(),
        namespace: None,
        submission_mode: Default::default(),
        service_deployments: vec![crate::release_policy::ServiceDeploymentScope {
            environment: request.environment.clone(),
            service: candidate_service(&bundle["manifest"], request.service.as_deref())?,
            obligations: plan
                .jobs
                .iter()
                .flat_map(|job| {
                    (0..job.steps.len()).map(move |step| {
                        crate::release_policy::ServiceDeploymentObligation {
                            job: job.key.clone(),
                            step,
                        }
                    })
                })
                .collect(),
        }],
        service_targets: policy.service_targets.clone(),
        pooler_targets: policy.pooler_targets.clone(),
        site_targets: policy.site_targets.clone(),
        stateful_targets: policy.stateful_targets.clone(),
        placements: policy.placements.clone(),
    };
    plan = crate::release_policy::prepare_plan(d, &policy.repository, &target_policy, plan).await?;
    d.assign_network(&mut plan, policy.network.as_deref(), &mut Vec::new())?;
    for job in &mut plan.jobs {
        job.controller_execution = crate::dispatch::controller_promotion(job);
    }
    let source: Vec<u8> = sqlx::query_scalar(
        "SELECT s.descriptor FROM ci_release_build_run m JOIN ci_run_source s ON s.run_id=m.run_id
        WHERE m.build_id=$1
        UNION ALL SELECT descriptor FROM ci_release_import WHERE build_id=$1 LIMIT 1",
    )
    .bind(bundle["manifest"]["build_id"].as_str())
    .fetch_one(d.store.pool())
    .await?;
    let value = persist(
        &d.store, &request, &policy, &bundle, &plan, &source, actor, automatic,
    )
    .await?;
    if let Err(error) = d.advance_run(value["run_id"].as_str().unwrap()).await {
        tracing::warn!(%error, "promotion scheduling deferred to existing run recovery");
    }
    Ok(value)
}

async fn persist(
    store: &Store,
    request: &Request,
    policy: &Policy,
    bundle: &Value,
    plan: &Plan,
    source: &[u8],
    actor: &str,
    automatic: bool,
) -> Result<Value> {
    authorize_branch(&bundle["manifest"], &request.environment, policy, automatic)?;
    ensure!(
        request.service.is_some(),
        "service is required; refusing an unscoped legacy retry"
    );
    let service = candidate_service(&bundle["manifest"], request.service.as_deref())?;
    let mut tx = store.pool().begin().await?;
    if let Some(group) = &policy.serialization_group {
        // Cross-service admission must be atomic across CI processes. The
        // transaction lock protects admission only; durable active_run rows
        // keep the group occupied across restarts until reconciliation settles it.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(serde_json::to_string(&("release-group", &request.environment, group))?)
            .execute(&mut *tx).await?;
    }
    let repository = bundle["manifest"]["repository"].as_str().unwrap();
    sqlx::query("INSERT INTO ci_release_service_environment(name,repository,service) VALUES($1,$2,$3) ON CONFLICT(name,service) DO NOTHING")
        .bind(&request.environment).bind(repository).bind(&service).execute(&mut *tx).await?;
    // Serialize changes to one environment, not CI execution across regions.
    let env = sqlx::query(
        "SELECT * FROM ci_release_service_environment WHERE name=$1 AND service=$2 FOR UPDATE",
    )
    .bind(&request.environment)
    .bind(&service)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        env.get::<&str, _>("repository") == repository,
        "environment repository changed"
    );
    if let Some(saved) = sqlx::query_scalar::<_, Value>(
        "SELECT to_jsonb(p) FROM ci_release_service_promotion p WHERE environment=$1 AND request_id=$2 AND service=$3",
    )
    .bind(&request.environment)
    .bind(&request.request_id)
    .bind(&service)
    .fetch_optional(&mut *tx)
    .await?
    {
        ensure!(
            saved["bundle_id"] == request.bundle_id,
            "request_id already selects another release"
        );
        return Ok(json!({"run_id":saved["run_id"],"environment":request.environment,
            "service":service,"bundle_id":request.bundle_id,"request_id":request.request_id}));
    }
    // The revision request this promotion fulfils, if any. The lock settles a
    // race with `cancel`: a cancelled request must never deploy.
    let asked: Option<String> = sqlx::query_scalar("SELECT status FROM ci_release_promotion_request
        WHERE environment=$1 AND service=$2 AND request_id=$3 FOR UPDATE")
        .bind(&request.environment).bind(&service).bind(&request.request_id)
        .fetch_optional(&mut *tx).await?;
    ensure!(asked.as_deref() != Some("cancelled"), "this revision request was cancelled");
    if let Some(group) = &policy.serialization_group {
        let busy: bool = sqlx::query_scalar("SELECT EXISTS(
            SELECT 1 FROM ci_release_service_environment e
            JOIN ci_release_service_promotion p ON p.run_id=e.active_run
            WHERE e.name=$1 AND p.policy->>'serialization_group'=$2)")
            .bind(&request.environment).bind(group).fetch_one(&mut *tx).await?;
        ensure!(!busy, "serialization group {group} has a deployment in progress");
    }
    let ordinary_active: bool = sqlx::query_scalar("SELECT EXISTS(
        SELECT 1 FROM ci_release_service_deployment WHERE environment=$1 AND service=$2
        AND source='ordinary' AND status='running')")
        .bind(&request.environment).bind(&service).fetch_one(&mut *tx).await?;
    ensure!(!ordinary_active, "ordinary service deployment must settle before promotion");
    // Historical unscoped work must settle before a new service-scoped run
    // can safely begin. Do not attribute its current/previous/hold to a service.
    let legacy_active: Option<Option<String>> = sqlx::query_scalar(
        "SELECT active_run FROM ci_release_environment WHERE name=$1 FOR UPDATE",
    )
    .bind(&request.environment)
    .fetch_optional(&mut *tx)
    .await?;
    ensure!(
        legacy_active.flatten().is_none(),
        "legacy environment deployment must settle first"
    );
    ensure!(
        env.get::<Option<String>, _>("active_run").is_none(),
        "environment already has a deployment in progress"
    );
    ensure!(
        !automatic || !env.get::<bool, _>("automation_held"),
        "environment automation is held"
    );
    let mode = env.get::<Option<String>, _>("deployment_mode")
        .map(|value| serde_json::from_value::<Mode>(json!(value))).transpose()?.unwrap_or(policy.mode);
    ensure!(!automatic || mode == Mode::Automatic, "environment requires manual promotion");
    if automatic && request.environment == "stage" {
        // Recheck under the same lock as settlement. A replacement build of
        // the failed revision or a stale selection is not a new candidate.
        let eligible: Option<bool> = sqlx::query_scalar("WITH latest AS (
            SELECT status,automatic,bundle_id FROM ci_release_service_deployment
            WHERE environment=$1 AND service=$2 AND completed_at IS NOT NULL AND status<>'skipped'
            ORDER BY completed_at DESC,effect_key DESC,created_at,id LIMIT 1)
            SELECT EXISTS(SELECT 1 FROM ci_release_bundle old JOIN ci_release_build prior ON prior.id=old.build_id
                JOIN ci_release_bundle candidate ON candidate.id=$3 JOIN ci_release_build next ON next.id=candidate.build_id
                WHERE old.id=latest.bundle_id AND prior.revision<>next.revision
                AND next.created_at>prior.created_at AND next.git_ref=prior.git_ref AND next.status='ready')
            FROM latest WHERE status='failure' AND automatic")
            .bind(&request.environment).bind(&service).bind(&request.bundle_id)
            .fetch_optional(&mut *tx).await?;
        if let Some(newer) = eligible {
            ensure!(newer, "failed staging promotion requires a newer revision on the same ref");
            ensure!(fully_verified(policy, plan),
                "failed staging promotion requires verification enabled for every deployment job");
        }
    }
    if request.recover {
        ensure!(!automatic, "recovery must be requested manually");
        ensure!(
            env.get::<Option<String>, _>("current_bundle").as_deref()
                == Some(request.bundle_id.as_str()),
            "recovery must restore the last complete successful release"
        );
        let failed: bool = sqlx::query_scalar("SELECT coalesce((SELECT status IN ('failure','cancelled') FROM ci_release_service_deployment WHERE environment=$1 AND service=$2 AND completed_at IS NOT NULL AND status<>'skipped' ORDER BY completed_at DESC,effect_key DESC,created_at,id LIMIT 1),
            (SELECT r.status IN ('failure','cancelled') FROM ci_release_service_promotion p JOIN ci_run r ON r.id=p.run_id WHERE p.environment=$1 AND p.service=$2 AND p.completed_at IS NOT NULL ORDER BY p.created_at DESC,p.run_id DESC LIMIT 1),false)")
            .bind(&request.environment).bind(&service).fetch_one(&mut *tx).await?;
        ensure!(
            failed,
            "recovery requires a settled failed service deployment"
        );
    } else {
        for prerequisite in &policy.requires {
            let passed: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_release_service_deployment h WHERE environment=$1 AND bundle_id=$2 AND service=$3 AND status='success'
                AND (NOT $4 OR EXISTS(SELECT 1 FROM ci_release_service_promotion p WHERE p.run_id=h.run_id
                    AND p.policy->>'require_verification'='true'
                    AND EXISTS(SELECT 1 FROM ci_release_verification v WHERE v.run_id=h.run_id))))
                OR (NOT $4 AND EXISTS(SELECT 1 FROM ci_release_service_promotion p JOIN ci_run r ON r.id=p.run_id WHERE p.environment=$1 AND p.bundle_id=$2 AND p.service=$3 AND p.completed_at IS NOT NULL AND r.status='success' AND NOT EXISTS(SELECT 1 FROM ci_release_service_deployment h WHERE h.run_id=p.run_id AND h.environment=p.environment AND h.service=p.service)))")
                .bind(prerequisite).bind(&request.bundle_id).bind(&service).bind(policy.require_verification).fetch_one(&mut *tx).await?;
            ensure!(
                passed || policy.prerequisite_receipts.get(prerequisite).is_some_and(|receipt| {
                    let s = &receipt.selection;
                    policy.prerequisite_sources.contains_key(prerequisite)
                        && s.environment == *prerequisite && s.service == service
                        && s.repository == repository
                        && s.revision == bundle["manifest"]["revision"].as_str().unwrap_or("")
                        && s.artifact_sha256 == bundle["manifest"]["components"][&service]["sha256"].as_str().unwrap_or("")
                }),
                "release must first succeed in prerequisite {prerequisite}"
            );
        }
    }
    let run_id = crate::vm::new_id();
    let run = crate::store::RunRequest {
        workflow_id: policy.workflow_id.clone(),
        repo_url: repository.into(),
        git_ref: bundle["git_ref"].as_str().unwrap().into(),
        sha: bundle["manifest"]["revision"].as_str().unwrap().into(),
        actor_subject: Some(actor.into()),
        source: "release-promotion".into(),
        changes: crate::paths::Changes::unknown("deploy the complete selected release"),
        ..Default::default()
    };
    Store::create_run_in(&mut tx, &run_id, &run, plan).await?;
    Store::record_source_in(&mut tx, &run_id, source).await?;
    sqlx::query(
        "INSERT INTO ci_release_service_promotion(run_id,environment,request_id,bundle_id,automatic,policy,service)
        VALUES($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&run_id)
    .bind(&request.environment)
    .bind(&request.request_id)
    .bind(&request.bundle_id)
    .bind(automatic)
    .bind(serde_json::to_value(policy)?)
    .bind(&service)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE ci_release_service_environment SET active_run=$2,updated_at=now() WHERE name=$1 AND service=$3")
        .bind(&request.environment).bind(&run_id).bind(&service).execute(&mut *tx).await?;
    let scopes = crate::release_history::scopes(plan)?;
    crate::release_history::enroll(
        &mut tx,
        &run_id,
        repository,
        &scopes,
        "promotion",
        Some(&request.bundle_id),
        automatic,
    )
    .await?;
    tx.commit().await?;
    Ok(
        json!({"run_id":run_id,"environment":request.environment,"service":service,"bundle_id":request.bundle_id,"request_id":request.request_id}),
    )
}

fn service_names(d: &Dispatcher, policy: &Policy) -> Result<Vec<String>> {
    if !policy.services.is_empty() {
        return Ok(policy.services.keys().cloned().collect());
    }
    let (_, resolved) = select(policy, None)?;
    let p = plan("legacy", &resolved)?;
    let builds = crate::release_build::policies(d.config.release_builds.as_deref())?;
    let mut names = std::collections::BTreeSet::new();
    for (repository, build) in builds {
        if !crate::repos::same_repo(&repository, &policy.repository) {
            continue;
        }
        for (name, component) in build.components {
            if p.jobs
                .iter()
                .flat_map(|j| &j.steps)
                .filter(|s| !matches!(s.uses.as_deref(), Some("ci/host-heyvm-maintenance" | "ci/verify-deployment")))
                .all(|s| {
                    s.with.get("workflow") == Some(&component.workflow)
                        && s.with.get("artifact") == Some(&component.artifact)
                        && s.with.get("job").is_none_or(|job| job == &component.job)
                })
            {
                names.insert(name);
            }
        }
    }
    ensure!(
        names.len() == 1,
        "legacy environment needs one configured service build selection"
    );
    Ok(names.into_iter().collect())
}

async fn service_view(store: &Store, name: &str, service: &str) -> Result<Value> {
    if !service.is_empty() {
        if let Some(mut view) = crate::release_history::view(store, name, service).await? {
            view["service"] = json!(service);
            return Ok(view);
        }
    }
    let (environment_table, promotion_table, predicate) = if service.is_empty() {
        (
            "ci_release_environment",
            "ci_release_promotion",
            "$2::text=''",
        )
    } else {
        (
            "ci_release_service_environment",
            "ci_release_service_promotion",
            "service=$2",
        )
    };
    let state_sql =
        format!("SELECT to_jsonb(e) FROM {environment_table} e WHERE name=$1 AND {predicate}");
    let state: Option<Value> = sqlx::query_scalar(&state_sql)
        .bind(name)
        .bind(service)
        .fetch_optional(store.pool())
        .await?;
    let history_sql = format!("SELECT to_jsonb(p) || jsonb_build_object('status',r.status,'error',r.error,
            'deployments',(SELECT coalesce(jsonb_agg(jsonb_build_object('service',d.service_id,'revision',d.sha,'status',d.status)),'[]')
            FROM ci_service_deployment d WHERE d.run_id=p.run_id)) FROM {promotion_table} p JOIN ci_run r ON r.id=p.run_id
            WHERE p.environment=$1 AND {predicate} ORDER BY p.created_at DESC,p.run_id DESC LIMIT 20");
    let history: Vec<Value> = sqlx::query_scalar(&history_sql)
        .bind(name)
        .bind(service)
        .fetch_all(store.pool())
        .await?;
    let recovery_required = history.first().is_some_and(|p| {
        !p["completed_at"].is_null()
            && matches!(p["status"].as_str(), Some("failure" | "cancelled"))
    });
    let recovery_bundle = if recovery_required {
        state.as_ref().and_then(|s| s["current_bundle"].as_str())
    } else {
        None
    };
    Ok(
        json!({"service":service,"state":state,"history":history,"recovery_required":recovery_required,"recovery_bundle":recovery_bundle}),
    )
}

pub async fn list(d: &Dispatcher) -> Result<Value> {
    let configured = policies(d.config.release_environments.as_deref())?;
    let submission_policies: BTreeMap<String, crate::release_policy::Policy> =
        serde_yaml::from_str(d.config.release_policies.as_deref().unwrap_or("{}"))?;
    let mut environments = Vec::new();
    for (name, policy) in configured {
        let mut names: std::collections::BTreeSet<String> =
            policy.services.keys().cloned().collect();
        // Also show already admitted scoped state for a legacy singleton policy,
        // without requiring historical multi-component policies to be singleton.
        names.extend(
            sqlx::query_scalar::<_, String>(
                "SELECT service FROM ci_release_service_environment WHERE name=$1",
            )
            .bind(&name)
            .fetch_all(d.store.pool())
            .await?,
        );
        // These reads are independent. Preserve service ordering while bounding
        // concurrent reads instead of accumulating a database round trip per service.
        let services: Vec<Value> = futures::stream::iter(names.into_iter().map(|service| {
            let name = &name;
            let policy = &policy;
            let submission_policies = &submission_policies;
            async move {
                let mut view = service_view(&d.store, name, &service).await?;
                view["requests"] = open_requests(&d.store, name, &service).await?;
                let configured =
                    policy.services.is_empty() || policy.services.contains_key(&service);
                view["configured"] = json!(configured);
                if configured {
                    let resolved = if policy.services.is_empty() {
                        policy.clone()
                    } else {
                        select(policy, Some(&service))?.1
                    };
                    view["repository"] = json!(resolved.repository);
                    view["policy_editable"] = json!(d.config.release_service_environments_enabled
                        && submission_policies.iter().any(|(repo, policy)|
                            crate::repos::same_repo(repo, &resolved.repository)
                            && matches!(policy.submission_mode, crate::release_policy::SubmissionMode::PublishCandidates
                                | crate::release_policy::SubmissionMode::SpeculativeCandidates)));
                    view["mode"] = view["state"]["deployment_mode"].as_str()
                        .map(|mode| json!(mode)).unwrap_or(json!(resolved.mode));
                    view["requires"] = json!(resolved.requires);
                }
                Ok::<_, anyhow::Error>(view)
            }
        }))
        .buffered(8)
        .try_collect()
        .await?;
        environments.push(json!({"name":name,"mode":policy.mode,"repository":policy.repository,"requires":policy.requires,
            "allow_branch_builds":policy.allow_branch_builds,
            "services":services}));
    }
    // Where a person can open the runs named here.
    Ok(json!({"environments":environments,"ci_url":d.config.public_url}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeRequest {
    pub environment: String,
    pub service: String,
    pub mode: Mode,
}

fn publication_only(d: &Dispatcher, repository: &str) -> Result<bool> {
    Ok(crate::release_policy::select(d.config.release_policies.as_deref(), repository)?
        .is_some_and(|policy| matches!(policy.submission_mode, crate::release_policy::SubmissionMode::PublishCandidates
            | crate::release_policy::SubmissionMode::SpeculativeCandidates)))
}

pub(crate) async fn effective_mode(store: &Store, environment: &str, service: &str, fallback: Mode) -> Result<Mode> {
    let mode: Option<String> = sqlx::query_scalar(
        "SELECT deployment_mode FROM ci_release_service_environment WHERE name=$1 AND service=$2")
        .bind(environment).bind(service).fetch_optional(store.pool()).await?.flatten();
    Ok(mode.map(|mode| serde_json::from_value(json!(mode))).transpose()?.unwrap_or(fallback))
}

pub async fn set_mode(d: &Dispatcher, request: ModeRequest, actor: &str) -> Result<Value> {
    ensure!(d.config.release_service_environments_enabled, "service release policies are not enabled");
    let configured = policies(d.config.release_environments.as_deref())?;
    let policy = configured.get(&request.environment).ok_or_else(|| anyhow::anyhow!("unknown environment"))?;
    ensure!(service_names(d, policy)?.contains(&request.service), "unknown environment service");
    let (_, policy) = select(policy, Some(&request.service))?;
    ensure!(publication_only(d, &policy.repository)?,
        "configure publish_candidates submissions before editing environment deployment policy");
    let mode = serde_json::to_value(request.mode)?;
    let mut tx = d.store.pool().begin().await?;
    sqlx::query("INSERT INTO ci_release_service_environment(name,service,repository) VALUES($1,$2,$3) ON CONFLICT(name,service) DO NOTHING")
        .bind(&request.environment).bind(&request.service).bind(&policy.repository).execute(&mut *tx).await?;
    let row = sqlx::query("SELECT repository,active_run FROM ci_release_service_environment WHERE name=$1 AND service=$2 FOR UPDATE")
        .bind(&request.environment).bind(&request.service).fetch_one(&mut *tx).await?;
    ensure!(crate::repos::same_repo(row.get("repository"), &policy.repository), "environment repository changed");
    ensure!(request.mode == Mode::Manual || row.get::<Option<String>, _>("active_run").is_none(),
        "wait for the active promotion before enabling automatic deployment");
    sqlx::query("UPDATE ci_release_service_environment SET deployment_mode=$3,automation_held=$4,updated_at=now() WHERE name=$1 AND service=$2")
        .bind(&request.environment).bind(&request.service).bind(mode.as_str().unwrap())
        .bind(request.mode == Mode::Manual).execute(&mut *tx).await?;
    tx.commit().await?;
    tracing::info!(environment=%request.environment,service=%request.service,mode=?request.mode,actor,"deployment policy changed");
    Ok(json!({"environment":request.environment,"service":request.service,"mode":request.mode}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationRequest {
    pub environment: String,
    #[serde(default)]
    pub service: Option<String>,
    pub held: bool,
}

pub async fn automation(d: &Dispatcher, mut request: AutomationRequest) -> Result<Value> {
    ensure!(
        d.config.release_service_environments_enabled,
        "service automation is disabled until all original executors are retired"
    );
    ensure!(
        request.service.is_some(),
        "service is required for automation mutation"
    );
    let configured = policies(d.config.release_environments.as_deref())?;
    let policy = configured
        .get(&request.environment)
        .ok_or_else(|| anyhow::anyhow!("unknown environment"))?;
    if policy.services.is_empty() {
        let names = service_names(d, policy)?;
        ensure!(
            request.service.as_deref().is_none_or(|s| s == names[0]),
            "unknown legacy environment service"
        );
        request.service = Some(names[0].clone());
    }
    set_automation(&d.store, policy, request).await
}

async fn set_automation(
    store: &Store,
    policy: &Policy,
    request: AutomationRequest,
) -> Result<Value> {
    ensure!(
        request.service.is_some(),
        "service is required for automation mutation"
    );
    let (service, mut policy) = select(policy, request.service.as_deref())?;
    policy.mode = effective_mode(store, &request.environment, &service, policy.mode).await?;
    ensure!(
        !service.is_empty(),
        "service is required for automation mutation"
    );
    ensure!(
        request.held || policy.mode == Mode::Automatic,
        "environment policy is manual"
    );
    let mut tx = store.pool().begin().await?;
    sqlx::query("INSERT INTO ci_release_service_environment(name,repository,service) VALUES($1,$2,$3) ON CONFLICT(name,service) DO NOTHING")
        .bind(&request.environment).bind(&policy.repository).bind(&service).execute(&mut *tx).await?;
    let row = sqlx::query(
        "SELECT repository,active_run FROM ci_release_service_environment WHERE name=$1 AND service=$2 FOR UPDATE",
    )
    .bind(&request.environment)
    .bind(&service)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        crate::repos::same_repo(row.get("repository"), &policy.repository),
        "environment repository changed"
    );
    ensure!(
        request.held || row.get::<Option<String>, _>("active_run").is_none(),
        "wait for the active promotion before resuming automation"
    );
    sqlx::query(
        "UPDATE ci_release_service_environment SET automation_held=$2,updated_at=now() WHERE name=$1 AND service=$3",
    )
    .bind(&request.environment)
    .bind(request.held)
    .bind(&service)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(json!({"environment":request.environment,"service":service,"automation_held":request.held}))
}

async fn finish(store: &Store) -> Result<()> {
    crate::release_history::settle(store).await?;
    let mut tx = store.pool().begin().await?;
    // Both formats settle in their own original state; no inferred attribution.
    for (environment_table, promotion_table, service_column, service_join, service_filter) in [
        (
            "ci_release_environment",
            "ci_release_promotion",
            "''::text",
            "",
            "$4::text=''",
        ),
        (
            "ci_release_service_environment",
            "ci_release_service_promotion",
            "e.service",
            "AND p.service=e.service",
            "service=$4",
        ),
    ] {
        let rows_sql = format!("SELECT e.name,{service_column} AS service,p.run_id,p.bundle_id,r.status FROM {environment_table} e
        JOIN {promotion_table} p ON p.run_id=e.active_run AND p.environment=e.name {service_join}
        JOIN ci_run r ON r.id=p.run_id
        WHERE r.status IN ('success','failure','cancelled')
        AND NOT EXISTS(SELECT 1 FROM ci_release_service_deployment h WHERE h.run_id=r.id)
        AND NOT EXISTS(SELECT 1 FROM ci_service_deployment d WHERE d.run_id=r.id AND d.status NOT IN ('passed','failed'))
        FOR UPDATE OF e SKIP LOCKED");
        let rows = sqlx::query(&rows_sql).fetch_all(&mut *tx).await?;
        for row in rows {
            let success = row.get::<&str, _>("status") == "success";
            let update_sql = format!("UPDATE {environment_table} SET previous_bundle=CASE WHEN $2 AND current_bundle IS DISTINCT FROM $3 THEN current_bundle ELSE previous_bundle END,
            current_bundle=CASE WHEN $2 THEN $3 ELSE current_bundle END,active_run=NULL,
            automation_held=automation_held OR NOT $2,updated_at=now() WHERE name=$1 AND {service_filter}");
            sqlx::query(&update_sql)
                .bind(row.get::<&str, _>("name"))
                .bind(success)
                .bind(row.get::<&str, _>("bundle_id"))
                .bind(row.get::<&str, _>("service"))
                .execute(&mut *tx)
                .await?;
            sqlx::query(&format!(
                "UPDATE {promotion_table} SET completed_at=now() WHERE run_id=$1"
            ))
            .bind(row.get::<&str, _>("run_id"))
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub fn spawn(d: Arc<Dispatcher>) {
    let wake = Arc::new(tokio::sync::Notify::new());
    let bus = d.bus.clone();
    let notifications = wake.clone();
    tokio::spawn(async move {
        loop {
            let result: Result<()> = async {
                let consumer = bus.candidate_events().await?;
                let mut messages = consumer.messages().await?;
                while let Some(message) = messages.next().await {
                    let message = message?;
                    notifications.notify_one();
                    // Receipt only: durable catalog reconciliation owns admission.
                    message.ack().await.map_err(|e| anyhow::anyhow!(e.to_string()))?;
                }
                Ok(())
            }.await;
            if let Err(error) = result {
                tracing::warn!(%error, "candidate notifications unavailable; catalog reconciliation continues");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = interval.tick() => {},
                _ = wake.notified() => {},
            }
            let Ok(_effect) = d.executor.effect_permit().await else {
                continue;
            };
            if let Err(error) = reconcile(&d).await {
                tracing::warn!(%error,"environment promotion reconciliation deferred");
            }
        }
    });
}

async fn latest_ready(store: &Store, repository: &str, service: &str, git_ref: &str) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT c.id FROM ci_release_bundle c JOIN ci_release_build b ON b.id=c.build_id
        WHERE c.repository=$1 AND b.status='ready' AND c.manifest->>'retained'='true'
        AND c.manifest->>'version'='2'
        AND b.git_ref=$3
        AND jsonb_typeof(c.manifest->'components')='object'
        AND (SELECT count(*) FROM jsonb_object_keys(CASE WHEN jsonb_typeof(c.manifest->'components')='object' THEN c.manifest->'components' ELSE '{}'::jsonb END))=1
        AND c.manifest->'components' ? $2
        AND (NOT c.manifest ? 'service' OR c.manifest->>'service'=$2)
        ORDER BY b.created_at DESC,b.id DESC LIMIT 1",
    )
    .bind(repository)
    .bind(service)
    .bind(git_ref)
    .fetch_optional(store.pool())
    .await?)
}

async fn reconcile(d: &Dispatcher) -> Result<()> {
    finish(&d.store).await?;
    if !d.config.release_service_environments_enabled {
        return Ok(());
    }
    admit_requested(d).await?;
    for (environment, policy) in policies(d.config.release_environments.as_deref())? {
        for service in service_names(d, &policy)? {
            let mut resolved = if policy.services.is_empty() {
                policy.clone()
            } else {
                select(&policy, Some(&service))?.1
            };
            resolved.mode = effective_mode(&d.store, &environment, &service, resolved.mode).await?;
            if resolved.mode != Mode::Automatic {
                continue;
            }
            let held: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_release_service_environment WHERE name=$1 AND service=$2 AND (automation_held OR active_run IS NOT NULL))")
            .bind(&environment).bind(&service).fetch_one(d.store.pool()).await?;
            if held {
                continue;
            }
            let builds = crate::release_build::policies(d.config.release_builds.as_deref())?;
            let Some((_, build)) = builds.iter()
                .find(|(repository, _)| crate::repos::same_repo(repository, &resolved.repository)) else {
                continue;
            };
            let id = latest_ready(&d.store, &resolved.repository, &service, &build.git_ref).await?;
            let Some(id) = id else { continue };
            let attempted: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_release_service_deployment WHERE environment=$1 AND bundle_id=$2 AND service=$3) OR EXISTS(SELECT 1 FROM ci_release_service_promotion WHERE environment=$1 AND bundle_id=$2 AND service=$3)")
            .bind(&environment).bind(&id).bind(&service).fetch_one(d.store.pool()).await?;
            if attempted {
                continue;
            }
            if let Err(error) = admit(
                d,
                Request {
                    environment: environment.clone(),
                    service: Some(service),
                    bundle_id: id.clone(),
                    request_id: format!("auto-{id}"),
                    recover: false,
                },
                "environment-policy",
                true,
            )
            .await
            {
                tracing::warn!(%environment, bundle = %id, %error,"automatic promotion deferred");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_prerequisite_needs_no_local_deployment_policy() {
        let mut production = policy();
        production.requires = vec!["stage".into()];
        production.prerequisite_sources.insert("stage".into(), crate::release_receipt::Source {
            url: "https://stage.example/release-verification-receipt".into(),
            token_secret: "STAGE_RECEIPT_TOKEN".into(),
        });
        let valid = |p: &Policy| policies(Some(&serde_yaml::to_string(&BTreeMap::from([("production", p)])).unwrap()));
        assert!(valid(&production).is_ok());
        for url in ["http://stage.example/receipt", "https://user:pass@stage.example/receipt", "https://stage.example/receipt?token=x"] {
            production.prerequisite_sources.get_mut("stage").unwrap().url = url.into();
            assert!(valid(&production).is_err());
        }
        production.prerequisite_sources.clear();
        assert!(valid(&production).is_err(), "unconfigured remote prerequisites must not be skipped");
    }

    #[test]
    fn environments_resolve_repository_and_policy_per_service() {
        let rollout = |repository: &str| -> Rollout {
            serde_json::from_value(json!({"repository":repository,"workflow":policy().workflow}))
                .unwrap()
        };
        let mut stage = policy();
        stage.repository.clear();
        stage.workflow.clear();
        stage.mode = Mode::Automatic;
        stage.secret_namespace = Some("operator-ci".into());
        stage.services = BTreeMap::from([
            ("auth".into(), rollout("private-repo")),
            ("ci".into(), rollout("public-repo")),
        ]);
        stage.services.get_mut("auth").unwrap().mode = Some(Mode::Manual);
        stage.services.get_mut("auth").unwrap().secret_namespace = Some("auth-ci".into());
        let mut production = stage.clone();
        production.mode = Mode::Manual;
        production.requires = vec!["stage".into()];
        let mut config = BTreeMap::from([("stage", stage), ("production", production)]);
        let validate = |config: &BTreeMap<&str, Policy>| {
            policies(Some(&serde_yaml::to_string(config).unwrap()))
        };
        assert!(validate(&config).is_ok());
        let (_, auth) = select(&config["stage"], Some("auth")).unwrap();
        let (_, ci) = select(&config["stage"], Some("ci")).unwrap();
        assert_eq!(auth.repository, "private-repo");
        assert_eq!(auth.secret_namespace.as_deref(), Some("auth-ci"));
        assert_eq!(ci.secret_namespace.as_deref(), Some("operator-ci"));
        assert_eq!(auth.mode, Mode::Manual);
        assert_eq!(ci.repository, "public-repo");
        assert_eq!(ci.mode, Mode::Automatic);
        assert_eq!(
            select(&config["production"], Some("ci"))
                .unwrap()
                .1
                .requires,
            ["stage"]
        );
        config
            .get_mut("production")
            .unwrap()
            .services
            .get_mut("auth")
            .unwrap()
            .repository = Some("wrong-repo".into());
        assert!(
            validate(&config)
                .unwrap_err()
                .to_string()
                .contains("same repository")
        );
        config
            .get_mut("production")
            .unwrap()
            .services
            .get_mut("auth")
            .unwrap()
            .repository = Some("private-repo".into());
        config
            .get_mut("stage")
            .unwrap()
            .services
            .get_mut("ci")
            .unwrap()
            .requires = Some(vec!["production".into()]);
        assert!(validate(&config).unwrap_err().to_string().contains("cycle"));
        config
            .get_mut("stage")
            .unwrap()
            .services
            .get_mut("ci")
            .unwrap()
            .requires = Some(vec![]);
        assert!(validate(&config).is_ok());
        config.get_mut("stage").unwrap().services.remove("auth");
        assert!(
            validate(&config)
                .unwrap_err()
                .to_string()
                .contains("unknown environment service")
        );
    }

    #[test]
    fn service_selection_is_explicit_and_rejects_cross_service_bundles() {
        for namespace in ["", "../other", "team/a", " team"] {
            let mut invalid = policy();
            invalid.secret_namespace = Some(namespace.into());
            assert!(policies(Some(&serde_yaml::to_string(&BTreeMap::from([("production", invalid)])).unwrap())).is_err());
        }
        let rollout = Rollout {
            repository: None,
            mode: None,
            requires: None,
            serialization_group: None,
            workflow_id: "scope".into(),
            secret_namespace: None,
            workflow: policy().workflow,
            runner_observation: None,
            verification: BTreeMap::new(),
            service_targets: BTreeMap::new(),
            pooler_targets: BTreeMap::new(),
            site_targets: BTreeMap::new(),
            stateful_targets: BTreeMap::new(),
            placements: BTreeMap::new(),
        };
        let mut configured = policy();
        configured.workflow.clear();
        configured.services = BTreeMap::from([("api".into(), rollout.clone())]);
        assert_eq!(select(&configured, None).unwrap().0, "api");
        configured.services.insert("worker".into(), rollout);
        assert!(select(&configured, None).is_err());
        assert!(select(&configured, Some("missing")).is_err());
        assert_eq!(
            select(&configured, Some("worker")).unwrap().1.workflow_id,
            "scope"
        );
        assert!(
            policies(Some(
                &serde_yaml::to_string(&BTreeMap::from([("stage", configured)])).unwrap()
            ))
            .is_ok()
        );
        let singleton = json!({"components":{"api":{}}});
        assert_eq!(candidate_service(&singleton, None).unwrap(), "api");
        assert!(candidate_service(&singleton, Some("worker")).is_err());
        assert!(candidate_service(&singleton, Some("")).is_err());
        assert!(
            candidate_service(
                &json!({"service":"worker","components":{"api":{}}}),
                Some("api")
            )
            .is_err()
        );
        assert!(
            candidate_service(&json!({"components":{"api":{},"worker":{}}}), Some("api")).is_err()
        );
        assert!(candidate_service(&json!({"components":{}}), None).is_err());
        let mut legacy = policy();
        legacy.workflow = legacy.workflow.replace(
            "uses: ci/rollout-service",
            "uses: ci/rollout-service, with: {workflow: api.yml, artifact: api}",
        );
        assert!(select(&legacy, None).is_ok());
        legacy.workflow = legacy
            .workflow
            .replacen("artifact: api", "artifact: worker", 1);
        assert!(select(&legacy, None).is_err());
        assert!(
            policies(Some(
                &serde_yaml::to_string(&BTreeMap::from([("historical", legacy)])).unwrap()
            ))
            .is_ok(),
            "multi-component historical policy must not prevent startup or settlement"
        );
    }

    #[test]
    fn regional_environment_policy_requires_operator_verification_bindings() {
        let config: BTreeMap<String, serde_yaml::Value> = serde_yaml::from_str(
            include_str!("../../.ci/release-policies/regional-environments.yml"),
        ).unwrap();
        let raw = serde_yaml::to_string(&config["CI_RELEASE_ENVIRONMENTS"]).unwrap();
        let configured = policies(Some(&raw)).unwrap();
        assert_eq!(configured["stage"].mode, Mode::Automatic);
        assert_eq!(configured["production"].mode, Mode::Manual);
        assert_eq!(configured["production"].requires, ["stage"]);
        for (environment, policy) in &configured {
            for service in policy.services.keys() {
                let (_, resolved) = select(policy, Some(service)).unwrap();
                let deployment = plan(environment, &resolved).unwrap();
                assert!(!deployment.jobs.is_empty());
                assert_eq!(resolved.serialization_group.as_deref(),
                    if matches!(service.as_str(), "auth" | "cloud") {
                        Some("auth-cloud-db")
                    } else { None });
                assert!(resolved.require_verification);
                assert_eq!(verification_ready(&resolved, &deployment).is_ok(),
                    environment == "stage" && matches!(service.as_str(), "ci" | "app-obs"));
                assert_eq!(resolved.mode, if environment == "production" || service == "heyvmd" {
                    Mode::Manual
                } else {
                    Mode::Automatic
                });
                for target in resolved.service_targets.values() {
                    crate::service_rollout::validate_target(target).unwrap();
                }
            }
        }
    }

    /// ci.us2's production configuration: a submission of either repository
    /// only merges and publishes, and every production deployment is a manual,
    /// verified promotion of a service the build policy can produce.
    #[test]
    fn us2_production_publishes_on_merge_and_releases_by_promotion() {
        let config: BTreeMap<String, serde_yaml::Value> = serde_yaml::from_str(
            include_str!("../../.ci/release-policies/us2-production.yml"),
        ).unwrap();
        let raw = |name: &str| serde_yaml::to_string(&config[name]).unwrap();
        assert_eq!(config["CI_RELEASE_SERVICE_ENVIRONMENTS_ENABLED"], serde_yaml::Value::Bool(true));
        let public = "https://github.com/Heyo-Computer/heyo-public.git";
        let private = "https://github.com/Heyo-Computer/heyo.git";
        for repository in [public, private] {
            let submission = crate::release_policy::select(Some(&raw("CI_RELEASE_POLICIES")), repository)
                .unwrap().unwrap();
            assert_eq!(submission.submission_mode, crate::release_policy::SubmissionMode::PublishCandidates);
            let wf = crate::workflow::Workflow::parse(&submission.workflow_path, &submission.workflow).unwrap();
            let plan = Plan::build(&wf).unwrap();
            submission.submission_mode.validate(&plan).unwrap();
            let actions: Vec<_> = plan.jobs.iter().flat_map(|j| &j.steps)
                .map(|s| s.uses.as_deref().unwrap_or("run")).collect();
            assert_eq!(actions, ["ci/merge-release"], "{repository}: a submission must never deploy");
            assert!(submission.service_targets.is_empty() && submission.service_deployments.is_empty());
        }

        let builds = crate::release_build::policies(Some(&raw("CI_RELEASE_BUILDS"))).unwrap();
        let components = |repository: &str| builds[repository].components.keys().cloned().collect::<Vec<_>>();
        assert_eq!(components(public), ["app-lb", "app-obs", "ci"]);
        for name in ["app-obs", "ci"] {
            let component = &builds[public].components[name];
            assert_eq!(component.workflow, format!(".ci/workflows/{name}.yml"));
            assert_eq!(component.job, "release");
            assert_eq!(component.artifact, name);
        }
        assert_eq!(components(private), ["auth", "cloud"]);
        assert!(builds.values().all(|b| b.daily_utc_minute.is_none()));
        assert_eq!(builds[public].components["app-lb"].hub.as_ref().map(|h| h.repository.as_str()),
            Some("heyo/app-lb"));
        assert!(builds[private].components.values().all(|c| c.hub.is_none()));

        let environments = policies(Some(&raw("CI_RELEASE_ENVIRONMENTS"))).unwrap();
        assert_eq!(environments.keys().collect::<Vec<_>>(), ["production"]);
        let production = &environments["production"];
        assert_eq!(production.mode, Mode::Manual);
        assert!(production.requires.is_empty(), "no stage gate on ci.us2 yet");
        assert_eq!(production.services.keys().collect::<Vec<_>>(), ["app-lb", "auth", "cloud"]);
        for service in production.services.keys() {
            let (_, resolved) = select(production, Some(service)).unwrap();
            assert_eq!(resolved.mode, Mode::Manual, "{service}");
            assert!(resolved.require_verification);
            let deployment = plan("production", &resolved).unwrap();
            verification_ready(&resolved, &deployment).unwrap();
            for suite in resolved.verification.values() {
                suite.validate().unwrap();
            }
            let build = builds.iter().find(|(repo, _)| crate::repos::same_repo(repo, &resolved.repository))
                .unwrap().1;
            assert_eq!(build.workflow_id, resolved.workflow_id, "{service}: one secret scope");
            let selection = &build.components[service];
            let rollouts: Vec<_> = deployment.jobs.iter().flat_map(|j| &j.steps)
                .filter(|s| s.uses.as_deref().is_some_and(|u| u.starts_with("ci/rollout-"))).collect();
            assert!(!rollouts.is_empty(), "{service}");
            for step in rollouts {
                assert_eq!(step.with["workflow"], selection.workflow, "{service}");
                assert_eq!(step.with["artifact"], selection.artifact, "{service}");
            }
            for target in resolved.service_targets.values() {
                crate::service_rollout::validate_target(target).unwrap();
            }
            assert_eq!(resolved.serialization_group.as_deref(),
                (service != "app-lb").then_some("auth-cloud-db"));
        }
        let (_, app_lb) = select(production, Some("app-lb")).unwrap();
        let hosts = plan("production", &app_lb).unwrap();
        // Each host is verified before the next host is touched.
        let chain: Vec<_> = hosts.jobs.iter().map(|j| (j.base_id.as_str(), j.needs.clone())).collect();
        assert_eq!(chain.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            ["us4", "verify-us4", "us5", "verify-us5", "us1", "verify-us1"]);
        for pair in chain.windows(2) {
            assert!(pair[1].1.iter().any(|need| need == pair[0].0), "{pair:?}");
        }
    }

    #[test]
    fn example_separates_submission_build_and_environment_policy() {
        let config: BTreeMap<String, serde_yaml::Value> =
            serde_yaml::from_str(include_str!("../deploy/releases.example.yml")).unwrap();
        let raw = |name: &str| serde_yaml::to_string(&config[name]).unwrap();
        let repository = "https://github.com/Heyo-Computer/hws.git";
        let submission =
            crate::release_policy::select(Some(&raw("CI_RELEASE_POLICIES")), repository)
                .unwrap()
                .unwrap();
        assert_eq!(
            submission.submission_mode,
            crate::release_policy::SubmissionMode::PublishCandidates
        );
        let builds = crate::release_build::policies(Some(&raw("CI_RELEASE_BUILDS"))).unwrap();
        assert_eq!(builds[repository].daily_utc_minute, Some(120));
        let environments = policies(Some(&raw("CI_RELEASE_ENVIRONMENTS"))).unwrap();
        assert_eq!(environments["stage"].mode, Mode::Automatic);
        assert_eq!(environments["production"].mode, Mode::Manual);
        assert_eq!(environments["production"].requires, ["stage"]);
        for (name, policy) in environments {
            let selections: Vec<Option<&str>> = if policy.services.is_empty() {
                vec![None]
            } else {
                policy.services.keys().map(|s| Some(s.as_str())).collect()
            };
            for service in selections {
                let (_, policy) = select(&policy, service).unwrap();
                let plan = plan(&name, &policy).unwrap();
                assert_eq!(plan.jobs[1].needs, [plan.jobs[0].base_id.clone()]);
                for target in policy.service_targets.values() {
                    crate::service_rollout::validate_target(target).unwrap();
                }
                for job in plan.jobs {
                    assert!(
                        job.vm.build.is_some(),
                        "promotion must not depend on an unregistered default image"
                    );
                    let step = &job.steps[0];
                    assert!(policy.service_targets.contains_key(&step.with["target"]));
                    assert!(
                        builds[repository]
                            .components
                            .values()
                            .any(|selection| selection.workflow == step.with["workflow"]
                                && selection.artifact == step.with["artifact"])
                    );
                }
            }
        }
    }

    fn policy() -> Policy {
        Policy {
            repository: "repo".into(),
            services: BTreeMap::new(),
            workflow_id: "platform".into(),
            secret_namespace: None,
            requires: Vec::new(),
            prerequisite_sources: BTreeMap::new(),
            prerequisite_receipts: BTreeMap::new(),
            serialization_group: None,
            mode: Mode::Manual,
            allow_branch_builds: false,
            network: None,
            require_verification: false,
            verification: BTreeMap::new(),
            runner_observation: None,
            workflow: "on: promotion\njobs:\n  first:\n    steps: [{uses: ci/rollout-service}]\n  second:\n    needs: [first]\n    steps: [{uses: ci/rollout-service}]\n".into(),
            service_targets: BTreeMap::new(),
            pooler_targets: BTreeMap::new(),
            site_targets: BTreeMap::new(),
            stateful_targets: BTreeMap::new(),
            placements: BTreeMap::new(),
        }
    }

    #[test]
    fn verification_is_frozen_between_deployment_targets() {
        let mut policy = policy();
        policy.require_verification = true;
        assert!(verification_ready(&policy, &plan("stage", &policy).unwrap()).is_err());
        let suite = || serde_json::from_value(json!({"probes":[{
            "name":"revision", "url":"https://service.example/health", "status":200,
            "revision_header":"x-heyo-revision"
        }, {
            "name":"functional", "url":"https://service.example/api", "status":200,
            "json":{"/ready":true}
        }]})).unwrap();
        policy.verification.insert("first".into(), suite());
        assert!(verification_ready(&policy, &plan("stage", &policy).unwrap()).is_err());
        policy.verification.insert("second".into(), suite());
        let planned = plan("stage", &policy).unwrap();
        verification_ready(&policy, &planned).unwrap();
        assert_eq!(planned.jobs.iter().map(|j| j.key.as_str()).collect::<Vec<_>>(),
            ["first", "verify-first", "second", "verify-second"]);
        for pair in planned.jobs.windows(2) {
            assert_eq!(pair[1].needs, [pair[0].key.clone()]);
        }
        assert_eq!(planned.jobs[1].steps[0].uses.as_deref(), Some("ci/verify-deployment"));
        assert_eq!(planned.jobs[1].timeout, std::time::Duration::from_secs(60));
        assert!(planned.jobs[1].steps[0].with["suite"].contains("https://service.example/api"));
        policy.verification.insert("missing".into(), suite());
        assert!(plan("stage", &policy).is_err());
        policy.verification.remove("missing");
        policy.verification.get_mut("first").unwrap().runtime = Some(serde_json::from_value(json!({
            "url":"https://cloud.example", "region":"test", "image":"test", "daemon_id":"test",
            "owner_secret":"OWNER", "other_account_secret":"OTHER"
        })).unwrap());
        let with_vm = plan("stage", &policy).unwrap();
        verification_ready(&policy, &with_vm).unwrap();
        assert_eq!(with_vm.jobs[1].timeout, std::time::Duration::from_secs(180));
        assert!(with_vm.jobs[1].steps[0].with["suite"].contains("https://cloud.example"));
        policy.verification.get_mut("first").unwrap().runtime = None;
        policy.verification.get_mut("first").unwrap().probes.clear();
        assert!(plan("stage", &policy).is_err());
    }

    #[test]
    fn prerequisite_graph_rejects_missing_cross_repository_and_cycles() {
        let mut configured = BTreeMap::from([
            ("stage", policy()),
            (
                "production",
                Policy {
                    requires: vec!["stage".into()],
                    ..policy()
                },
            ),
        ]);
        let validate = |config: &BTreeMap<&str, Policy>| {
            policies(Some(&serde_yaml::to_string(config).unwrap()))
        };
        assert!(validate(&configured).is_ok());
        configured.get_mut("stage").unwrap().requires = vec!["production".into()];
        assert!(
            validate(&configured)
                .unwrap_err()
                .to_string()
                .contains("cycle")
        );
        configured.get_mut("stage").unwrap().requires = vec!["missing".into()];
        assert!(
            validate(&configured)
                .unwrap_err()
                .to_string()
                .contains("unknown prerequisite")
        );
        configured.get_mut("stage").unwrap().requires.clear();
        configured.get_mut("stage").unwrap().repository = "other-repo".into();
        assert!(
            validate(&configured)
                .unwrap_err()
                .to_string()
                .contains("same repository")
        );
    }

    #[test]
    fn promotion_policy_requires_sequential_deployment_only() {
        let valid = policy();
        assert_eq!(plan("any-region", &valid).unwrap().jobs.len(), 2);
        let daemon = Policy {
            workflow: valid.workflow.replace("uses: ci/rollout-service", "uses: ci/rollout-host-heyvmd, with: {target: daemon, token: '${{ secrets.HOST_TOKEN }}', workflow: .ci/workflows/mvm-ctrl.yml, artifact: heyvm}"),
            ..valid.clone()
        };
        assert_eq!(plan("stage", &daemon).unwrap().jobs.len(), 2);
        let runtime = Policy {
            workflow: daemon.workflow.replace("ci/rollout-host-heyvmd", "ci/rollout-host-heyvm"),
            ..valid.clone()
        };
        assert_eq!(plan("production", &runtime).unwrap().jobs.len(), 2);
        let bootstrap = Policy {
            workflow: daemon
                .workflow
                .replace("ci/rollout-host-heyvmd", "ci/bootstrap-host-heyvm"),
            ..valid.clone()
        };
        assert!(
            plan("stage", &bootstrap)
                .unwrap_err()
                .to_string()
                .contains("merge, build and bootstrap are not allowed")
        );
        for workflow in [
            valid.workflow.replace("    needs: [first]\n", ""),
            valid
                .workflow
                .replace("ci/rollout-service", "ci/merge-release"),
            valid
                .workflow
                .replace("ci/rollout-service", "ci/upload-artifact"),
            valid
                .workflow
                .replace("uses: ci/rollout-service", "run: echo build"),
            valid
                .workflow
                .replace("  second:\n", "  second:\n    if: false\n"),
        ] {
            assert!(
                plan(
                    "stage",
                    &Policy {
                        workflow,
                        ..valid.clone()
                    }
                )
                .is_err()
            );
        }
        assert!(policies(None).unwrap().is_empty());
        let mut unknown = valid;
        unknown.placements.insert("missing".into(), "host".into());
        assert!(plan("stage", &unknown).is_err());
    }

    #[test]
    fn artifact_selection_rejects_ambiguity_and_preserves_identity() {
        let component = json!({"id":"a","run_id":"build-run","workflow":"api.yml",
            "job":"linux","name":"binary","sink":"artifacts","uri":"retained-a",
            "sha256":"a".repeat(64),"size_bytes":37});
        let mut other = component.clone();
        other["job"] = json!("arm");
        other["sha256"] = json!("b".repeat(64));
        other["size_bytes"] = json!(91);
        other["uri"] = json!("retained-b");
        let manifest = json!({"components":{"linux":component,"arm":other}});
        assert!(artifact(&manifest, "api.yml", "binary", None).is_err());
        assert!(artifact(&manifest, "other.yml", "binary", Some("arm")).is_err());
        let selected = artifact(&manifest, "api.yml", "binary", Some("arm")).unwrap();
        assert_eq!(selected.digest.as_deref(), Some("b".repeat(64).as_str()));
        assert_eq!(selected.uri, "retained-b");
        assert_eq!(selected.size_bytes, 91);
    }

    #[test]
    fn a_promotion_names_a_bundle_or_a_revision() {
        let parse = |body: Value| serde_json::from_value::<PromotionRequest>(body);
        let by_revision = parse(json!({"environment":"production","service":"app-lb",
            "revision":"a".repeat(40),"request_id":"r1"})).unwrap();
        assert!(by_revision.bundle_id.is_none() && by_revision.revision.is_some());
        assert!(parse(json!({"environment":"production","bundle_id":"b","request_id":"r1"})).is_ok());
        assert!(parse(json!({"environment":"production","sha":"a","request_id":"r1"})).is_err(),
            "unknown fields stay refused");
    }

    /// A revision request waits for its build, then is admitted exactly once
    /// as an ordinary promotion by the actor who asked. A failed build or a
    /// refused admission is final and says why; a busy environment waits.
    #[tokio::test]
    #[ignore = "requires disposable CI_TEST_DATABASE_URL"]
    async fn revision_requests_wait_for_their_build_and_are_admitted_once() {
        let base = std::env::var("CI_TEST_DATABASE_URL").unwrap();
        let admin = sqlx::PgPool::connect(&base).await.unwrap();
        let schema = format!("revision_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}")).execute(&admin).await.unwrap();
        admin.close().await;
        let mut url = reqwest::Url::parse(&base).unwrap();
        url.query_pairs_mut().append_pair("options", &format!("-c search_path={schema}"));
        let dir = tempfile::tempdir().unwrap();
        let store = Store::connect(url.as_str(), dir.path().join("logs"), Duration::from_secs(10))
            .await.unwrap();
        store.migrate().await.unwrap();

        let revision = "c".repeat(40);
        let build = |id: &'static str, status: &'static str, error: Option<&'static str>, rev: String, version: u64| {
            let store = &store;
            async move {
                sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,status,error) VALUES($1,'repo',$1,$2,'refs/heads/main','{}','test',$3,$4)")
                    .bind(id).bind(&rev).bind(status).bind(error).execute(store.pool()).await.unwrap();
                if status == "ready" {
                    let mut manifest = json!({"version":version,"retained":true,"build_id":id,"repository":"repo","revision":rev,
                        "components":{"api":{"id":"artifact","run_id":"build","workflow":"api.yml","job":"linux",
                        "name":"binary","sink":"artifacts","uri":"retained-api","sha256":"d".repeat(64),"size_bytes":73}}});
                    if version == 3 {
                        manifest["branch"] = json!({"git_ref":"refs/heads/feature","environment":"stage"});
                    }
                    sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,manifest,manifest_sha256,created_by,build_id) VALUES($1,'repo',$1,$2,$3,'test',$1)")
                        .bind(id).bind(&manifest).bind(hex::encode(Sha256::digest(serde_json::to_vec(&manifest).unwrap())))
                        .execute(store.pool()).await.unwrap();
                }
            }
        };
        build("trunk", "ready", None, revision.clone(), 2).await;
        build("elsewhere", "ready", None, "e".repeat(40), 2).await;
        build("branch", "ready", None, revision.clone(), 3).await;
        assert_eq!(ready_at(&store, "repo", "api", &revision).await.unwrap().as_deref(), Some("trunk"));
        assert_eq!(ready_at(&store, "repo", "api", &"f".repeat(40)).await.unwrap(), None);
        assert_eq!(ready_at(&store, "repo", "worker", &revision).await.unwrap(), None);
        assert_eq!(ready_at(&store, "other", "api", &revision).await.unwrap(), None);

        build("compiling", "building", None, revision.clone(), 2).await;
        build("broken", "failure", Some("cargo build failed"), revision.clone(), 2).await;
        build("done", "ready", None, revision.clone(), 2).await;
        for (request, service, build_id) in [("r-building", "api", "compiling"), ("r-failed", "api", "broken"),
            ("r-ready", "api", "done"), ("r-busy", "busy", "done"), ("r-refused", "refused", "done")] {
            sqlx::query("INSERT INTO ci_release_promotion_request(environment,service,request_id,revision,build_id,actor)
                VALUES('production',$1,$2,$3,$4,'someone@example.com')")
                .bind(service).bind(request).bind(&revision).bind(build_id).execute(store.pool()).await.unwrap();
        }
        let calls = std::sync::Mutex::new(Vec::new());
        let pass = || settle_requests(
            &store,
            |_, service| async move { Ok(service == "busy") },
            |request: Request, actor: String| {
                let calls = &calls;
                async move {
                    calls.lock().unwrap().push((request.request_id.clone(), request.bundle_id.clone(), actor));
                    if request.request_id == "r-refused" {
                        anyhow::bail!("release repository does not own this environment");
                    }
                    Ok(json!({"run_id": format!("run-{}", request.request_id)}))
                }
            },
        );
        pass().await.unwrap();
        pass().await.unwrap();
        assert_eq!(*calls.lock().unwrap(), vec![
            ("r-ready".to_string(), "done".to_string(), "someone@example.com".to_string()),
            ("r-refused".to_string(), "done".to_string(), "someone@example.com".to_string()),
        ], "each ready request is admitted once, by its requester, with its build's bundle");
        let state = |service: &'static str, request: &'static str| {
            let store = &store;
            async move { requested(store, "production", service, request).await.unwrap().unwrap() }
        };
        assert_eq!(state("api", "r-building").await["status"], "building");
        let failed = state("api", "r-failed").await;
        assert_eq!(failed["status"], "failed");
        assert!(failed["error"].as_str().unwrap().contains("cargo build failed"), "{failed}");
        let admitted = state("api", "r-ready").await;
        assert_eq!(admitted["status"], "admitted");
        assert_eq!(admitted["run_id"], "run-r-ready");
        assert_eq!(admitted["build_status"], "ready");
        assert_eq!(state("busy", "r-busy").await["status"], "building", "a busy environment waits");
        let refused = state("refused", "r-refused").await;
        assert_eq!(refused["status"], "failed");
        assert!(refused["error"].as_str().unwrap().contains("does not own"), "{refused}");
        let open = open_requests(&store, "production", "api").await.unwrap();
        let open: Vec<&str> = open.as_array().unwrap().iter().map(|r| r["request_id"].as_str().unwrap()).collect();
        assert!(open.contains(&"r-building") && open.contains(&"r-failed") && !open.contains(&"r-ready"), "{open:?}");
    }

    #[tokio::test]
    #[ignore = "requires disposable CI_TEST_DATABASE_URL"]
    async fn a_cancelled_revision_request_stops_its_build_and_never_deploys() {
        let base = std::env::var("CI_TEST_DATABASE_URL").unwrap();
        let admin = sqlx::PgPool::connect(&base).await.unwrap();
        let schema = format!("cancel_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}")).execute(&admin).await.unwrap();
        admin.close().await;
        let mut url = reqwest::Url::parse(&base).unwrap();
        url.query_pairs_mut().append_pair("options", &format!("-c search_path={schema}"));
        let dir = tempfile::tempdir().unwrap();
        let store = Store::connect(url.as_str(), dir.path().join("logs"), Duration::from_secs(10))
            .await.unwrap();
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();

        let revision = "c".repeat(40);
        for (build, run, source) in [("mine", "run-mine", "release-build"),
            ("shared", "run-shared", "release-build"), ("submitted", "run-submitted", "submit"),
            ("late", "run-late", "release-build")] {
            sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,status) VALUES($1,'repo',$1,$2,'refs/heads/main','{}','test','building')")
                .bind(build).bind(&revision).execute(store.pool()).await.unwrap();
            sqlx::query("INSERT INTO ci_run(id,workflow_id,workflow_path,repo_url,git_ref,sha,status,source) VALUES($1,'platform','api.yml','repo','refs/heads/main',$2,'running',$3)")
                .bind(run).bind(&revision).bind(source).execute(store.pool()).await.unwrap();
            sqlx::query("INSERT INTO ci_release_build_run(build_id,workflow_path,run_id) VALUES($1,'api.yml',$2)")
                .bind(build).bind(run).execute(store.pool()).await.unwrap();
        }
        for (environment, request, build) in [("production", "r-mine", "mine"), ("production", "r-shared", "shared"),
            ("stage", "r-shared-too", "shared"), ("production", "r-submitted", "submitted"), ("stage", "r-late", "late")] {
            sqlx::query("INSERT INTO ci_release_promotion_request(environment,service,request_id,revision,build_id,actor)
                VALUES($1,'api',$2,$3,$4,'asker')")
                .bind(environment).bind(request).bind(&revision).bind(build).execute(store.pool()).await.unwrap();
        }
        let ask = |environment: &str, request: &str| CancelRequest {
            environment: environment.into(), service: "api".into(), request_id: request.into(),
        };
        let run_status = |run: &'static str| {
            let store = &store;
            async move { store.get_run(run).await.unwrap().unwrap().status }
        };

        let open = open_requests(&store, "production", "api").await.unwrap();
        let mine = open.as_array().unwrap().iter().find(|r| r["request_id"] == "r-mine").unwrap().clone();
        assert_eq!(mine["cancellable"], true);
        assert_eq!(mine["runs"], json!(["run-mine"]));
        assert_eq!(building(&store, "production", "api").await.unwrap().len(), 3);

        let cancelled = cancel(&store, ask("production", "r-mine"), "operator").await.unwrap();
        assert_eq!(cancelled["status"], "cancelled");
        assert_eq!(cancelled["error"], "cancelled by operator");
        assert_eq!(run_status("run-mine").await, "cancelled");
        assert_eq!(cancel(&store, ask("production", "r-mine"), "someone").await.unwrap()["error"],
            "cancelled by operator", "a repeated cancellation changes nothing");
        assert!(building(&store, "production", "api").await.unwrap().iter().all(|r| r["request_id"] != "r-mine"),
            "a cancelled request no longer stands in the way of another");
        let open = open_requests(&store, "production", "api").await.unwrap();
        let mine = open.as_array().unwrap().iter().find(|r| r["request_id"] == "r-mine").unwrap().clone();
        assert_eq!(mine["cancellable"], false);

        cancel(&store, ask("production", "r-shared"), "operator").await.unwrap();
        assert_eq!(run_status("run-shared").await, "running", "another request still waits for this build");
        cancel(&store, ask("stage", "r-shared-too"), "operator").await.unwrap();
        assert_eq!(run_status("run-shared").await, "cancelled");
        cancel(&store, ask("production", "r-submitted"), "operator").await.unwrap();
        assert_eq!(run_status("run-submitted").await, "running", "a submission's own run is not ours to stop");
        assert!(cancel(&store, ask("stage", "r-mine"), "operator").await.unwrap_err().to_string().contains("unknown"));

        // The build finishes anyway, as a step already executing can. Neither
        // reconciliation nor a promotion already under way may deploy it.
        let manifest = json!({"version":2,"retained":true,"build_id":"mine","repository":"repo","revision":revision,
            "components":{"api":{"id":"artifact","run_id":"run-mine","workflow":"api.yml","job":"linux",
            "name":"binary","sink":"artifacts","uri":"retained-api","sha256":"d".repeat(64),"size_bytes":73}}});
        sqlx::query("UPDATE ci_release_build SET status='ready' WHERE id='mine'").execute(store.pool()).await.unwrap();
        sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,manifest,manifest_sha256,created_by,build_id) VALUES('mine','repo','mine',$1,$2,'test','mine')")
            .bind(&manifest).bind(hex::encode(Sha256::digest(serde_json::to_vec(&manifest).unwrap())))
            .execute(store.pool()).await.unwrap();
        settle_requests(&store, |_, _| async { Ok(false) },
            |request, _| async move { panic!("admitted {}", request.request_id) }).await.unwrap();
        let bundle = super::bundle(&store, "mine").await.unwrap();
        let policy = policy();
        let source = serde_json::to_vec(&crate::trigger::GitPatchSource {
            base_revision: revision.clone(), target_tree: "b".repeat(40),
            patch_base64: String::new(), workflows: BTreeMap::new(),
            changes: crate::paths::Changes::unknown("cancel test"),
        }).unwrap();
        let deploy = |environment: &str, request: &str| Request {
            environment: environment.into(), service: Some("api".into()),
            bundle_id: "mine".into(), request_id: request.into(), recover: false,
        };
        let plan_for = |environment: &str| super::plan(environment, &policy).unwrap();
        let refused = persist(&store, &deploy("production", "r-mine"), &policy, &bundle,
            &plan_for("production"), &source, "asker", false).await.unwrap_err();
        assert!(refused.to_string().contains("was cancelled"), "{refused:#}");

        // The other way round: once the promotion exists, it is too late.
        persist(&store, &deploy("stage", "r-late"), &policy, &bundle,
            &plan_for("stage"), &source, "asker", false).await.unwrap();
        let late = cancel(&store, ask("stage", "r-late"), "operator").await.unwrap_err();
        assert!(late.to_string().contains("already deploying"), "{late:#}");
        assert_eq!(run_status("run-late").await, "running");

        // Admission of one service is one at a time, and independent of others.
        let mut first = store.pool().begin().await.unwrap();
        let mut second = store.pool().begin().await.unwrap();
        assert!(lock_requests(&mut first, "production", "api").await.unwrap());
        assert!(!lock_requests(&mut second, "production", "api").await.unwrap());
        assert!(lock_requests(&mut second, "production", "worker").await.unwrap());
        drop(first);
    }

    #[tokio::test]
    #[ignore = "requires disposable CI_TEST_DATABASE_URL"]
    async fn promotion_persistence_is_idempotent_scoped_and_tracks_completion() {
        let base = std::env::var("CI_TEST_DATABASE_URL").unwrap();
        let admin = sqlx::PgPool::connect(&base).await.unwrap();
        let schema = format!("promotion_{}", uuid::Uuid::new_v4().simple());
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
        // Exercise an upgrade from the original environment schema, not only a
        // fresh database. Historical rows remain explicitly unattributed.
        for migration in crate::store::embedded_migrations()
            .into_iter()
            .filter(|m| m.name.as_str() < "052")
        {
            sqlx::raw_sql(&migration.sql)
                .execute(store.pool())
                .await
                .unwrap();
        }
        sqlx::query("INSERT INTO ci_release_environment(name,repository,automation_held) VALUES('legacy','repo',true)")
            .execute(store.pool()).await.unwrap();
        sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,manifest,manifest_sha256,created_by) VALUES('legacy-bundle','repo','legacy','{}','legacy-digest','test')")
            .execute(store.pool()).await.unwrap();
        let mut tx = store.pool().begin().await.unwrap();
        // Seed the historical schema directly: the current run writer requires
        // columns added by later migrations (for example namespace).
        sqlx::query("INSERT INTO ci_run(id,workflow_id,workflow_path,repo_url,git_ref,sha,status) VALUES('legacy-run','platform','release.yml','repo','refs/heads/main',$1,'queued')")
            .bind("a".repeat(40)).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO ci_release_promotion(run_id,environment,request_id,bundle_id,automatic,policy) VALUES('legacy-run','legacy','legacy-request','legacy-bundle',false,'{}')")
            .execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE ci_release_environment SET current_bundle='legacy-bundle',previous_bundle='legacy-bundle',active_run='legacy-run' WHERE name='legacy'")
            .execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();
        let old_retry = sqlx::query("INSERT INTO ci_release_promotion(run_id,environment,request_id,bundle_id,automatic,policy) VALUES('legacy-run','legacy','legacy-request','legacy-bundle',false,'{}') ON CONFLICT(environment,request_id) DO NOTHING")
            .execute(store.pool()).await.unwrap();
        assert_eq!(old_retry.rows_affected(), 0);
        let legacy: Value = sqlx::query_scalar(
            "SELECT to_jsonb(e) FROM ci_release_environment e WHERE name='legacy'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert!(legacy.get("service").is_none());
        assert_eq!(legacy["automation_held"], true);
        assert_eq!(legacy["current_bundle"], "legacy-bundle");
        assert_eq!(legacy["previous_bundle"], "legacy-bundle");
        assert_eq!(legacy["active_run"], "legacy-run");
        let legacy_history = service_view(&store, "legacy", "").await.unwrap();
        assert!(legacy_history["history"][0].get("service").is_none());
        assert_eq!(legacy_history["history"][0]["request_id"], "legacy-request");
        assert!(service_view(&store, "legacy", "api").await.unwrap()["state"].is_null());
        let policy = policy();
        let plan = plan("stage", &policy).unwrap();
        for id in ["old", "new", "candidate"] {
            let revision = match id {
                "old" => "a",
                "new" => "b",
                _ => "c",
            }
            .repeat(40);
            let manifest = json!({"version":2,"retained":true,"build_id":id,"repository":"repo","revision":revision,
                "components":{"api":{"id":"artifact","run_id":"build","workflow":"api.yml","job":"linux",
                "name":"binary","sink":"artifacts","uri":"retained-api","sha256":"d".repeat(64),"size_bytes":73}}});
            sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,status) VALUES($1,'repo',$1,$2,'refs/heads/main','{}','test','ready')")
                .bind(id).bind(&revision).execute(store.pool()).await.unwrap();
            sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,manifest,manifest_sha256,created_by,build_id) VALUES($1,'repo',$1,$2,$3,'test',$1)")
                .bind(id).bind(&manifest).bind(hex::encode(Sha256::digest(serde_json::to_vec(&manifest).unwrap())))
                .execute(store.pool()).await.unwrap();
        }
        sqlx::query("UPDATE ci_release_build SET created_at=CASE WHEN id='new' THEN now()-interval '1 hour' ELSE now()-interval '2 hours' END")
            .execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_release_bundle SET created_at=CASE WHEN id='old' THEN now() ELSE now()-interval '30 minutes' END")
            .execute(store.pool()).await.unwrap();
        assert_eq!(
            latest_ready(&store, "repo", "api", "refs/heads/main")
                .await
                .unwrap()
                .as_deref(),
            Some("new"),
            "a slow old build must not displace a newer build"
        );
        // A successful branch deployment is not production eligibility. Keep
        // its immutable provenance through manual admission and execution.
        {
            let mut preview = super::bundle(&store, "old").await.unwrap()["manifest"].clone();
            preview["version"] = json!(3);
            preview["build_id"] = json!("preview");
            preview["branch"] = json!({"git_ref":"refs/heads/feature","environment":"stage-preview"});
            sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,status) VALUES('preview','repo','preview',$1,'refs/heads/feature',$2,'admin','ready')")
                .bind("a".repeat(40)).bind(json!({"branch":preview["branch"]}))
                .execute(store.pool()).await.unwrap();
            sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,manifest,manifest_sha256,created_by,build_id) VALUES('preview','repo','preview',$1,$2,'admin','preview')")
                .bind(&preview).bind(hex::encode(Sha256::digest(serde_json::to_vec(&preview).unwrap())))
                .execute(store.pool()).await.unwrap();
            assert_eq!(latest_ready(&store, "repo", "api", "refs/heads/main").await.unwrap().as_deref(), Some("new"),
                "a newer branch candidate must not displace an automatic merged candidate");
            // Old controllers could retain a version-2 bundle for a disposable
            // target. Ignore it too; manifest version alone does not prove trunk.
            sqlx::query("UPDATE ci_release_bundle SET manifest=jsonb_set(manifest - 'branch','{version}','2') WHERE id='preview'")
                .execute(store.pool()).await.unwrap();
            assert_eq!(latest_ready(&store, "repo", "api", "refs/heads/main").await.unwrap().as_deref(), Some("new"));
            assert_eq!(latest_ready(&store, "repo", "api", "refs/heads/feature").await.unwrap().as_deref(), Some("preview"));
            sqlx::query("UPDATE ci_release_bundle SET manifest=$1 WHERE id='preview'")
                .bind(&preview).execute(store.pool()).await.unwrap();
            let preview = super::bundle(&store, "preview").await.unwrap();
            let mut target = policy.clone();
            target.allow_branch_builds = true;
            let plan = super::plan("stage-preview", &target).unwrap();
            let source = serde_json::to_vec(&crate::trigger::GitPatchSource {
                base_revision: "a".repeat(40), target_tree: "b".repeat(40),
                patch_base64: String::new(), workflows: BTreeMap::new(),
                changes: crate::paths::Changes::unknown("branch test"),
            }).unwrap();
            let mut request = Request { environment: "stage-preview".into(), service: Some("api".into()),
                bundle_id: "preview".into(), request_id: "branch-test".into(), recover: false };
            assert!(persist(&store, &request, &policy, &preview, &plan, &source, "admin", false).await.is_err());
            assert!(persist(&store, &request, &target, &preview, &plan, &source, "auto", true).await.is_err());
            let admitted = persist(&store, &request, &target, &preview, &plan, &source, "admin", false).await.unwrap();
            let run = admitted["run_id"].as_str().unwrap();
            let execution = bundle_for_run(&store, run).await.unwrap().unwrap();
            assert_eq!(execution["manifest"]["branch"], preview["manifest"]["branch"]);
            assert_eq!(execution["manifest"]["revision"], "a".repeat(40));
            let retry = persist(&store, &request, &target, &preview, &plan, &source, "admin", false).await.unwrap();
            assert_eq!(retry["run_id"], admitted["run_id"]);
            sqlx::query("UPDATE ci_release_service_promotion SET completed_at=now() WHERE run_id=$1")
                .bind(run).execute(store.pool()).await.unwrap();
            sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
                .bind(run).execute(store.pool()).await.unwrap();
            target.requires = vec!["stage-preview".into()];
            request.environment = "production".into();
            for recover in [false, true] {
                request.recover = recover;
                assert!(persist(&store, &request, &target, &preview, &plan, &source, "admin", false)
                    .await.unwrap_err().to_string().contains("restricted"),
                    "even an opted-in destination and prior staging success cannot retarget branch artifacts");
            }
            // Corrupting the marker without changing its immutable digest fails closed.
            sqlx::query("UPDATE ci_release_bundle SET manifest=jsonb_set(manifest,'{branch,environment}','\"production\"') WHERE id='preview'")
                .execute(store.pool()).await.unwrap();
            assert!(super::bundle(&store, "preview").await.is_err());
        }
        let mut bundle = super::bundle(&store, "old").await.unwrap();
        let mut request = Request {
            environment: "stage".into(),
            service: Some("api".into()),
            bundle_id: "old".into(),
            request_id: "first".into(),
            recover: false,
        };
        let source = serde_json::to_vec(&crate::trigger::GitPatchSource {
            base_revision: "a".repeat(40),
            target_tree: "b".repeat(40),
            patch_base64: String::new(),
            workflows: BTreeMap::new(),
            changes: crate::paths::Changes::unknown("retained release"),
        })
        .unwrap();
        // A mode change after policy resolution must still prevent automatic
        // admission. It must neither affect another environment nor block a
        // later explicit deployment below.
        sqlx::query("INSERT INTO ci_release_service_environment(name,service,repository,deployment_mode)
            VALUES('stage','api','repo','manual')")
            .execute(store.pool()).await.unwrap();
        let automatic = Policy { mode: Mode::Automatic, ..policy.clone() };
        assert!(persist(&store, &request, &automatic, &bundle, &plan, &source, "automatic", true)
            .await.unwrap_err().to_string().contains("manual promotion"));
        assert_eq!(effective_mode(&store, "stage", "api", Mode::Automatic).await.unwrap(), Mode::Manual);
        assert_eq!(effective_mode(&store, "production", "api", Mode::Automatic).await.unwrap(), Mode::Automatic);
        request.recover = true;
        assert!(
            persist(
                &store, &request, &policy, &bundle, &plan, &source, "alice", false
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("last complete")
        );
        request.recover = false;
        let (a, b) = tokio::join!(
            persist(
                &store, &request, &policy, &bundle, &plan, &source, "alice", false
            ),
            persist(
                &store, &request, &policy, &bundle, &plan, &source, "bob", false
            )
        );
        let run = a.unwrap()["run_id"].as_str().unwrap().to_owned();
        assert_eq!(b.unwrap()["run_id"], run);
        sqlx::query("UPDATE ci_release_service_environment SET deployment_mode=NULL WHERE name='stage' AND service='api'")
            .execute(store.pool()).await.unwrap();
        let conflicting = Request {
            environment: request.environment.clone(),
            service: request.service.clone(),
            bundle_id: "new".into(),
            request_id: request.request_id.clone(),
            recover: false,
        };
        let different = super::bundle(&store, "new").await.unwrap();
        assert!(
            persist(
                &store,
                &conflicting,
                &policy,
                &different,
                &plan,
                &source,
                "operator",
                false
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("request_id already selects another release")
        );
        assert_eq!(
            crate::release::deployment_source(&store, &run)
                .await
                .unwrap()
                .0,
            "a".repeat(40)
        );
        let artifact = crate::submission::artifact(&store, &run, "api.yml", "binary", None)
            .await
            .unwrap();
        assert_eq!(artifact.size_bytes, 73);
        assert_eq!(artifact.digest.as_deref(), Some("d".repeat(64).as_str()));
        assert!(
            crate::release::get(&store, &run).await.unwrap().is_none(),
            "promotion must not fabricate a Git receipt"
        );
        sqlx::query("UPDATE ci_release_bundle SET manifest=jsonb_set(manifest,'{revision}','\"tampered\"') WHERE id='old'")
            .execute(store.pool()).await.unwrap();
        assert!(
            crate::release::deployment_source(&store, &run)
                .await
                .is_err()
        );
        sqlx::query("UPDATE ci_release_bundle SET manifest=$1 WHERE id='old'")
            .bind(&bundle["manifest"])
            .execute(store.pool())
            .await
            .unwrap();
        request.request_id = "second".into();
        assert!(
            persist(
                &store, &request, &policy, &bundle, &plan, &source, "alice", false
            )
            .await
            .is_err()
        );
        // A busy stage does not block a different environment.
        request.environment = "production".into();
        persist(
            &store, &request, &policy, &bundle, &plan, &source, "alice", false,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(&run)
            .execute(store.pool())
            .await
            .unwrap();
        let job: String =
            sqlx::query_scalar("SELECT id FROM ci_job WHERE run_id=$1 AND base_id='first'")
                .bind(&run)
                .fetch_one(store.pool())
                .await
                .unwrap();
        store
            .create_step(
                "rollout-step",
                &job,
                0,
                "rollout",
                Some("ci/rollout-service"),
            )
            .await
            .unwrap();
        sqlx::query("INSERT INTO ci_service_deployment(id,step_id,run_id,job_id,service_id,request_hash,status,sha,git_ref) VALUES('rollout','rollout-step',$1,$2,'api','hash','running','revision','refs/heads/main')")
            .bind(&run).bind(&job).execute(store.pool()).await.unwrap();
        finish(&store).await.unwrap();
        let active: Option<String> =
            sqlx::query_scalar("SELECT active_run FROM ci_release_service_environment WHERE name='stage' AND service='api'")
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(
            active.as_deref(),
            Some(run.as_str()),
            "run completion must not hide an unresolved rollout"
        );
        let waiting_policy = Policy {
            requires: vec!["stage".into()],
            ..policy.clone()
        };
        let waiting_request = Request {
            environment: "waiting-production".into(),
            service: Some("api".into()),
            bundle_id: "old".into(),
            request_id: "waiting".into(),
            recover: false,
        };
        assert!(
            persist(
                &store,
                &waiting_request,
                &waiting_policy,
                &bundle,
                &plan,
                &source,
                "alice",
                false
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("prerequisite stage")
        );
        sqlx::query("UPDATE ci_service_deployment SET status='passed' WHERE id='rollout'")
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        let state = sqlx::query(
            "SELECT * FROM ci_release_service_environment WHERE name='stage' AND service='api'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(state.get::<String, _>("current_bundle"), "old");
        assert!(state.get::<Option<String>, _>("previous_bundle").is_none());
        assert!(!state.get::<bool, _>("automation_held"),
            "a successful manual promotion must not pause automatic deployment");
        request.environment = "stage".into();
        request.bundle_id = "new".into();
        bundle = super::bundle(&store, "new").await.unwrap();
        assert!(
            persist(
                &store, &request, &policy, &bundle, &plan, &source, "policy", true
            )
            .await
            .is_err()
        );
        let automatic = Policy {
            mode: Mode::Automatic,
            ..policy.clone()
        };
        let next = persist(
            &store, &request, &automatic, &bundle, &plan, &source, "policy", true,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
            .bind(next["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        let current: String = sqlx::query_scalar(
            "SELECT current_bundle FROM ci_release_service_environment WHERE name='stage' AND service='api'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            current, "old",
            "failed promotion must not advance the environment"
        );
        request.request_id = "retry".into();
        let next = persist(
            &store, &request, &policy, &bundle, &plan, &source, "alice", false,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(next["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        let state = sqlx::query(
            "SELECT * FROM ci_release_service_environment WHERE name='stage' AND service='api'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(state.get::<String, _>("current_bundle"), "new");
        assert_eq!(state.get::<String, _>("previous_bundle"), "old");
        let toggle = |held| AutomationRequest {
            environment: "stage".into(),
            service: Some("api".into()),
            held,
        };
        assert!(
            set_automation(&store, &policy, toggle(false))
                .await
                .is_err()
        );
        set_automation(&store, &automatic, toggle(false))
            .await
            .unwrap();
        let mut scoped = automatic.clone();
        scoped.repository = "unrelated-environment-default".into();
        scoped.mode = Mode::Manual;
        scoped.workflow.clear();
        scoped.services.insert(
            "api".into(),
            serde_json::from_value(json!({
                "repository":policy.repository,"mode":"automatic","workflow":policy.workflow
            }))
            .unwrap(),
        );
        set_automation(&store, &scoped, toggle(true)).await.unwrap();
        set_automation(&store, &scoped, toggle(false))
            .await
            .unwrap();
        scoped.services.get_mut("api").unwrap().mode = Some(Mode::Manual);
        scoped.mode = Mode::Automatic;
        assert!(
            set_automation(&store, &scoped, toggle(false))
                .await
                .is_err()
        );
        request.request_id = "repeat-current".into();
        let repeated = persist(
            &store, &request, &automatic, &bundle, &plan, &source, "policy", true,
        )
        .await
        .unwrap();
        // Hold may stop future admissions while the admitted rollout finishes.
        set_automation(&store, &automatic, toggle(true))
            .await
            .unwrap();
        assert!(
            set_automation(&store, &automatic, toggle(false))
                .await
                .is_err()
        );
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(repeated["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        let previous: String = sqlx::query_scalar(
            "SELECT previous_bundle FROM ci_release_service_environment WHERE name='stage' AND service='api'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            previous, "old",
            "redeploying current must preserve rollback target"
        );
        assert!(service_view(&store, "stage", "api").await.unwrap()["state"]["automation_held"]
            .as_bool().unwrap(), "a successful deployment must preserve an explicit operator hold");
        set_automation(&store, &automatic, toggle(false))
            .await
            .unwrap();
        // A passed different bundle is not sufficient, for either admission mode.
        let gated = Policy {
            requires: vec!["stage".into()],
            ..automatic.clone()
        };
        let mut gated_request = Request {
            environment: "gated-production".into(),
            service: Some("api".into()),
            bundle_id: "candidate".into(),
            request_id: "gated".into(),
            recover: false,
        };
        let candidate = super::bundle(&store, "candidate").await.unwrap();
        for auto in [false, true] {
            let error = persist(
                &store,
                &gated_request,
                &gated,
                &candidate,
                &plan,
                &source,
                "operator",
                auto,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("prerequisite stage"));
        }
        gated_request.bundle_id = "new".into();
        let strict = Policy { require_verification: true, ..gated.clone() };
        let error = persist(&store, &gated_request, &strict, &bundle, &plan, &source, "operator", false)
            .await.unwrap_err();
        assert!(error.to_string().contains("prerequisite stage"), "legacy success must not pass a verified promotion gate");
        // Separate CI databases use artifact identity, not their local bundle IDs.
        let selection = crate::release_receipt::Selection {
            environment: "stage".into(), service: "api".into(), repository: "repo".into(),
            revision: bundle["manifest"]["revision"].as_str().unwrap().into(),
            artifact_sha256: bundle["manifest"]["components"]["api"]["sha256"].as_str().unwrap().into(),
        };
        assert!(crate::release_receipt::export(&store, selection.clone()).await.unwrap().is_none());
        let (source_run, original_policy): (String, Value) = sqlx::query_as(
            "SELECT p.run_id,p.policy FROM ci_release_service_promotion p
            JOIN ci_run r ON r.id=p.run_id
            WHERE p.environment='stage' AND p.service='api' AND p.bundle_id='new'
            AND r.status='success' ORDER BY p.completed_at DESC LIMIT 1")
            .fetch_one(store.pool()).await.unwrap();
        sqlx::query("INSERT INTO ci_release_service_deployment(id,run_id,environment,service,source,obligations,bundle_id,revision,status,created_at,completed_at)
            VALUES('receipt-fixture',$1,'stage','api','promotion','[]','new',$2,'success',now(),now())")
            .bind(&source_run).bind(&selection.revision).execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_release_service_promotion SET policy=jsonb_set(policy,'{require_verification}','true') WHERE run_id=$1")
            .bind(&source_run).execute(store.pool()).await.unwrap();
        assert!(crate::release_receipt::export(&store, selection.clone()).await.unwrap().is_none(), "deployment success without verification is insufficient");
        // Actual complete verification, including legacy optional suites, is
        // evidence. The admission flag alone is neither necessary nor sufficient.
        sqlx::query("UPDATE ci_release_service_promotion SET policy=policy ||
            '{\"require_verification\":false,\"verification\":{\"first\":{},\"second\":{}}}'::jsonb WHERE run_id=$1")
            .bind(&source_run).execute(store.pool()).await.unwrap();
        for target in ["first", "second"] {
            let id = format!("receipt-{target}");
            sqlx::query("INSERT INTO ci_job(id,run_id,job_key,base_id,display,status,plan)
                VALUES($1,$2,$3,$3,$3,'success',$4)")
                .bind(&id).bind(&source_run).bind(format!("verify-{target}"))
                .bind(json!({"steps":[{"uses":"ci/verify-deployment","with":{"suite":"{}"}}]}))
                .execute(store.pool()).await.unwrap();
            sqlx::query("INSERT INTO ci_step(id,job_id,idx,name,uses,status)
                VALUES($1,$1,0,'verify','ci/verify-deployment','success')")
                .bind(&id).execute(store.pool()).await.unwrap();
            sqlx::query("INSERT INTO ci_release_verification(step_id,run_id,revision,suite,results)
                VALUES($1,$2,$3,'{}','[]')")
                .bind(&id).bind(&source_run).bind(&selection.revision).execute(store.pool()).await.unwrap();
            if target == "first" {
                assert!(crate::release_receipt::export(&store, selection.clone()).await.unwrap().is_none(),
                    "one verified target cannot cover an unverified target");
            }
        }
        let exported = crate::release_receipt::export(&store, selection.clone()).await.unwrap().unwrap();
        assert_eq!(exported.run_id, source_run);
        sqlx::query("UPDATE ci_release_verification SET suite='{\"different\":true}' WHERE step_id='receipt-second'")
            .execute(store.pool()).await.unwrap();
        assert!(crate::release_receipt::export(&store, selection.clone()).await.unwrap().is_none(),
            "verification must match the frozen suite");
        sqlx::query("UPDATE ci_release_verification SET suite='{}' WHERE step_id='receipt-second'")
            .execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
            .bind(&source_run).execute(store.pool()).await.unwrap();
        assert!(crate::release_receipt::export(&store, selection.clone()).await.unwrap().is_none(), "failed runs cannot supply passing evidence");
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(&source_run).execute(store.pool()).await.unwrap();
        for field in ["environment", "service", "repository", "revision", "artifact_sha256"] {
            let mut wrong = serde_json::to_value(&selection).unwrap();
            wrong[field] = json!("different");
            assert!(crate::release_receipt::export(&store, serde_json::from_value(wrong).unwrap()).await.unwrap().is_none(), "{field}");
        }
        sqlx::query("DELETE FROM ci_release_verification WHERE run_id=$1").bind(&source_run).execute(store.pool()).await.unwrap();
        sqlx::query("DELETE FROM ci_job WHERE id IN ('receipt-first','receipt-second')").execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_release_service_promotion SET policy=$2 WHERE run_id=$1")
            .bind(&source_run).bind(original_policy).execute(store.pool()).await.unwrap();
        sqlx::query("DELETE FROM ci_release_service_deployment WHERE id='receipt-fixture'")
            .execute(store.pool()).await.unwrap();
        let mut remote = strict.clone();
        remote.prerequisite_sources.insert("stage".into(), crate::release_receipt::Source {
            url: "https://stage.example/release-verification-receipt".into(),
            token_secret: "STAGE_RECEIPT_TOKEN".into(),
        });
        let receipt = crate::release_receipt::Receipt {
            selection, deployment_id: "source-deployment".into(), run_id: "source-run".into(),
        };
        remote.prerequisite_receipts.insert("stage".into(), receipt.clone());
        let decoded: Policy = serde_json::from_value(serde_json::to_value(&remote).unwrap()).unwrap();
        assert!(decoded.prerequisite_receipts.is_empty(), "operator input cannot supply passing evidence");
        let remote_request = Request { environment: "remote-production".into(), request_id: "remote".into(), ..gated_request.clone() };
        for field in ["environment", "service", "repository", "revision", "artifact_sha256"] {
            let mut wrong = serde_json::to_value(&receipt).unwrap();
            wrong["selection"][field] = json!("different");
            remote.prerequisite_receipts.insert("stage".into(), serde_json::from_value(wrong).unwrap());
            assert!(persist(&store, &remote_request, &remote, &bundle, &plan, &source, "operator", false)
                .await.unwrap_err().to_string().contains("prerequisite stage"), "{field} must match");
        }
        remote.prerequisite_receipts.insert("stage".into(), receipt.clone());
        let promoted = persist(&store, &remote_request, &remote, &bundle, &plan, &source, "operator", false).await.unwrap();
        let saved: Value = sqlx::query_scalar("SELECT policy->'prerequisite_receipts'->'stage' FROM ci_release_service_promotion WHERE run_id=$1")
            .bind(promoted["run_id"].as_str()).fetch_one(store.pool()).await.unwrap();
        assert_eq!(saved, serde_json::to_value(receipt).unwrap());
        persist(
            &store,
            &gated_request,
            &gated,
            &bundle,
            &plan,
            &source,
            "operator",
            false,
        )
        .await
        .unwrap();

        // A -> B succeeded; C fails. Recovery must restore B, never A.
        request.bundle_id = "candidate".into();
        request.request_id = "partial-failure".into();
        let failed = persist(
            &store, &request, &policy, &candidate, &plan, &source, "operator", false,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
            .bind(failed["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        request.recover = true;
        request.request_id = "recovery".into();
        request.bundle_id = "new".into();
        assert!(
            persist(
                &store, &request, &policy, &bundle, &plan, &source, "operator", false
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("in progress")
        );
        finish(&store).await.unwrap();
        request.bundle_id = "old".into();
        let old = super::bundle(&store, "old").await.unwrap();
        assert!(
            persist(
                &store, &request, &policy, &old, &plan, &source, "operator", false
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("last complete")
        );
        request.bundle_id = "new".into();
        // Policy changes must not block recovery to the known-good release.
        let changed_policy = Policy {
            requires: vec!["new-prerequisite".into()],
            ..policy.clone()
        };
        let recovered = persist(
            &store,
            &request,
            &changed_policy,
            &bundle,
            &plan,
            &source,
            "operator",
            false,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(recovered["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        let state = sqlx::query(
            "SELECT * FROM ci_release_service_environment WHERE name='stage' AND service='api'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(state.get::<String, _>("current_bundle"), "new");
        assert_eq!(state.get::<String, _>("previous_bundle"), "old");
        assert!(state.get::<bool, _>("automation_held"));
        request.request_id = "not-a-failure".into();
        assert!(
            persist(
                &store, &request, &policy, &bundle, &plan, &source, "operator", false
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("settled failed")
        );

        let api_before = service_view(&store, "stage", "api").await.unwrap();
        let mut worker_manifest = candidate["manifest"].clone();
        let component = worker_manifest["components"]["api"].clone();
        worker_manifest["components"] = json!({"worker":component});
        worker_manifest["build_id"] = json!("worker");
        sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,status) VALUES('worker','repo','worker',$1,'refs/heads/main','{}','test','ready')")
            .bind(worker_manifest["revision"].as_str()).execute(store.pool()).await.unwrap();
        sqlx::query("INSERT INTO ci_release_bundle(id,repository,name,manifest,manifest_sha256,created_by,build_id) VALUES('worker','repo','worker',$1,$2,'test','worker')")
            .bind(&worker_manifest).bind(hex::encode(Sha256::digest(serde_json::to_vec(&worker_manifest).unwrap())))
            .execute(store.pool()).await.unwrap();
        let worker = super::bundle(&store, "worker").await.unwrap();
        let mut worker_request = Request {
            environment: "stage".into(),
            service: Some("worker".into()),
            bundle_id: "worker".into(),
            request_id: "first".into(),
            recover: false,
        };
        // Same request ID is independent across services. Cross-service input
        // is rejected before a database identity or run can be created.
        assert!(
            persist(
                &store,
                &worker_request,
                &policy,
                &bundle,
                &plan,
                &source,
                "operator",
                false
            )
            .await
            .is_err()
        );
        let admitted = persist(
            &store,
            &worker_request,
            &policy,
            &worker,
            &plan,
            &source,
            "operator",
            false,
        )
        .await
        .unwrap();
        let duplicate = persist(
            &store,
            &worker_request,
            &policy,
            &worker,
            &plan,
            &source,
            "operator",
            false,
        )
        .await
        .unwrap();
        assert_eq!(admitted["run_id"], duplicate["run_id"]);
        assert_eq!(admitted, duplicate);
        assert_eq!(
            api_before,
            service_view(&store, "stage", "api").await.unwrap()
        );
        assert_eq!(
            latest_ready(&store, "repo", "api", "refs/heads/main")
                .await
                .unwrap()
                .as_deref(),
            Some("new")
        );
        assert_eq!(
            latest_ready(&store, "repo", "worker", "refs/heads/main")
                .await
                .unwrap()
                .as_deref(),
            Some("worker")
        );
        // Worker is active while API admits and settles a failed candidate.
        request.recover = false;
        request.bundle_id = "candidate".into();
        request.request_id = "isolated-failure".into();
        let api_failed = persist(
            &store, &request, &policy, &candidate, &plan, &source, "operator", false,
        )
        .await
        .unwrap();
        let worker_before = service_view(&store, "stage", "worker").await.unwrap();
        set_automation(
            &store,
            &automatic,
            AutomationRequest {
                environment: "stage".into(),
                service: Some("api".into()),
                held: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            worker_before,
            service_view(&store, "stage", "worker").await.unwrap()
        );
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
            .bind(api_failed["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        assert_eq!(
            worker_before,
            service_view(&store, "stage", "worker").await.unwrap()
        );
        request.recover = true;
        request.bundle_id = "new".into();
        request.request_id = "isolated-recovery".into();
        let rollback = persist(
            &store, &request, &policy, &bundle, &plan, &source, "operator", false,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(rollback["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        assert_eq!(
            worker_before,
            service_view(&store, "stage", "worker").await.unwrap()
        );
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1")
            .bind(admitted["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        let api_after = service_view(&store, "stage", "api").await.unwrap();
        worker_request.request_id = "retry-worker".into();
        let retried = persist(
            &store,
            &worker_request,
            &policy,
            &worker,
            &plan,
            &source,
            "operator",
            false,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE ci_run SET status='success' WHERE id=$1")
            .bind(retried["run_id"].as_str())
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        assert_eq!(
            api_after,
            service_view(&store, "stage", "api").await.unwrap()
        );
        // Re-running the whole embedded migration set preserves both histories
        // and the legacy namespace without fabricating service state.
        let worker_after = service_view(&store, "stage", "worker").await.unwrap();
        store.migrate().await.unwrap();
        assert_eq!(
            api_after,
            service_view(&store, "stage", "api").await.unwrap()
        );
        assert_eq!(
            worker_after,
            service_view(&store, "stage", "worker").await.unwrap()
        );
        let legacy_view = service_view(&store, "legacy", "").await.unwrap();
        assert_eq!(legacy_view["state"], legacy);
        // Old admission/upsert and name-only updates remain usable even when
        // two scoped services already occupy the same environment name.
        let old_insert = sqlx::query(
            "INSERT INTO ci_release_environment(name,repository) VALUES('stage','repo') ON CONFLICT(name) DO NOTHING",
        );
        old_insert.execute(store.pool()).await.unwrap();
        sqlx::query("INSERT INTO ci_release_environment(name,repository) VALUES('stage','repo') ON CONFLICT(name) DO NOTHING")
            .execute(store.pool()).await.unwrap();
        let updated = sqlx::query(
            "UPDATE ci_release_environment SET automation_held=true WHERE name='stage'",
        )
        .execute(store.pool())
        .await
        .unwrap();
        assert_eq!(updated.rows_affected(), 1);
        assert_eq!(
            api_after,
            service_view(&store, "stage", "api").await.unwrap()
        );
        assert_eq!(
            worker_after,
            service_view(&store, "stage", "worker").await.unwrap()
        );

        // Historical manifests remain intact but cannot authorize execution,
        // even if a caller retries an old run rather than admitting a new one.
        let mut historical_manifest =
            super::bundle(&store, "old").await.unwrap()["manifest"].clone();
        historical_manifest["build_id"] = json!("legacy-build");
        historical_manifest["components"]["worker"] =
            historical_manifest["components"]["api"].clone();
        sqlx::query("INSERT INTO ci_release_build(id,repository,name,revision,git_ref,policy,created_by,status) SELECT 'legacy-build',repository,'legacy-build',revision,git_ref,policy,created_by,status FROM ci_release_build WHERE id='old'")
            .execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_release_bundle SET manifest=$1,manifest_sha256=$2,build_id='legacy-build' WHERE id='legacy-bundle'")
            .bind(&historical_manifest)
            .bind(hex::encode(Sha256::digest(serde_json::to_vec(&historical_manifest).unwrap())))
            .execute(store.pool()).await.unwrap();
        assert!(
            bundle_for_run(&store, "legacy-run")
                .await
                .unwrap_err()
                .to_string()
                .contains("archived and cannot execute")
        );
        assert_eq!(
            super::bundle(&store, "legacy-bundle").await.unwrap()["manifest"],
            historical_manifest
        );
        let visible = crate::release_catalog::list(&store, None).await.unwrap();
        assert!(visible.iter().any(|r| r["id"] == "old"));
        assert!(!visible.iter().any(|r| r["id"] == "legacy-bundle"));
        let legacy_request = Request {
            environment: "legacy".into(),
            service: Some("api".into()),
            bundle_id: "old".into(),
            request_id: "scoped".into(),
            recover: false,
        };
        let old_bundle = super::bundle(&store, "old").await.unwrap();
        assert!(
            persist(
                &store,
                &legacy_request,
                &policy,
                &old_bundle,
                &plan,
                &source,
                "operator",
                false
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("legacy environment deployment must settle first")
        );
        sqlx::query("UPDATE ci_run SET status='success' WHERE id='legacy-run'")
            .execute(store.pool())
            .await
            .unwrap();
        finish(&store).await.unwrap();
        let settled = service_view(&store, "legacy", "").await.unwrap();
        assert!(settled["state"]["active_run"].is_null());
        assert!(!settled["history"][0]["completed_at"].is_null());
        assert!(service_view(&store, "legacy", "api").await.unwrap()["state"].is_null());
        // Concurrent services sharing a database cannot admit overlapping
        // candidates. A different environment/group remains independent.
        let grouped = Policy {
            serialization_group: Some("shared-db".into()),
            ..policy.clone()
        };
        let worker_bundle = super::bundle(&store, "worker").await.unwrap();
        let api_request = Request {
            environment: "group-test".into(), service: Some("api".into()),
            bundle_id: "old".into(), request_id: "api".into(), recover: false,
        };
        let worker_request = Request {
            service: Some("worker".into()), bundle_id: "worker".into(),
            request_id: "worker".into(), ..api_request.clone()
        };
        let (api, worker) = tokio::join!(
            persist(&store, &api_request, &grouped, &old_bundle, &plan, &source, "test", false),
            persist(&store, &worker_request, &grouped, &worker_bundle, &plan, &source, "test", false)
        );
        assert_ne!(api.is_ok(), worker.is_ok());
        let (winner, loser_request, loser_bundle) = match (api, worker) {
            (Ok(winner), Err(error)) => {
                assert!(error.to_string().contains("serialization group"));
                (winner, worker_request, worker_bundle)
            }
            (Err(error), Ok(winner)) => {
                assert!(error.to_string().contains("serialization group"));
                (winner, api_request, old_bundle)
            }
            _ => unreachable!(),
        };
        let other_environment = Request { environment: "other-group-test".into(), ..loser_request.clone() };
        persist(&store, &other_environment, &grouped, &loser_bundle, &plan, &source, "test", false).await.unwrap();
        let independent = Policy { serialization_group: Some("other-db".into()), ..policy.clone() };
        let admitted = persist(&store, &loser_request, &independent, &loser_bundle, &plan, &source, "test", false).await.unwrap();
        for run in [&winner, &admitted] {
            sqlx::query("UPDATE ci_run SET status='cancelled' WHERE id=$1")
                .bind(run["run_id"].as_str().unwrap()).execute(store.pool()).await.unwrap();
        }
        finish(&store).await.unwrap();
        let retry = Request { request_id: "after-settlement".into(), ..loser_request };
        persist(&store, &retry, &grouped, &loser_bundle, &plan, &source, "test", false).await.unwrap();

        // A timed-out rollout may reconcile after its dependent jobs were
        // skipped. Keep it failed, but allow the next verified main build.
        set_automation(&store, &automatic, toggle(false)).await.unwrap();
        let mut verified = automatic.clone();
        // Service suites still generate mandatory jobs on a mixed environment
        // that does not require verification for every other service.
        assert!(!verified.require_verification);
        for job in ["first", "second"] {
            verified.verification.insert(job.into(), serde_json::from_value(json!({"probes":[
                {"name":"revision","url":"https://service.example/health","status":200,"revision_header":"x-heyo-revision"},
                {"name":"functional","url":"https://service.example/api","status":200,"json":{"/ready":true}}
            ]})).unwrap());
        }
        let rollout = super::plan("stage", &verified).unwrap();
        let failed = Request { environment: "stage".into(), service: Some("api".into()),
            bundle_id: "old".into(), request_id: "timed-out".into(), recover: false };
        let prior = super::bundle(&store, "old").await.unwrap();
        let started = persist(&store, &failed, &verified, &prior, &rollout, &source, "policy", true).await.unwrap();
        let run = started["run_id"].as_str().unwrap();
        let scope = crate::release_policy::ServiceDeploymentScope {
            environment: "stage".into(), service: "api".into(),
            obligations: rollout.jobs.iter().map(|j| crate::release_policy::ServiceDeploymentObligation {
                job: j.key.clone(), step: 0,
            }).collect(),
        };
        let mut tx = store.pool().begin().await.unwrap();
        crate::release_history::enroll(&mut tx, run, "repo", &[scope], "promotion", Some("old"), true).await.unwrap();
        sqlx::query("UPDATE ci_job SET status=CASE WHEN job_key='first' THEN 'failure' ELSE 'skipped' END WHERE run_id=$1")
            .bind(run).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO ci_step(id,job_id,idx,name,uses,status)
            SELECT 'late-effect',id,0,'deploy','ci/rollout-service','failure' FROM ci_job WHERE run_id=$1 AND job_key='first'")
            .bind(run).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO ci_service_deployment(id,step_id,run_id,job_id,service_id,request_hash,status,sha,git_ref)
            SELECT id,id,$1,job_id,'api-first','request','running',$2,'main' FROM ci_step WHERE id='late-effect'")
            .bind(run).bind("a".repeat(40)).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO ci_service_rollout(id,intent,deadline) VALUES('late-effect',$1,now())")
            .bind(json!({"artifact":"d".repeat(64)})).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        finish(&store).await.unwrap();
        assert_eq!(service_view(&store, "stage", "api").await.unwrap()["state"]["active_run"], run);
        sqlx::query("UPDATE ci_service_deployment SET status='passed' WHERE id='late-effect'")
            .execute(store.pool()).await.unwrap();
        finish(&store).await.unwrap();
        assert_eq!(service_view(&store, "stage", "api").await.unwrap()["state"]["active_run"], run);
        sqlx::query("UPDATE ci_run SET status='failure' WHERE id=$1").bind(run).execute(store.pool()).await.unwrap();
        finish(&store).await.unwrap();
        let settled = service_view(&store, "stage", "api").await.unwrap();
        assert_eq!(settled["history"][0]["status"], "failure");
        assert_eq!(settled["state"]["automation_held"], false);
        assert!(settled["state"]["active_run"].is_null());
        let replay = Request {request_id: "replay".into(), ..failed.clone()};
        assert!(persist(&store, &replay, &verified, &prior, &rollout, &source, "policy", true).await
            .unwrap_err().to_string().contains("newer revision"));
        let successor = Request {request_id: "successor".into(), bundle_id: "new".into(), ..failed};
        let newer = super::bundle(&store, "new").await.unwrap();
        assert!(persist(&store, &successor, &automatic, &newer, &plan, &source, "policy", true).await
            .unwrap_err().to_string().contains("verification enabled"));
        let mut partial = verified.clone();
        partial.verification.remove("second");
        let incomplete = super::plan("stage", &partial).unwrap();
        assert!(persist(&store, &successor, &partial, &newer, &incomplete, &source, "policy", true).await
            .unwrap_err().to_string().contains("every deployment job"));
        set_automation(&store, &automatic, toggle(true)).await.unwrap();
        assert!(persist(&store, &successor, &verified, &newer, &rollout, &source, "policy", true).await
            .unwrap_err().to_string().contains("automation is held"));
        set_automation(&store, &automatic, toggle(false)).await.unwrap();
        persist(&store, &successor, &verified, &newer, &rollout, &source, "policy", true).await.unwrap();
        store.pool().close().await;
        let admin = sqlx::PgPool::connect(&base).await.unwrap();
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }
}
