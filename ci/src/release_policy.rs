//! Operator-owned release instructions compiled into the existing persisted DAG.
//! This is admission-time configuration, not another coordinator or CI lock.
use crate::{dispatch::Dispatcher, host_maintenance, host_heyvm_bootstrap_coordinator, plan::Plan, service_rollout, workflow::Workflow};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Operator attribution uses persisted plan indices, never action target names.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDeploymentObligation {
    pub job: String,
    pub step: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDeploymentScope {
    pub environment: String,
    pub service: String,
    pub obligations: Vec<ServiceDeploymentObligation>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionMode {
    #[default]
    MergeAndDeploy,
    MergeOnly,
    /// Publish validated candidates; environment policy owns every deployment.
    PublishCandidates,
    /// Validate up to two queued changes speculatively and land exact tested commits.
    SpeculativeCandidates,
    /// Build, store, tag and deploy the validated submission, then fast-forward
    /// trunk last. Any branch based on trunk can deploy; trunk only ever moves to
    /// a revision whose rollout succeeded. See
    /// [`crate::submission::validate_deploy_then_merge_plan`].
    DeployThenMerge,
}

impl SubmissionMode {
    /// Check `plan` against the lifecycle this mode promises.
    pub fn validate(self, plan: &Plan) -> std::result::Result<(), String> {
        match self {
            SubmissionMode::DeployThenMerge => crate::submission::validate_deploy_then_merge_plan(plan),
            _ => crate::submission::validate_release_plan(plan),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub workflow_path: String,
    pub workflow: String,
    /// Exact operator-approved namespace. Absent means fleet submissions only.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Opt-in separation of submission publication from environment deployment.
    #[serde(default)]
    pub submission_mode: SubmissionMode,
    #[serde(default)]
    pub service_targets: BTreeMap<String, service_rollout::Target>,
    #[serde(default)]
    pub pooler_targets: BTreeMap<String, crate::pooler_rollout::Target>,
    #[serde(default)]
    pub site_targets: BTreeMap<String, crate::site_rollout::Target>,
    #[serde(default)]
    pub stateful_targets: BTreeMap<String, crate::stateful_rollout::Target>,
    /// Job ID -> existing maintenance target alias of its coordinator host.
    #[serde(default)]
    pub placements: BTreeMap<String, String>,
    #[serde(default)]
    pub service_deployments: Vec<ServiceDeploymentScope>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Snapshot {
    pub digest: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub candidates: BTreeMap<String, crate::release_catalog::Selection>,
    #[serde(default)]
    pub service_deployments: Vec<ServiceDeploymentScope>,
    pub maintenance: BTreeMap<String, host_maintenance::Target>,
    pub hosts: BTreeMap<String, host_heyvm_bootstrap_coordinator::Target>,
    #[serde(default)]
    pub app_lbs: BTreeMap<String, crate::host_app_lb::Target>,
    #[serde(default)]
    pub ci_application: Option<CiApplicationTarget>,
    /// Expressions only; credential values are never persisted here.
    pub token_expressions: Vec<String>,
    /// `submission_mode: deploy_then_merge`: deployments run from the validated
    /// submission before trunk is published. Frozen here so every job of the run
    /// keeps the lifecycle it was admitted with.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deploy_before_merge: bool,
    /// The merge step's credential expression, for a deploy_then_merge run: its
    /// rollouts verify against trunk before installing anything, which needs the
    /// same read access the merge uses. An expression, never a value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_token: Option<String>,
}

/// Validate a release plan against the lifecycle its frozen policy names: the
/// deploy-then-merge shape for a run admitted under that mode, merge-first for
/// every other plan, including repository-defined release workflows.
pub fn validate_frozen_release_plan(plan: &Plan) -> std::result::Result<(), String> {
    let deploy_first = plan.jobs.iter().any(|j| j.release_policy.as_ref().is_some_and(|p| p.deploy_before_merge));
    if deploy_first {
        crate::submission::validate_deploy_then_merge_plan(plan)
    } else {
        crate::submission::validate_release_plan(plan)
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct CiApplicationTarget {
    pub application: String,
    pub authority: String,
}

impl CiApplicationTarget {
    pub fn current(d: &Dispatcher) -> Result<Self> {
        let (application, authority, _) = crate::controller_rollout::application_target(d)
            .map_err(anyhow::Error::msg)?;
        Ok(Self { application: application.into(), authority: authority.trim_end_matches('/').into() })
    }
}

pub fn select(raw: Option<&str>, repository: &str) -> Result<Option<Policy>> {
    let Some(raw) = raw else { return Ok(None) };
    let policies: BTreeMap<String, Policy> = serde_yaml::from_str(raw)?;
    let mut selected = None;
    for (repo, policy) in policies {
        if crate::repos::same_repo(&repo, repository) {
            ensure!(selected.is_none(), "multiple release policies match this repository");
            let workflow = Workflow::parse(&policy.workflow_path, &policy.workflow)?;
            ensure!(workflow.on == ["release"], "operator policy must use only on: release");
            ensure!(!policy.workflow_path.trim().is_empty(), "operator policy needs a workflow path");
            let plan = Plan::build(&workflow)?;
            policy.submission_mode.validate(&plan).map_err(anyhow::Error::msg)?;
            if let Some(namespace) = &policy.namespace {
                ensure!(!namespace.is_empty() && namespace.trim() == namespace,
                    "namespace release policy requires an exact nonempty namespace");
                ensure!(matches!(policy.submission_mode, SubmissionMode::PublishCandidates | SubmissionMode::SpeculativeCandidates),
                    "namespace release policies may only publish candidates");
                ensure!(plan.jobs.iter().all(|job| job.steps.iter().all(|step|
                    step.run.is_none() && step.uses.as_deref() == Some("ci/merge-release")
                    && step.with.get("manifests").is_some_and(|value| value == "[]"))),
                    "namespace publication permits only merge-release with empty manifests");
            }
            validate_service_deployments(&plan, &policy.service_deployments)?;
            selected = Some(policy);
        }
    }
    Ok(selected)
}

pub fn select_for_namespace(raw: Option<&str>, repository: &str, namespace: &str) -> Result<Option<Policy>> {
    Ok(select(raw, repository)?.filter(|policy| policy.namespace.as_deref().unwrap_or("") == namespace))
}

/// Ignore candidate release YAML even if it was renamed or deleted. Inject the
/// operator workflow exactly once across all registered workflow globs.
pub fn workflows(files: Vec<(String, String)>, policy: &Policy, inject: bool) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (path, text) in files {
        if path == policy.workflow_path { continue; }
        if Workflow::parse(&path, &text)?.on.iter().any(|on| on == "release") { continue; }
        out.push((path, text));
    }
    if inject { out.push((policy.workflow_path.clone(), policy.workflow.clone())); }
    Ok(out)
}

fn input(step: &crate::workflow::Step, key: &str) -> Result<String> {
    step.with.get(key).filter(|s| !s.trim().is_empty() && !s.contains("${{"))
        .cloned().ok_or_else(|| anyhow::anyhow!("operator release action requires a literal with.{key}"))
}

fn exclusive(step: &crate::workflow::Step, keys: &[&str]) -> Result<()> {
    ensure!(keys.iter().all(|key| !step.with.contains_key(*key)),
        "operator release actions must use target aliases, not duplicated infrastructure fields");
    Ok(())
}

/// Validate against the fully expanded plan before binding removes aliases.
/// Matrix base IDs are not selectors: operators must enumerate stable cell keys.
pub(crate) fn validate_service_deployments(plan: &Plan, scopes: &[ServiceDeploymentScope]) -> Result<()> {
    let mut identities = std::collections::BTreeSet::new();
    let mut owners = std::collections::BTreeSet::new();
    for scope in scopes {
        ensure!(!scope.environment.trim().is_empty() && !scope.service.trim().is_empty(),
            "service deployment scope requires nonempty environment and service");
        ensure!(scope.environment.trim() == scope.environment && scope.service.trim() == scope.service,
            "service deployment scope identities must not contain surrounding whitespace");
        ensure!(identities.insert((&scope.environment, &scope.service)),
            "duplicate service deployment scope {}/{}", scope.environment, scope.service);
        ensure!(!scope.obligations.is_empty(), "service deployment scope {}/{} has no obligations",
            scope.environment, scope.service);
        for obligation in &scope.obligations {
            ensure!(plan.jobs.iter().filter(|job| job.base_id == obligation.job).count() <= 1,
                "ambiguous matrix base job {}; enumerate stable expanded job keys", obligation.job);
            let job = plan.jobs.iter().find(|job| job.key == obligation.job)
                .ok_or_else(|| anyhow::anyhow!("service deployment obligation names unknown stable job key {}", obligation.job))?;
            ensure!(obligation.step < job.steps.len(),
                "service deployment obligation {} step {} is outside the persisted plan (indices are zero-based)",
                obligation.job, obligation.step);
            // Fail closed for every obligation, including verification and bake.
            // Sharing a step between scopes makes independent settlement ambiguous.
            ensure!(owners.insert((&obligation.job, obligation.step)),
                "duplicate or multiply owned service deployment obligation {} step {}",
                obligation.job, obligation.step);
        }
    }
    Ok(())
}

pub async fn prepare(d: &Dispatcher, repository: &str, policy: &Policy) -> Result<Plan> {
    let plan = submission_plan(policy)?;
    let plan = prepare_plan(d, repository, policy, plan).await?;
    policy.submission_mode.validate(&plan).map_err(anyhow::Error::msg)?;
    Ok(plan)
}

/// Resolve the same operator targets for either submission or promotion jobs.
/// The caller validates its own lifecycle (merge-first vs retained-bundle).
pub(crate) async fn prepare_plan(d: &Dispatcher, repository: &str, policy: &Policy, mut plan: Plan) -> Result<Plan> {
    let mut effective = policy.clone();
    effective.placements.retain(|id, _| plan.jobs.iter().any(|job| &job.base_id == id));
    validate_service_deployments(&plan, &effective.service_deployments)?;
    if effective.service_deployments.is_empty() && policy.submission_mode == SubmissionMode::MergeAndDeploy {
        tracing::warn!(repository, "release policy has no service_deployments: declare environment/service obligations with stable job keys and zero-based step indices; this run cannot establish scoped ordinary deployment history");
    }
    let mut snapshot = Snapshot { digest: String::new(), namespace: policy.namespace.clone(), candidates: BTreeMap::new(), service_deployments: effective.service_deployments.clone(), maintenance: BTreeMap::new(), hosts: BTreeMap::new(), app_lbs: BTreeMap::new(), ci_application: None, token_expressions: Vec::new(),
        deploy_before_merge: policy.submission_mode == SubmissionMode::DeployThenMerge, merge_token: None };
    if policy.submission_mode == SubmissionMode::DeployThenMerge {
        ensure!(effective.service_deployments.is_empty(),
            "deploy_then_merge deploys only through ci/rollout-host-app-lb; it cannot declare service_deployments");
        snapshot.merge_token = plan.jobs.iter().flat_map(|j| &j.steps)
            .find(|s| s.uses.as_deref() == Some("ci/merge-release"))
            .and_then(|s| s.with.get("token").cloned());
        ensure!(snapshot.merge_token.is_some(), "deploy_then_merge needs the merge step's token");
    }
    if matches!(policy.submission_mode, SubmissionMode::PublishCandidates | SubmissionMode::SpeculativeCandidates) {
        ensure!(d.config.release_service_environments_enabled, "enable service environments before candidate publication");
        let builds = crate::release_build::policies(d.config.release_builds.as_deref())?;
        snapshot.candidates = builds.iter().find(|(repo, _)| crate::repos::same_repo(repo, repository))
            .ok_or_else(|| anyhow::anyhow!("candidate publication requires a release build policy"))?.1.components.clone();
    }
    let mut aliases: Vec<String> = effective.placements.values().cloned().collect();
    for job in &plan.jobs {
        for step in &job.steps {
            if let Some(token) = step.with.get("token") {
                ensure!(token.starts_with("${{ secrets.") && token.ends_with(" }}"), "operator release tokens must be secret expressions");
                if !snapshot.token_expressions.contains(token) { snapshot.token_expressions.push(token.clone()); }
            }
            match step.uses.as_deref() {
                Some("ci/deploy-controller") if d.config.application_id.is_some() => {
                    ensure!(d.config.controller_repository.as_deref().is_some_and(|allowed| crate::repos::same_repo(repository, allowed)),
                        "CI application is not authorized for this repository");
                    snapshot.ci_application = Some(CiApplicationTarget::current(d)?);
                }
                Some("ci/rollout-host-app-lb") => {
                    let alias = input(step, "target")?;
                    let target = crate::host_app_lb::trusted(d, &alias).await?;
                    ensure!(crate::repos::same_repo(repository, &target.repository), "app-lb target is not authorized for this repository");
                    snapshot.app_lbs.insert(alias, target);
                }
                Some("ci/host-heyvm-maintenance" | "ci/promote-service-archive") => aliases.push(input(step, "target")?),
                Some("ci/bootstrap-host-heyvm" | "ci/rollout-host-heyvmd" | "ci/rollout-host-heyvm") => {
                    let alias = input(step, "target")?;
                    ensure!(d.config.heyvm.local_runner.is_none(), "host rollout requires a real runner tunnel");
                    if !snapshot.hosts.contains_key(&alias) {
                        snapshot.hosts.insert(alias.clone(), host_heyvm_bootstrap_coordinator::trusted(d, &alias).await?);
                    }
                }
                _ => {}
            }
        }
    }
    for alias in aliases {
        if !snapshot.maintenance.contains_key(&alias) {
            let target = host_maintenance::trusted_target(d, &alias).await?;
            ensure!(crate::repos::same_repo(repository, &target.repository), "maintenance target is not authorized for this repository");
            snapshot.maintenance.insert(alias, target);
        }
    }
    bind(&mut plan, repository, &effective, &snapshot)?;
    snapshot.digest = hex::encode(Sha256::digest(serde_json::to_vec(&(policy, &snapshot))?));
    for job in &mut plan.jobs { job.release_policy = Some(snapshot.clone()); }
    Ok(plan)
}

fn submission_plan(policy: &Policy) -> Result<Plan> {
    let mut plan = Plan::build(&Workflow::parse(&policy.workflow_path, &policy.workflow)?)?;
    policy.submission_mode.validate(&plan).map_err(anyhow::Error::msg)?;
    // Validate placements before filtering so typos still fail admission.
    ensure!(policy.placements.keys().all(|id| plan.jobs.iter().any(|j| &j.base_id == id)),
        "release placement names an unknown job");
    validate_service_deployments(&plan, &policy.service_deployments)?;
    if matches!(policy.submission_mode, SubmissionMode::MergeOnly | SubmissionMode::PublishCandidates | SubmissionMode::SpeculativeCandidates) {
        ensure!(policy.service_deployments.is_empty(),
            "publication-only policy cannot declare deployment obligations; use environment rollout policies instead");
        // validate_release_plan proves this is one unconditional, single-step
        // job. Existing submission membership still gates its publication.
        plan.jobs.retain(|job| job.steps.iter().any(|s| s.uses.as_deref() == Some("ci/merge-release")));
    }
    Ok(plan)
}

pub async fn check_targets(d: &Dispatcher, snapshot: &Snapshot) -> Result<()> {
    if let Some(expected) = &snapshot.ci_application {
        ensure!(&CiApplicationTarget::current(d)? == expected,
            "CI application mapping changed since admission; resubmit before merging");
    }
    for (alias, expected) in &snapshot.app_lbs {
        ensure!(&crate::host_app_lb::trusted(d, alias).await? == expected,
            "app-lb mapping changed since admission; resubmit before merging");
    }
    for (alias, expected) in &snapshot.maintenance {
        ensure!(&host_maintenance::trusted_target(d, alias).await? == expected,
            "maintenance mapping changed since admission; resubmit before merging");
    }
    for (alias, expected) in &snapshot.hosts {
        ensure!(&host_heyvm_bootstrap_coordinator::trusted(d, alias).await? == expected,
            "host mapping changed since admission; resubmit before merging");
    }
    Ok(())
}

fn bind(plan: &mut Plan, repository: &str, policy: &Policy, snapshot: &Snapshot) -> Result<()> {
    for id in policy.placements.keys() {
        ensure!(plan.jobs.iter().any(|job| &job.base_id == id), "release placement names an unknown job");
    }
    for job in &mut plan.jobs {
        ensure!(job.target.node.is_none() && !job.target.local && !job.target.is_existing_vm(),
            "operator release placement must use mapped aliases, not workflow host pins");
        if let Some(alias) = policy.placements.get(&job.base_id) {
            job.target.node = Some(snapshot.maintenance.get(alias)
                .ok_or_else(|| anyhow::anyhow!("missing placement target"))?.runner_hd_id.clone());
        }
        for step in &mut job.steps {
            match step.uses.as_deref() {
                Some("ci/rollout-service") => {
                    exclusive(step, &["url", "deployment", "namespace", "mount-path", "revision-env"])?;
                    let alias = input(step, "target")?;
                    let target = policy.service_targets.get(&alias).ok_or_else(|| anyhow::anyhow!("unknown service target"))?;
                    crate::cd::app_lb_endpoint(&target.url).map_err(anyhow::Error::msg)?;
                    ensure!(!target.deployment.trim().is_empty() && !target.namespace.trim().is_empty(), "service target has an empty identity");
                    crate::service_rollout::validate_target(target)?;
                    host_maintenance::token_secret(step.with.get("token").map(String::as_str).unwrap_or(""))?;
                    step.with.remove("target");
                    for (key, value) in [("url", &target.url), ("deployment", &target.deployment),
                        ("namespace", &target.namespace), ("mount-path", &target.mount_path), ("revision-env", &target.revision_env)] {
                        step.with.insert(key.into(), value.clone());
                    }
                }
                Some("ci/rollout-pooler") => {
                    exclusive(step, &["resolved-target", "url", "name", "namespace", "pooler"])?;
                    let alias = input(step, "target")?;
                    let target = policy.pooler_targets.get(&alias).ok_or_else(|| anyhow::anyhow!("unknown pooler target"))?;
                    crate::pooler_rollout::validate_target(target)?;
                    host_maintenance::token_secret(step.with.get("token").map(String::as_str).unwrap_or(""))?;
                    step.with.remove("target");
                    step.with.insert("resolved-target".into(), serde_json::to_string(target)?);
                }
                Some("ci/rollout-site" | "ci/rollout-stateful-service") => {
                    exclusive(step, &["resolved-target", "url", "deployment", "namespace"])?;
                    let alias = input(step, "target")?;
                    let target = if step.uses.as_deref() == Some("ci/rollout-site") {
                        let target = policy.site_targets.get(&alias).ok_or_else(|| anyhow::anyhow!("unknown site target"))?;
                        crate::site_rollout::validate_target(target)?;
                        serde_json::to_string(target)?
                    } else {
                        let target = policy.stateful_targets.get(&alias).ok_or_else(|| anyhow::anyhow!("unknown stateful target"))?;
                        crate::stateful_rollout::validate_target(target)?;
                        serde_json::to_string(target)?
                    };
                    host_maintenance::token_secret(step.with.get("token").map(String::as_str).unwrap_or(""))?;
                    step.with.remove("target");
                    step.with.insert("resolved-target".into(), target);
                }
                Some("ci/host-heyvm-maintenance" | "ci/promote-service-archive") => {
                    exclusive(step, &["url", "user-id", "runner"])?;
                    let alias = input(step, "target")?;
                    let target = snapshot.maintenance.get(&alias).ok_or_else(|| anyhow::anyhow!("unknown maintenance target"))?;
                    step.with.remove("target");
                    if step.uses.as_deref() == Some("ci/host-heyvm-maintenance") {
                        host_maintenance::token_secret(step.with.get("token").map(String::as_str).unwrap_or(""))?;
                        step.with.insert("runner".into(), alias);
                        step.with.insert("url".into(), target.cloud_url.clone());
                    } else {
                        step.with.insert("url".into(), target.orchestrator_url.clone());
                        step.with.insert("user-id".into(), target.artifact_user_id.clone());
                    }
                }
                Some("ci/bootstrap-host-heyvm" | "ci/rollout-host-heyvmd" | "ci/rollout-host-heyvm") => {
                    let alias = input(step, "target")?;
                    let target = snapshot.hosts.get(&alias).ok_or_else(|| anyhow::anyhow!("unknown host target"))?;
                    target.validate_admission(repository, job.target.node.as_deref(), step.uses.as_deref().unwrap())?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "https://github.com/example/platform.git";
    const RELEASE: &str = "on: release\njobs:\n  merge:\n    steps:\n      - uses: ci/merge-release\n        with: {manifests: '[]'}\n  us:\n    needs: [merge]\n    steps:\n      - uses: ci/promote-service-archive\n        with: {target: us3}\n      - uses: ci/host-heyvm-maintenance\n        with: {target: us3, token: '${{ secrets.CLOUD_TOKEN }}'}\n  eu:\n    needs: [us]\n    steps:\n      - run: echo eu\n";

    fn policy() -> Policy {
        Policy { workflow_path: ".ci/workflows/regional-release.yml".into(), workflow: RELEASE.into(),
            namespace: None,
            submission_mode: SubmissionMode::MergeAndDeploy,
            service_deployments: Vec::new(),
            service_targets: BTreeMap::new(), pooler_targets: BTreeMap::new(),
            site_targets: BTreeMap::new(), stateful_targets: BTreeMap::new(), placements: BTreeMap::new() }
    }

    fn scope(job: &str, step: usize) -> ServiceDeploymentScope {
        ServiceDeploymentScope { environment: "production".into(), service: "cloud".into(),
            obligations: vec![ServiceDeploymentObligation { job: job.into(), step }] }
    }

    fn selected(policy: &Policy) -> Result<Option<Policy>> {
        select(Some(&serde_json::to_string(&BTreeMap::from([(REPO, policy)]))?), REPO)
    }

    #[test]
    fn namespace_publication_is_explicit_and_cannot_deploy() {
        let mut policy = policy();
        let fleet = serde_json::to_string(&BTreeMap::from([(REPO, &policy)])).unwrap();
        assert!(select_for_namespace(Some(&fleet), REPO, "heyo-ci").unwrap().is_none());
        policy.namespace = Some("heyo-ci".into());
        assert!(selected(&policy).is_err());
        policy.submission_mode = SubmissionMode::PublishCandidates;
        assert!(selected(&policy).is_err());
        policy.workflow = "on: release\njobs:\n  merge:\n    steps:\n      - uses: ci/merge-release\n        with: {manifests: '[]'}\n".into();
        let raw = serde_json::to_string(&BTreeMap::from([(REPO, &policy)])).unwrap();
        assert!(select_for_namespace(Some(&raw), REPO, "heyo-ci").unwrap().is_some());
        for namespace in ["", "other", "heyo-ci-extra"] {
            assert!(select_for_namespace(Some(&raw), REPO, namespace).unwrap().is_none());
        }
        assert!(select_for_namespace(Some(&raw), "https://github.com/example/other.git", "heyo-ci").unwrap().is_none());
        policy.submission_mode = SubmissionMode::SpeculativeCandidates;
        assert!(selected(&policy).unwrap().is_some());
        policy.workflow = policy.workflow.replace("manifests: '[]'", "manifests: '[deploy.json]'");
        assert!(selected(&policy).is_err());
    }

    #[test]
    fn public_policy_admission_validates_scoped_obligations() {
        let mut policy = policy();
        policy.service_deployments = vec![scope("us", 0)];
        policy.service_deployments[0].obligations.push(ServiceDeploymentObligation {
            job: "eu".into(), step: 0,
        });
        let admitted = selected(&policy).unwrap().unwrap();
        assert_eq!(admitted.service_deployments, policy.service_deployments);
        for invalid in [scope("unknown", 0), scope("us", 2), scope("us", usize::MAX)] {
            policy.service_deployments = vec![invalid];
            assert!(selected(&policy).is_err());
        }
        let mut invalid = scope("us", 0);
        invalid.obligations.clear();
        policy.service_deployments = vec![invalid];
        assert!(selected(&policy).is_err());
        let mut invalid = scope("us", 0);
        invalid.service = " ".into();
        policy.service_deployments = vec![invalid];
        assert!(selected(&policy).is_err());
    }

    #[test]
    fn public_policy_admission_rejects_duplicate_and_multiply_owned_steps() {
        let mut policy = policy();
        let first = scope("us", 0);
        policy.service_deployments = vec![first.clone(), first.clone()];
        assert!(selected(&policy).is_err());
        let mut other = first.clone();
        other.service = "other".into();
        policy.service_deployments = vec![first.clone(), other];
        assert!(selected(&policy).is_err());
        let mut duplicate = first;
        duplicate.obligations.push(duplicate.obligations[0].clone());
        policy.service_deployments = vec![duplicate];
        assert!(selected(&policy).is_err());
        let mut other = scope("eu", 0);
        other.service = "other".into();
        policy.service_deployments = vec![scope("us", 0), other];
        assert!(selected(&policy).is_ok());
    }

    #[test]
    fn public_policy_admission_requires_explicit_matrix_cell_keys() {
        let mut policy = policy();
        policy.workflow = RELEASE.replace("  eu:\n    needs: [us]\n",
            "  eu:\n    needs: [us]\n    strategy:\n      matrix:\n        region: [first, second]\n");
        policy.service_deployments = vec![scope("eu", 0)];
        assert!(selected(&policy).unwrap_err().to_string().contains("ambiguous matrix base"));
        let expanded = Plan::build(&Workflow::parse(&policy.workflow_path, &policy.workflow).unwrap()).unwrap();
        policy.service_deployments[0].obligations = expanded.jobs.iter()
            .filter(|job| job.base_id == "eu")
            .map(|job| ServiceDeploymentObligation { job: job.key.clone(), step: 0 }).collect();
        assert_eq!(policy.service_deployments[0].obligations.len(), 2);
        assert!(selected(&policy).is_ok());
    }

    #[test]
    fn persisted_scope_survives_operator_changes_and_legacy_snapshot_decodes() {
        let mut frozen = snapshot();
        frozen.service_deployments = vec![scope("us", 0)];
        let bytes = serde_json::to_vec(&frozen).unwrap();
        let mut current = policy();
        current.service_deployments = vec![scope("eu", 0)];
        let restored: Snapshot = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored.service_deployments, vec![scope("us", 0)]);
        assert_ne!(restored.service_deployments, current.service_deployments);
        let mut legacy = serde_json::to_value(&frozen).unwrap();
        legacy.as_object_mut().unwrap().remove("service_deployments");
        assert!(serde_json::from_value::<Snapshot>(legacy).unwrap().service_deployments.is_empty());
        let mut legacy = serde_json::to_value(policy()).unwrap();
        legacy.as_object_mut().unwrap().remove("service_deployments");
        assert!(serde_json::from_value::<Policy>(legacy).unwrap().service_deployments.is_empty());
    }

    #[test]
    fn merge_only_excludes_deployment_but_preserves_publication_validation() {
        let mut policy = policy();
        assert_eq!(submission_plan(&policy).unwrap().jobs.len(), 3);
        for mode in [SubmissionMode::MergeOnly, SubmissionMode::PublishCandidates, SubmissionMode::SpeculativeCandidates] {
            policy.submission_mode = mode;
            let plan = submission_plan(&policy).unwrap();
            assert_eq!(plan.jobs.len(), 1);
            assert_eq!(plan.jobs[0].steps[0].uses.as_deref(), Some("ci/merge-release"));
            assert!(crate::submission::validate_release_plan(&plan).is_ok());
        }
        policy.workflow = policy.workflow.replace("manifests: '[]'", "manifests: '[\"Cargo.toml\"]'");
        assert!(submission_plan(&policy).is_err());
    }

    #[test]
    fn old_policies_keep_deploying_and_unknown_modes_are_rejected() {
        let mut value = serde_json::to_value(policy()).unwrap();
        value.as_object_mut().unwrap().remove("submission_mode");
        assert_eq!(serde_json::from_value::<Policy>(value.clone()).unwrap().submission_mode,
            SubmissionMode::MergeAndDeploy);
        value["submission_mode"] = serde_json::json!("merge_onyl");
        assert!(serde_json::from_value::<Policy>(value).is_err());
    }

    fn snapshot() -> Snapshot {
        Snapshot { digest: "frozen-policy".into(), namespace: None, candidates: BTreeMap::new(), service_deployments: Vec::new(), token_expressions: Vec::new(), hosts: BTreeMap::new(), app_lbs: BTreeMap::new(), ci_application: None, deploy_before_merge: false, merge_token: None, maintenance: BTreeMap::from([
            ("us3".into(), host_maintenance::Target { repository: REPO.into(), runner_hd_id: "us-runner".into(),
                backend_server_id: "us-backend".into(), cloud_url: "https://cloud.eu.example".into(),
                orchestrator_url: "https://archive.eu.example".into(), artifact_user_id: "archive-owner".into(),
                target: "us-layout".into(), region: Some("US".into()) })]) }
    }

    #[test]
    fn release_source_is_operator_owned_even_if_candidate_removes_or_renames_it() {
        let policy = policy();
        let validation = (".ci/workflows/build.yml".into(), "jobs:\n  build:\n    steps: [{run: echo build}]".into());
        let files = workflows(vec![validation.clone(), ("renamed-release.yml".into(), RELEASE.replace("needs: [us]", "needs: [merge]")),
            (policy.workflow_path.clone(), "broken candidate yaml".into())], &policy, true).unwrap();
        assert_eq!(files, vec![validation, (policy.workflow_path.clone(), RELEASE.into())]);
        assert_eq!(workflows(vec![], &policy, true).unwrap(), vec![(policy.workflow_path.clone(), RELEASE.into())]);
        assert!(workflows(vec![("renamed.yml".into(), RELEASE.into())], &policy, false).unwrap().is_empty());
    }

    #[test]
    fn policy_selection_is_repository_scoped_and_rejects_ambiguous_configuration() {
        let raw = serde_json::to_string(&BTreeMap::from([(REPO, policy())])).unwrap();
        assert!(select(Some(&raw), "https://github.com/example/platform").unwrap().is_some());
        assert!(select(Some(&raw), "https://github.com/example/other.git").unwrap().is_none());
        assert!(select(None, REPO).unwrap().is_none());
        assert!(select(Some("not a mapping"), REPO).is_err());
        let duplicate = serde_json::to_string(&BTreeMap::from([(REPO, policy()), ("https://github.com/example/platform", policy())])).unwrap();
        assert!(select(Some(&duplicate), REPO).is_err());
    }

    #[test]
    fn us_maintenance_and_publication_use_the_same_eu_authority() {
        let policy = policy();
        let mut plan = Plan::build(&Workflow::parse(&policy.workflow_path, RELEASE).unwrap()).unwrap();
        bind(&mut plan, REPO, &policy, &snapshot()).unwrap();
        let us = &plan.jobs[1];
        assert_eq!(us.steps[0].with["url"], "https://archive.eu.example");
        assert_eq!(us.steps[0].with["user-id"], "archive-owner");
        assert_eq!(us.steps[1].with["url"], "https://cloud.eu.example");
        assert_eq!(us.steps[1].with["runner"], "us3");
        assert!(!us.steps[1].with.contains_key("target"));
        assert_eq!(plan.jobs[2].needs, vec!["us"]);
        let mut duplicated = Plan::build(&Workflow::parse("release.yml", RELEASE).unwrap()).unwrap();
        duplicated.jobs[1].steps[1].with.insert("url".into(), "https://cloud.us.example".into());
        assert!(bind(&mut duplicated, REPO, &policy, &snapshot()).is_err());
        let mut unknown = Plan::build(&Workflow::parse("release.yml", RELEASE).unwrap()).unwrap();
        unknown.jobs[1].steps[1].with.insert("target".into(), "missing".into());
        assert!(bind(&mut unknown, REPO, &policy, &snapshot()).is_err());
    }

    #[test]
    fn persisted_jobs_keep_targets_and_legacy_jobs_still_decode() {
        let mut job = Plan::build(&Workflow::parse("release.yml", RELEASE).unwrap()).unwrap().jobs.remove(0);
        let legacy = serde_json::to_value(&job).unwrap();
        assert!(legacy.get("release_policy").is_none());
        assert!(serde_json::from_value::<crate::plan::JobPlan>(legacy).unwrap().release_policy.is_none());
        let mut frozen = snapshot();
        frozen.app_lbs.insert("ingress".into(), crate::host_app_lb::Target {
            repository: REPO.into(), url: "https://admin.first.example".into(),
            deployment: "host-ingress".into(), namespace: "default".into(),
            health_url: "https://admin.first.example/healthz".into(),
        });
        frozen.ci_application = Some(CiApplicationTarget {
            application: "build-ci".into(), authority: "https://platform.example".into(),
        });
        job.release_policy = Some(frozen);
        let stored = serde_json::to_vec(&job).unwrap();
        let restored: crate::plan::JobPlan = serde_json::from_slice(&stored).unwrap();
        assert_eq!(restored, job);
        let frozen = restored.release_policy.unwrap();
        assert_eq!(frozen.maintenance["us3"].cloud_url, "https://cloud.eu.example");
        assert_eq!(frozen.app_lbs["ingress"].url, "https://admin.first.example");
        assert_eq!(frozen.ci_application.as_ref().unwrap().application, "build-ci");
        assert_eq!(frozen.ci_application.as_ref().unwrap().authority, "https://platform.example");
        let mut old = serde_json::to_value(frozen).unwrap();
        old.as_object_mut().unwrap().remove("app_lbs");
        old.as_object_mut().unwrap().remove("ci_application");
        let old: Snapshot = serde_json::from_value(old).unwrap();
        assert!(old.app_lbs.is_empty());
        assert!(old.ci_application.is_none());
    }

    #[test]
    fn regional_example_allows_a_third_region_without_engine_changes() {
        let repo = "https://github.com/Heyo-Computer/heyo.git";
        let mut policy = select(Some(include_str!("../deploy/regional-release-policy.example.yml")), repo).unwrap().unwrap();
        let mut china = policy.service_targets["cloud-region-a"].clone();
        china.url = "https://admin.china.example".into();
        china.deployment = "cloud-china".into();
        policy.service_targets.insert("cloud-china".into(), china);
        policy.workflow.push_str("  cloud-china:\n    needs: [cloud-region-b]\n    steps:\n      - uses: ci/rollout-service\n        with:\n          target: cloud-china\n          token: ${{ secrets.APP_LB_CHINA_TOKEN }}\n          workflow: .ci/workflows/cloud.yml\n          artifact: cloud\n");
        let mut snap = snapshot();
        let mut first = snap.maintenance.remove("us3").unwrap();
        first.repository = repo.into();
        first.runner_hd_id = "first-runner".into();
        let mut second = first.clone();
        second.runner_hd_id = "second-runner".into();
        second.backend_server_id = "second-backend".into();
        snap.maintenance.insert("region-a".into(), first);
        snap.maintenance.insert("region-b".into(), second);
        for (alias, runner) in [("heyvmd-region-a", "first-runner"), ("heyvmd-region-b", "second-runner")] {
            snap.hosts.insert(alias.into(), serde_json::from_value(serde_json::json!({
                "repository":repo, "app_lb_admin_url":"https://admin.example", "app_lb_deployment":"daemon",
                "app_lb_namespace":"default", "runner_hd_id":runner, "backend_server_id":runner,
                "executable":"/usr/local/bin/heyvmd", "unit":"heyvmd", "state_dir":"/var/lib/heyvm",
                "config_json_path":"/etc/heyvm/update.json", "systemd_drop_in_path":"/etc/systemd/system/heyvmd.service.d/update.conf",
                "local_health_url":"http://127.0.0.1:34099/health", "target_alias":alias, "region":alias,
                "process_manager":"supervisor"
            })).unwrap());
        }
        let original = Plan::build(&Workflow::parse(&policy.workflow_path, &policy.workflow).unwrap()).unwrap();
        let mut plan = original.clone();
        bind(&mut plan, repo, &policy, &snap).unwrap();
        let job = |id: &str| plan.jobs.iter().find(|j| j.base_id == id).unwrap();
        assert_eq!(job("cloud-region-b").needs, ["cloud-region-a"]);
        assert_eq!(job("heyvm-region-a").needs, ["cloud-region-b"]);
        assert_eq!(job("heyvm-region-b").needs, ["verify-region-a"]);
        // Cloud-only releases must skip maintenance before a pinned runner is
        // requested. Actual host changes still require a successful service rollout.
        let guard = job("heyvm-region-a").condition.as_ref().unwrap();
        for (path, result, expected) in [
            ("cloud/src/main.rs", "success", false),
            ("mvm-ctrl/src/main.rs", "success", true),
            ("local-proxy/src/lib.rs", "success", true),
            ("mvm-ctrl/src/main.rs", "failure", false),
            ("mvm-ctrl/src/main.rs", "skipped", false),
            ("mvm-ctrl/src/main.rs", "cancelled", false),
        ] {
            let mut context = crate::expr::Context::new();
            context.set("ci", serde_json::json!({"changed_files": [path], "changes_known": true}));
            context.set("needs", serde_json::json!({"cloud-region-b": {"result": result}}));
            assert_eq!(context.eval_condition(guard).unwrap(), expected, "{path}: {result}");
        }
        assert_eq!(job("verify-region-a").needs, ["heyvmd-region-a"]);
        assert!(job("verify-region-a").condition.is_none());
        assert!(job("verify-region-a").steps[0].condition.is_none());
        assert_eq!(job("heyvmd-region-a").target.node.as_deref(), Some("second-runner"));
        assert_eq!(job("heyvmd-region-b").target.node.as_deref(), Some("first-runner"));
        assert_eq!(job("cloud-region-a").steps[0].with["deployment"], "cloud-region-a");
        assert_eq!(job("cloud-region-b").steps[0].with["url"], "https://admin.region-b.example");
        assert_eq!(job("heyvm-region-a").steps[2].with["url"], "https://cloud.eu.example");
        assert_eq!(job("cloud-china").needs, ["cloud-region-b"]);
        assert_eq!(job("cloud-china").steps[0].with["url"], "https://admin.china.example");

        let mut wrong = policy.clone();
        wrong.placements.insert("heyvmd-region-a".into(), "region-a".into());
        assert!(bind(&mut original.clone(), repo, &wrong, &snap).is_err());
        let mut missing = policy.clone();
        missing.placements.remove("heyvmd-region-a");
        assert!(bind(&mut original.clone(), repo, &missing, &snap).is_err());
        let mut missing_service = policy.clone();
        missing_service.service_targets.remove("cloud-region-a");
        assert!(bind(&mut original.clone(), repo, &missing_service, &snap).is_err());
        let mut unsafe_service = policy.clone();
        unsafe_service.service_targets.get_mut("cloud-region-a").unwrap().url = "https://credential@admin.example".into();
        assert!(bind(&mut original.clone(), repo, &unsafe_service, &snap).is_err());
    }
}
