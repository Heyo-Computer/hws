//! Managed flat-to-regional handoff. Flat membership stays intact until every
//! known ingress has switched and its predecessor requests have drained.
use anyhow::{Context, Result};
use axum::{extract::{Path, State}, http::{HeaderMap, StatusCode}, Json};
use heyosecret_client::{HeyoSecretClient, HeyoSecretClientOptions};
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
use crate::{auth, cloud_client, config::DiscoveryObserver, db, AppState};
use super::{regional_admission, regional_observers, regional_plan::Plan, regional_policy::{self, RegionalPolicy},
    regional_reports, service_deploy, service_discovery, service_recipe};

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Enrollment {
    pub operation_id: String,
    pub expected_version: u64,
    pub environment: String,
    pub namespace: String,
    pub anchor_region: String,
    pub policy: RegionalPolicy,
    /// Explicit inventory acknowledgement, using validators read from each
    /// authenticated ingress. No caller-supplied runtime or gateway boot IDs.
    pub gateway_fingerprints: BTreeMap<String, String>,
}

pub async fn create(State(state): State<AppState>, Path(service): Path<String>, headers: HeaderMap,
    Json(request): Json<Enrollment>) -> (StatusCode, Json<Value>) {
    if let Err(code) = auth::require_internal_api_key(&headers, &state.config.internal_api_key) {
        return (code, Json(json!({"error":"Unauthorized"})));
    }
    match async { accept(&state, db::get_db()?, &service, &request).await }.await {
        Ok(()) => (StatusCode::ACCEPTED, Json(json!({"operationId":request.operation_id,"serviceId":service}))),
        Err(error) => { tracing::warn!(%error, "regional enrollment refused");
            (StatusCode::CONFLICT, Json(json!({"error":"regional enrollment refused; inspect controller diagnostics"}))) }
    }
}

pub async fn get(State(state): State<AppState>, Path((service, operation)): Path<(String, String)>, headers: HeaderMap)
    -> (StatusCode, Json<Value>) {
    if let Err(code) = auth::require_internal_api_key(&headers, &state.config.internal_api_key) {
        return (code, Json(json!({"error":"Unauthorized"})));
    }
    let result = async {
        let row = db::get_db()?.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT status,phase,error_message FROM regional_service_rollouts WHERE service_id=$1 AND operation_id=$2
             AND baseline_state ? 'enrollment'", [service.into(), operation.clone().into()])).await?.context("enrollment missing")?;
        Ok::<_, anyhow::Error>(json!({"operationId":operation,"status":row.try_get::<String>("","status")?,
            "phase":row.try_get::<String>("","phase")?,"error":row.try_get::<Option<String>>("","error_message")?}))
    }.await;
    match result { Ok(value) => (StatusCode::OK, Json(value)), Err(_) => (StatusCode::NOT_FOUND, Json(json!({"error":"enrollment unavailable"}))) }
}

pub async fn resume(State(state): State<AppState>, Path((service, operation)): Path<(String, String)>, headers: HeaderMap)
    -> (StatusCode, Json<Value>) {
    if let Err(code) = auth::require_internal_api_key(&headers, &state.config.internal_api_key) {
        return (code, Json(json!({"error":"Unauthorized"})));
    }
    let result = async {
        let tx = service_deploy::try_service_lifecycle_lock(db::get_db()?, &service).await?.context("service busy")?;
        let changed = tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE regional_service_rollouts SET status='running',error_message=NULL,deadline_at=clock_timestamp()+interval '10 minutes'
             WHERE service_id=$1 AND operation_id=$2 AND status='blocked' AND baseline_state ? 'enrollment'",
            [service.into(), operation.into()])).await?.rows_affected();
        anyhow::ensure!(changed == 1, "no blocked enrollment");
        tx.commit().await?; Ok::<_, anyhow::Error>(())
    }.await;
    match result { Ok(()) => (StatusCode::ACCEPTED, Json(json!({"resumed":true}))),
        Err(_) => (StatusCode::CONFLICT, Json(json!({"error":"enrollment cannot resume"}))) }
}

pub async fn cancel(State(state): State<AppState>, Path((service, operation)): Path<(String, String)>, headers: HeaderMap)
    -> (StatusCode, Json<Value>) {
    if let Err(code) = auth::require_internal_api_key(&headers, &state.config.internal_api_key) {
        return (code, Json(json!({"error":"Unauthorized"})));
    }
    let result = async { cancel_preparation(&state, db::get_db()?, &service, &operation).await }.await;
    match result {
        Ok(()) => (StatusCode::OK, Json(json!({"operationId":operation,"status":"rolled_back"}))),
        Err(error) => { tracing::warn!(%error,"enrollment cancellation refused");
            (StatusCode::CONFLICT, Json(json!({"error":"only unpublished enrollment preparation can be cancelled"}))) }
    }
}

pub(super) async fn cancel_preparation(state: &AppState, db: &sea_orm::DatabaseConnection, service: &str, operation: &str) -> Result<()> {
    // Hold the same lifecycle lock as preparation/publication until every
    // hidden route is cleared. Partial completion is safe to retry.
    let tx = service_deploy::try_service_lifecycle_lock(db, service).await?.context("service busy")?;
    let row = tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT status,phase,baseline_state FROM regional_service_rollouts
         WHERE service_id=$1 AND operation_id=$2 AND baseline_state ? 'enrollment'",
        [service.into(),operation.into()])).await?.context("enrollment missing")?;
    let status: String = row.try_get("","status")?;
    if status == "rolled_back" { return Ok(()) }
    anyhow::ensure!(matches!(status.as_str(),"running"|"blocked") && row.try_get::<String>("","phase")? == "prepare_routes"
        && tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT 1 FROM regional_policy_proposals WHERE operation_id=$1",[operation.into()])).await?.is_none(),
        "published enrollment cannot be cancelled");
    let baseline: Value = row.try_get("","baseline_state")?;
    for registration in baseline["enrollmentRegistrations"].as_array().context("registration inventory missing")? {
        let observer: DiscoveryObserver = serde_json::from_value(registration["observer"].clone())?;
        let receipt = gateway(state,&observer,"route-handoff/cancel",Some(&json!({"operationId":operation}))).await?;
        anyhow::ensure!(receipt["cancelled"] == true && receipt["operationId"] == operation,"cancellation receipt differs");
    }
    // End the preparation item in place. Existing immutable enrollment plans
    // have no rollback step, so cancellation must not invent a new cursor.
    tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE regional_service_rollouts SET status='rolled_back',error_message=NULL,deadline_at=NULL WHERE operation_id=$1",
        [operation.into()])).await?;
    tx.commit().await?;
    Ok(())
}

async fn gateway(state: &AppState, observer: &DiscoveryObserver, suffix: &str, body: Option<&Value>) -> Result<Value> {
    let secrets = HeyoSecretClient::new(HeyoSecretClientOptions {base_url:state.config.heyosecret_url.clone(),
        token:if state.config.heyosecret_internal_api_key.is_empty() {state.config.internal_api_key.clone()}
            else {state.config.heyosecret_internal_api_key.clone()}, timeout:Some(Duration::from_secs(10))})?;
    let credential = secrets.read_active(&observer.token_secret_path).await?;
    let token = String::from_utf8(credential.value)?;
    let mut url = super::host_ingress::http_url(&observer.base_url)?;
    let (path, query) = suffix.split_once('?').map_or((suffix, None), |(p,q)| (p,Some(q)));
    { let mut segments = url.path_segments_mut().map_err(|_| anyhow::anyhow!("invalid gateway origin"))?;
      segments.pop_if_empty().push("deployments").push(&observer.deployment_id);
      for part in path.split('/').filter(|s| !s.is_empty()) { segments.push(part); } }
    url.set_query(query);
    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none()).build()?;
    let request = if let Some(body) = body {client.post(url).json(body)} else {client.get(url)};
    let response = request.bearer_auth(token.trim()).header("cache-control","no-cache").send().await?.error_for_status()?;
    anyhow::ensure!(response.headers().get("age").is_none_or(|v| v == "0"), "cached gateway evidence");
    let fingerprint = response.headers().get("x-app-lb-spec-fingerprint").and_then(|v| v.to_str().ok()).map(str::to_owned);
    let mut value: Value = response.json().await?;
    if let Some(fingerprint) = fingerprint {value["intentFingerprint"] = json!(fingerprint);}
    Ok(value)
}

async fn binding(state: &AppState, db: &impl ConnectionTrait, service: &str,
    endpoint: &service_discovery::ServiceDiscoveryEndpoint, environment: &str) -> Result<Value> {
    let recipe = service_recipe::load(db, service, &endpoint.deployment_id).await?;
    let stored: Value = db.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT binding FROM service_creation_recipes WHERE service_id=$1 AND deployment_id=$2",
        [service.into(),endpoint.deployment_id.clone().into()])).await?.context("recipe binding missing")?.try_get("","binding")?;
    let (observed, response) = cloud_client::probe_deployment_health(state, &endpoint.deployment_id,
        recipe.guest_port, &recipe.request.health_path, Duration::from_secs(recipe.request.health_probe_timeout_seconds.clamp(1,30))).await?;
    anyhow::ensure!(endpoint.backend_server_id.as_deref() == Some(&observed.backend_server_id)
        && endpoint.region.as_deref() == Some(&observed.region) && observed.deployment_environment == environment
        && recipe.request.archive_id.as_deref() == Some(&observed.archive_id)
        && stored["backendServerId"] == observed.backend_server_id && stored["backendSandboxId"] == observed.backend_sandbox_id
        && (200..300).contains(&response.status)
        && !response.headers.iter().any(|(k,v)| k.eq_ignore_ascii_case("x-heyo-boot") && v == "starting"),
        "retained runtime health or identity changed");
    let mut value = serde_json::to_value(observed)?;
    value.as_object_mut().unwrap().remove("observedAt");
    Ok(value)
}

pub(super) async fn accept(state: &AppState, db: &sea_orm::DatabaseConnection, service: &str, request: &Enrollment) -> Result<()> {
    request.policy.validate()?;
    anyhow::ensure!(!request.operation_id.is_empty() && request.operation_id.len() <= 100
        && request.operation_id.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)), "invalid operation identity");
    let intent = serde_json::to_value(request)?;
    let hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&intent)?));
    let tx = service_deploy::try_service_lifecycle_lock(db, service).await?.context("service lifecycle busy")?;
    super::service_adoption::ensure_managed(&tx, service).await?;
    if let Some(row) = tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT service_id,request_hash FROM regional_service_rollouts WHERE operation_id=$1", [request.operation_id.clone().into()])).await? {
        anyhow::ensure!(row.try_get::<String>("","service_id")? == service && row.try_get::<String>("","request_hash")? == hash,
            "operation intent changed");
        return Ok(());
    }
    super::regional_rollout::ensure_no_regional_rollout(&tx, service).await?;
    regional_policy::require_legacy_topology(&tx, service).await?;
    anyhow::ensure!(tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT 1 FROM service_rollouts WHERE service_id=$1 AND status='running'", [service.into()])).await?.is_none(), "ordinary rollout is running");
    let stored = service_deploy::read_service_state_in(&tx, service).await?.context("service baseline missing")?;
    let route = stored.route.as_ref().context("service route missing")?;
    anyhow::ensure!(stored.deployment_environment.as_deref() == Some(&request.environment)
        && stored.ingress_backend_url.is_some() && !route.strip_prefix
        && route.path_prefix.as_deref().is_none_or(|p| p == "/"), "enrollment requires a bound whole-host baseline");
    let snapshot = service_discovery::read_snapshot_in(&tx, service, false).await?.context("discovery missing")?;
    anyhow::ensure!(snapshot.version == request.expected_version && !snapshot.endpoints.is_empty()
        && snapshot.endpoints.iter().all(|e| e.health_status == "healthy" && !e.draining && e.revision.is_some()), "baseline version or readiness differs");
    anyhow::ensure!(request.policy.regions.len() >= 2 && request.policy.regions.iter().all(|r| r.weight > 0 && r.gateways.len() == 1)
        && request.policy.regions.iter().any(|r| r.region == request.anchor_region), "enrollment needs one gateway per region and a serving anchor");
    let mut endpoints = snapshot.endpoints.clone();
    let mut bindings = BTreeMap::new();
    for endpoint in &mut endpoints {
        let observed = binding(state, &tx, service, endpoint, &request.environment).await?;
        endpoint.url = observed["hostLocalUrl"].as_str().context("host-local mapping missing")?.into();
        bindings.insert(endpoint.deployment_id.clone(), observed);
    }
    regional_admission::pin_retained(&service_discovery::ServiceDiscoverySnapshot {endpoints:endpoints.clone(), ..snapshot.clone()},
        &request.policy, &request.policy.regions.iter().map(|r| r.region.clone()).collect::<Vec<_>>(), 1)?;
    anyhow::ensure!(endpoints.iter().all(|e| request.policy.regions.iter().any(|r| Some(&r.region) == e.region.as_ref())), "unlisted serving region");
    let observers: Vec<_> = state.config.discovery_observers.iter().filter(|o| o.service_id == service).collect();
    anyhow::ensure!(observers.len() == request.policy.regions.len() && request.gateway_fingerprints.len() == observers.len(), "incomplete ingress inventory");
    let scope = regional_admission::Request {operation_id:request.operation_id.clone(), service_id:service.into(),
        environment:request.environment.clone(), namespace:request.namespace.clone(), host:route.host.clone(),
        expected_version:request.expected_version.try_into()?, expected_predecessor:None, withdraw_region:None};
    let mut registrations = Vec::new();
    let mut authority = None;
    for observer in &observers {
        let id = observer.gateway_id.as_deref().context("gateway identity missing")?;
        let target = request.policy.regions.iter().find(|r| r.region == observer.region)
            .and_then(|r| r.gateways.iter().find(|g| g.id == id)).context("observer differs from policy")?;
        let actual = gateway(state, observer, "", None).await?;
        let fingerprint = request.gateway_fingerprints.get(id).context("ingress acknowledgement missing")?;
        anyhow::ensure!(actual["intentFingerprint"] == *fingerprint, "ingress intent changed; refresh fingerprint");
        let mut spec = actual["spec"].clone();
        anyhow::ensure!(spec["placement"]["home"].as_str().is_none_or(|home| home == target.backend_server_id),
            "ingress is owned by another fleet host; configure a distinct host-pinned deployment per gateway");
        let source = spec["discovery"]["source"]["url"].as_str().context("managed discovery authority missing")?;
        let mut expected = reqwest::Url::parse(source)?;
        anyhow::ensure!(expected.query().is_none() && authority.as_ref().is_none_or(|s| s == source), "divergent discovery authorities");
        authority = Some(source.to_owned());
        expected.query_pairs_mut().append_pair("region", &observer.region);
        let peer = observer.regional_peer_token_secret.as_deref().context("peer secret reference missing")?;
        anyhow::ensure!(!peer.is_empty() && peer.len() <= 64 && !peer.contains("..")
            && peer.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && observer.discovery_url.as_deref() == Some(expected.as_str())
            && spec["discovery"]["service_id"] == service && spec["discovery"]["regional"].is_null()
            && spec["namespace"].as_str().unwrap_or("default") == request.namespace
            && spec["routes"].as_array().is_some_and(|r| r.len() == 1 && r[0]["host"] == route.host)
            && spec["discovery"]["source"]["auth"]["secret"].as_str() == observer.discovery_token_secret.as_deref()
            && observer.discovery_token_secret.as_deref() != Some(peer), "ingress authority, identity or credential roles differ");
        spec["discovery"]["region"] = json!(observer.region);
        spec["discovery"]["regional"] = json!({"gateway_id":id,"backend_server_id":target.backend_server_id,
            "environment":request.environment,"auth":{"secret":peer,"key":"token","namespace":request.namespace}});
        registrations.push(json!({"gatewayId":id,"observer":observer,"body":{"operationId":request.operation_id,
            "expectedPredecessorFingerprint":fingerprint,"stagedSpec":spec}}));
    }
    // Reserve ownership before any gateway write. The persisted preparation
    // cursor recovers partial staging without allowing ordinary baseline drift.
    let baseline = json!({"enrollment":request,"enrollmentEndpoints":endpoints,"enrollmentScope":scope,
        "enrollmentBindings":bindings,"enrollmentRegistrations":registrations,"enrollmentSnapshot":snapshot});
    tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO regional_service_rollouts(operation_id,service_id,request_hash,deployment_request,target_revision,observer_topology,
         baseline_state,regions,slots,plan,minimum_serving_replicas,bake_seconds,drain_timeout_seconds,status,phase,deadline_at)
         VALUES($1,$2,$3,$4,'routing-only',$5,$6,$7,'[]',$8,1,1,600,'running','prepare_routes',clock_timestamp()+interval '10 minutes')",
        vec![request.operation_id.clone().into(),service.into(),hash.into(),json!({"deploymentEnvironment":request.environment}).into(),
            "[]".into(),baseline.into(),json!(request.policy.regions.iter().map(|r| &r.region).collect::<Vec<_>>()).into(),
            serde_json::to_value(Plan::enrollment())?.into()])).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn tick(state: &AppState, db: &sea_orm::DatabaseConnection, service: &str, operation: &str) -> Result<()> {
    let row = db.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT phase,slot_index,baseline_state,plan,deadline_at < clock_timestamp() AS expired
         FROM regional_service_rollouts WHERE operation_id=$1 AND status='running'", [operation.into()])).await?;
    let Some(row) = row else {return Ok(())};
    if row.try_get::<bool>("","expired")? {
        let tx = service_deploy::try_service_lifecycle_lock(db, service).await?.context("service lifecycle busy")?;
        tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE regional_service_rollouts SET status='blocked',error_message='regional enrollment timed out; retained routes require explicit resume'
             WHERE operation_id=$1 AND service_id=$2 AND status='running' AND deadline_at < clock_timestamp()",
            [operation.into(),service.into()])).await?;
        tx.commit().await?;
        return Ok(());
    }
    let phase: String = row.try_get("","phase")?;
    let slot: i32 = row.try_get("","slot_index")?;
    let baseline: Value = row.try_get("","baseline_state")?;
    let request: Enrollment = serde_json::from_value(baseline["enrollment"].clone())?;
    if matches!(phase.as_str(), "wait_policy_prepared" | "activate_policy" | "wait_policy_adopted") {
        return regional_reports::reconcile(state, db, service, operation).await;
    }
    let tx = service_deploy::try_service_lifecycle_lock(db, service).await?.context("service lifecycle busy")?;
    anyhow::ensure!(tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT 1 FROM regional_service_rollouts WHERE operation_id=$1 AND status='running' AND phase=$2 AND slot_index=$3",
        vec![operation.into(),phase.clone().into(),slot.into()])).await?.is_some(), "enrollment cursor changed");
    let endpoints: Vec<service_discovery::ServiceDiscoveryEndpoint> = serde_json::from_value(baseline["enrollmentEndpoints"].clone())?;
    let snapshot = service_discovery::read_snapshot_in(&tx,service,false).await?.context("discovery missing")?;
    anyhow::ensure!(serde_json::to_value(&snapshot.endpoints)? == baseline["enrollmentSnapshot"]["endpoints"], "enrollment baseline changed");
    for endpoint in &endpoints {
        anyhow::ensure!(binding(state, &tx, service, endpoint, &request.environment).await?
            == baseline["enrollmentBindings"][&endpoint.deployment_id], "enrollment runtime binding changed");
    }
    let observers: Vec<_> = state.config.discovery_observers.iter().filter(|o| o.service_id == service).collect();
    let registrations = baseline["enrollmentRegistrations"].as_array().context("registrations missing")?;
    anyhow::ensure!(observers.len() == registrations.len() && observers.iter().all(|o|
        registrations.iter().any(|r| r["observer"] == serde_json::to_value(o).unwrap())), "enrollment observer configuration changed");
    if phase == "prepare_routes" {
        let scope = serde_json::from_value(baseline["enrollmentScope"].clone())?;
        let mut fleet = Vec::new();
        for registration in registrations {
            let observer: DiscoveryObserver = serde_json::from_value(registration["observer"].clone())?;
            gateway(state, &observer, "route-handoff", Some(&registration["body"])).await?;
            let (status, _) = regional_observers::poll_gateway_target(state, &observer, true).await?;
            fleet.push(regional_admission::validate_status(&scope, &observer, &request.policy, status)?);
        }
        let participants: Vec<_> = fleet.iter().map(|g| g.participant.clone()).collect();
        regional_reports::validate_participants(&participants, &request.policy, None)?;
        let mut pinned = baseline.clone();
        pinned["regionalFleet"] = json!(fleet);
        tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE regional_service_rollouts SET baseline_state=$2,observer_topology=$3,phase='publish_policy' WHERE operation_id=$1",
            vec![operation.into(),pinned.into(),serde_json::to_string(&participants)?.into()])).await?;
        tx.commit().await?; return Ok(());
    }
    if phase == "publish_policy" {
        let mut policy = request.policy.clone();
        if slot == 0 {for region in &mut policy.regions {region.weight = u32::from(region.region == request.anchor_region);}}
        let predecessor = tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT generation FROM service_active_regional_policies WHERE service_id=$1", [service.into()])).await?
            .map(|r| r.try_get::<i64>("","generation")).transpose()?;
        regional_policy::publish_proposal_in(&tx, service, operation, &format!("0:publish_policy:{slot}"), &policy, predecessor).await?;
        tx.commit().await?; return Ok(());
    }
    let fleet: Vec<regional_admission::PinnedGateway> = serde_json::from_value(baseline["regionalFleet"].clone())?;
    anyhow::ensure!(observers.len() == fleet.len() && observers.iter().all(|o| fleet.iter().any(|g| g.observer == serde_json::to_value(o).unwrap())),
        "enrollment observer configuration changed");
    let current = tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
                "SELECT a.generation,s.version FROM service_active_regional_policies a JOIN service_discovery_sets s USING(service_id) WHERE service_id=$1",
                [service.into()])).await?.context("active policy missing")?;
    // Receipts prove durable history, never that a restarted gateway can serve.
    // Inspect the whole fleet before making another selector change.
    let mut staged = BTreeMap::new();
    for observer in &observers {
        let (mut status, _) = regional_observers::poll_gateway(state, observer).await?;
        let hidden = status.regional.is_none();
        if hidden {status = regional_observers::poll_gateway_target(state, observer, true).await?.0;}
        let pinned = fleet.iter().find(|g| Some(&g.participant.gateway_id) == observer.gateway_id.as_ref()).context("gateway missing")?;
        let runtime = status.regional.context("regional runtime missing")?;
        let report = runtime.report.context("gateway readiness missing")?;
        anyhow::ensure!(runtime.boot_id == pinned.participant.boot_id && runtime.operation_id.as_deref() == Some(operation)
            && runtime.admission.as_ref() == Some(&pinned.admission) && status.source_url == observer.discovery_url
            && report.prepared && report.adopted && report.generation == current.try_get::<i64>("","generation")?, "gateway restarted or is not ready");
        anyhow::ensure!(phase == "commit_anchor" || observer.region != request.anchor_region || !hidden, "anchor is not serving");
        staged.insert(pinned.participant.gateway_id.clone(),hidden);
    }
    for observer in observers {
        let hidden = staged[observer.gateway_id.as_ref().unwrap()];
        if matches!(phase.as_str(), "probe_anchor" | "commit_routes" | "probe_peer_paths" | "verify_enrollment") {
            let source = fleet.iter().find(|g| Some(&g.participant.gateway_id) == observer.gateway_id.as_ref()).context("source missing")?;
            for endpoint in &endpoints {
                if matches!(phase.as_str(), "probe_anchor" | "commit_routes") && endpoint.region.as_deref() != Some(&request.anchor_region) {continue;}
                let destination = fleet.iter().find(|g| Some(&g.participant.region) == endpoint.region.as_ref()).context("destination missing")?;
                let mut probe = json!({"operationId":operation,"stepId":format!("0:{phase}:{slot}"),"epoch":1,
                    "challenge":format!("{:x}",Sha256::digest(uuid::Uuid::new_v4().as_bytes())),
                    "generation":current.try_get::<i64>("","generation")?,"version":current.try_get::<i64>("","version")?,
                    "region":endpoint.region,"gatewayId":destination.participant.gateway_id,"gatewayBootId":destination.participant.boot_id,
                    "backendServerId":endpoint.backend_server_id,"deploymentId":endpoint.deployment_id,"revision":endpoint.revision});
                if phase == "probe_peer_paths" {probe["preparation"] = json!(true);}
                let receipt = gateway(state, observer, if hidden {"regional-active-probe?staged=true"} else {"regional-active-probe"}, Some(&probe)).await?;
                anyhow::ensure!(receipt["request"] == probe && receipt["sourceGatewayId"] == source.participant.gateway_id
                    && receipt["sourceBootId"] == source.participant.boot_id && receipt["destination"]["request"] == probe
                    && receipt["destination"]["gatewayBootId"] == destination.participant.boot_id
                    && receipt["destination"]["backendUrl"] == endpoint.url, "regional HTTPS probe identity mismatch");
            }
        }
        if matches!(phase.as_str(), "commit_anchor" | "commit_routes") {
            if phase == "commit_anchor" && observer.region != request.anchor_region {continue;}
            let registration = registrations.iter().find(|r| r["gatewayId"].as_str() == observer.gateway_id.as_deref()).context("registration missing")?;
            let receipt = gateway(state, observer, "route-handoff", Some(&registration["body"])).await?;
            let pinned = fleet.iter().find(|g| Some(&g.participant.gateway_id) == observer.gateway_id.as_ref()).context("gateway missing")?;
            anyhow::ensure!(receipt["operationId"] == operation && receipt["preparedBootId"] == pinned.participant.boot_id,
                "handoff preparation changed boot or operation");
            let receipt = gateway(state, observer, "route-handoff/commit", Some(&json!({"operationId":operation}))).await?;
            anyhow::ensure!(receipt["phase"] == "committed" && receipt["operationId"] == operation, "handoff not committed");
        } else if phase == "wait_flat_drained" {
            let status = gateway(state, observer, "discovery-status", None).await?;
            anyhow::ensure!(!hidden && status["regional"]["operationId"] == operation, "gateway is not regional");
            anyhow::ensure!(status["drainingInFlight"] == 0, "flat predecessor still has requests or drain capability is missing");
        } else {anyhow::ensure!(matches!(phase.as_str(), "probe_anchor" | "probe_peer_paths" | "verify_enrollment"), "unsupported enrollment phase");}
    }
    let plan: Plan = serde_json::from_value(row.try_get("","plan")?)?;
    let next = plan.successor(&plan.step(&phase,0,slot.try_into()?)?.id)?;
    if next.phase == "passed" {
        for endpoint in &endpoints {
            tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
                "UPDATE service_discovery_endpoints SET backend_url=$3 WHERE service_id=$1 AND deployment_id=$2",
                [service.into(),endpoint.deployment_id.clone().into(),endpoint.url.clone().into()])).await?;
        }
        tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE service_deployment_states s SET active_backend_url=e.backend_url FROM service_discovery_endpoints e
             WHERE s.service_id=$1 AND e.service_id=s.service_id AND e.deployment_id=s.active_deployment_id", [service.into()])).await?;
        tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE service_discovery_sets SET regional_policy=$2 WHERE service_id=$1",
            vec![service.into(),serde_json::to_value(&request.policy)?.into()])).await?;
    }
    // Phase is part of the gateway's authorization snapshot. Advance its
    // revision even when membership and weights did not change.
    tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE service_discovery_sets SET version=version+1,updated_at=clock_timestamp() WHERE service_id=$1", [service.into()])).await?;
    tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE regional_service_rollouts SET phase=$2,slot_index=$3,status=CASE WHEN $2='passed' THEN 'passed' ELSE 'running' END,
         completed_at=CASE WHEN $2='passed' THEN clock_timestamp() ELSE NULL END WHERE operation_id=$1",
        vec![operation.into(),next.phase.clone().into(),i32::try_from(next.slot_index)?.into()])).await?;
    tx.commit().await?;
    Ok(())
}
