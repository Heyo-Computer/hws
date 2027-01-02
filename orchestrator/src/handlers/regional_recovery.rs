//! Explicit cold-gateway recovery at a restored application policy. Process
//! exit receipts replace boot authority, never historical drain observations.
use anyhow::{Context, Result};
use axum::{extract::{Path, State}, http::{HeaderMap, StatusCode}, Json};
use heyosecret_client::{HeyoSecretClient, HeyoSecretClientOptions};
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use crate::{auth, db, AppState};
use super::{regional_admission::PinnedGateway, regional_observers, regional_reports::Participant, service_deploy};

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub struct Request {
    pub recovery_id: String,
    pub expected_generation: i64,
}

/// Read the concurrency token through the managed API; operators must not
/// guess a generation or read the coordination database directly.
pub async fn inspect(State(state): State<AppState>, Path((service, operation)): Path<(String,String)>,
    headers: HeaderMap) -> (StatusCode,Json<Value>) {
    if let Err(code)=auth::require_internal_api_key(&headers,&state.config.internal_api_key) {
        return (code,Json(json!({"error":"Unauthorized"})));
    }
    let result=async {
        let tx=service_deploy::try_service_lifecycle_lock(db::get_db()?,&service).await?.context("service busy")?;
        let row=tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT generation FROM service_active_regional_policies WHERE service_id=$1",
            [service.clone().into()])).await?.context("active policy missing")?;
        let generation:i64=row.try_get("","generation")?;
        let (topology,_)=scope(&tx,&service,&operation,generation).await?;
        tx.commit().await?;
        Ok::<_,anyhow::Error>(json!({"serviceId":service,"operationId":operation,"expectedGeneration":generation,
            "participants":serde_json::from_str::<Value>(&topology)?}))
    }.await;
    match result {
        Ok(value)=>(StatusCode::OK,Json(value)),
        Err(error)=>{tracing::warn!(%error,%service,%operation,"gateway recovery inspection refused");
            (StatusCode::CONFLICT,Json(json!({"error":"gateway recovery unavailable; inspect controller diagnostics"})))}
    }
}

pub async fn create(State(state): State<AppState>, Path((service, operation)): Path<(String,String)>,
    headers: HeaderMap, Json(request): Json<Request>) -> (StatusCode,Json<Value>) {
    if let Err(code)=auth::require_internal_api_key(&headers,&state.config.internal_api_key) {
        return (code,Json(json!({"error":"Unauthorized"})));
    }
    match async {recover(&state,db::get_db()?,&service,&operation,&request).await}.await {
        Ok(value)=>(StatusCode::OK,Json(value)),
        Err(error)=>{tracing::warn!(%error,%service,%operation,"gateway recovery refused");
            (StatusCode::CONFLICT,Json(json!({"error":"gateway recovery refused; inspect controller diagnostics"})))}
    }
}

// Shared by admission and its commit-time recheck. A withdrawal or an
// unpublished policy is not a recoverable serving boundary.
async fn scope(db: &impl ConnectionTrait, service: &str, operation: &str, generation: i64) -> Result<(String,Value)> {
    let row=db.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT r.observer_topology,r.baseline_state,r.plan,p.step_id FROM regional_service_rollouts r
         JOIN service_active_regional_policies a USING(service_id)
         JOIN regional_policy_proposals p ON p.service_id=a.service_id AND p.generation=a.generation
         WHERE r.service_id=$1 AND r.operation_id=$2 AND p.operation_id=r.operation_id AND a.generation=$3
         AND r.status='blocked' AND r.phase IN ('bake','verify','verify_baseline')
         AND NOT EXISTS (SELECT 1 FROM regional_policy_proposals newer WHERE newer.service_id=r.service_id AND newer.generation>a.generation)
         AND NOT EXISTS (SELECT 1 FROM regional_service_rollouts other WHERE other.service_id=r.service_id
             AND other.operation_id<>r.operation_id AND other.status IN ('running','blocked'))",
        vec![service.into(),operation.into(),generation.into()])).await?.context("recovery requires a blocked restored application policy")?;
    let plan:super::regional_plan::Plan=serde_json::from_value(row.try_get("","plan")?)?;
    anyhow::ensure!(plan.version==3 && plan.publication(&row.try_get::<String>("","step_id")?)?.region.is_none(),
        "recovery cannot replace withdrawal evidence");
    Ok((row.try_get("","observer_topology")?,row.try_get("","baseline_state")?))
}

pub(super) async fn recover(state: &AppState, db: &sea_orm::DatabaseConnection, service: &str,
    operation: &str, request: &Request) -> Result<Value> {
    anyhow::ensure!(!request.recovery_id.is_empty() && request.recovery_id.len()<=128
        && request.recovery_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),"invalid recovery identity");
    let tx=service_deploy::try_service_lifecycle_lock(db,service).await?.context("service busy")?;
    // Completed retries remain readable even after the application resumes.
    let row=tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT baseline_state FROM regional_service_rollouts WHERE service_id=$1 AND operation_id=$2",
        [service.into(),operation.into()])).await?.context("operation missing")?;
    let saved:Value=row.try_get("","baseline_state")?;
    if let Some(receipt)=saved["regionalRecoveries"].get(&request.recovery_id) {
        anyhow::ensure!(receipt["request"]==serde_json::to_value(request)?,"recovery identity already used for different intent");
        return Ok(receipt.clone());
    }
    let before=scope(&tx,service,operation,request.expected_generation).await?;
    tx.commit().await?;
    let mut participants:Vec<Participant>=serde_json::from_str(&before.0)?;
    let mut fleet:Vec<PinnedGateway>=serde_json::from_value(before.1["regionalFleet"].clone())?;
    let observers:Vec<_>=state.config.discovery_observers.iter().filter(|o|o.service_id==service).collect();
    anyhow::ensure!(!participants.is_empty() && fleet.len()==participants.len() && observers.len()==participants.len(),"incomplete recovery fleet");
    let secrets=HeyoSecretClient::new(HeyoSecretClientOptions {base_url:state.config.heyosecret_url.clone(),
        token:if state.config.heyosecret_internal_api_key.is_empty(){state.config.internal_api_key.clone()}
            else{state.config.heyosecret_internal_api_key.clone()},timeout:Some(Duration::from_secs(10))})?;
    let client=reqwest::Client::builder().timeout(Duration::from_secs(5)).redirect(reqwest::redirect::Policy::none()).build()?;
    let mut proofs=Vec::new();
    let mut seen=std::collections::HashSet::new();
    for observer in observers {
        let id=observer.gateway_id.as_deref().context("gateway identity missing")?;
        anyhow::ensure!(seen.insert(id),"duplicate recovery observer");
        let pinned=fleet.iter_mut().find(|g|g.participant.gateway_id==id).context("unbound recovery observer")?;
        let participant=participants.iter_mut().find(|p|p.gateway_id==id).context("unbound participant")?;
        anyhow::ensure!(pinned.observer==serde_json::to_value(observer)? && participant.region==observer.region
            && participant.boot_id==pinned.participant.boot_id,"recovery configuration changed");
        let (status,_)=regional_observers::poll_gateway(state,observer).await?;
        anyhow::ensure!(status.service_id==service && status.source_url==observer.discovery_url,"recovery authority changed");
        let gateway=status.regional.context("regional gateway missing")?;
        anyhow::ensure!(gateway.gateway_id==id && gateway.admission.as_ref()==Some(&pinned.admission),"recovery gateway binding changed");
        let boot=uuid::Uuid::parse_str(&gateway.boot_id)?;
        anyhow::ensure!(!boot.is_nil(),"invalid replacement boot");
        if gateway.boot_id==participant.boot_id {continue;}
        anyhow::ensure!(gateway.report.is_none(),"replacement must be cold, without routing authority");
        let credential=secrets.read_active(&observer.token_secret_path).await?;
        let token=String::from_utf8(credential.value)?;
        let mut url=regional_observers::observer_url(observer)?;
        url.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid gateway URL"))?.pop().push("regional-recovery-proof");
        let challenge=format!("{}{}",uuid::Uuid::new_v4().simple(),uuid::Uuid::new_v4().simple());
        let proof_request=json!({"operationId":request.recovery_id,"priorBootId":participant.boot_id,
            "replacementBootId":gateway.boot_id,"challenge":challenge,"serviceId":service,"admission":pinned.admission});
        let response=client.post(url).bearer_auth(token.trim()).json(&proof_request).send().await?.error_for_status()?;
        anyhow::ensure!(response.headers().get("age").is_none_or(|v|v=="0"),"cached recovery receipt");
        let proof:Value=response.json().await?;
        anyhow::ensure!(proof["protocolVersion"]==1 && proof["request"]==proof_request
            && proof["gatewayBootId"]==gateway.boot_id && proof["predecessorWorkersExited"]==true
            && proof["managerPid"].as_u64().is_some_and(|n|n>0) && proof["managerStart"].as_u64().is_some(),
            "gateway did not prove predecessor worker exit");
        uuid::Uuid::parse_str(proof["kernelBootId"].as_str().context("kernel identity missing")?)?;
        proofs.push(json!({"gatewayId":id,"region":observer.region,"proof":proof}));
        participant.boot_id=gateway.boot_id.clone();
        pinned.participant.boot_id=gateway.boot_id;
    }
    anyhow::ensure!(!proofs.is_empty(),"no replaced gateway to recover");
    let tx=service_deploy::try_service_lifecycle_lock(db,service).await?.context("service busy")?;
    anyhow::ensure!(scope(&tx,service,operation,request.expected_generation).await?==before,"recovery scope changed during proof collection");
    for p in &proofs {
        let old=p["proof"]["request"]["priorBootId"].as_str().context("old boot missing")?;
        let new=p["proof"]["gatewayBootId"].as_str().context("new boot missing")?;
        let id=p["gatewayId"].as_str().context("gateway missing")?;
        anyhow::ensure!(tx.query_one(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT 1 FROM regional_gateway_reports WHERE service_id=$1 AND gateway_id=$2 AND boot_id=$3 AND invalidated",
            [service.into(),id.into(),new.into()])).await?.is_none(),"replacement boot already invalidated");
        tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO regional_gateway_reports(service_id,gateway_id,boot_id,sequence,invalidated,operation_id,generation,report,observed_at)
             VALUES($1,$2,$3,0,TRUE,$4,$5,'{}',clock_timestamp()) ON CONFLICT(service_id,gateway_id,boot_id) DO UPDATE SET invalidated=TRUE",
            vec![service.into(),id.into(),old.into(),operation.into(),request.expected_generation.into()])).await?;
    }
    let receipt=json!({"request":request,"serviceId":service,"operationId":operation,"priorTopology":serde_json::from_str::<Value>(&before.0)?,
        "replacementTopology":participants,"proofs":proofs,"status":"authorized"});
    let mut baseline=before.1;
    baseline["regionalFleet"]=json!(fleet);
    if !baseline["regionalRecoveries"].is_object(){baseline["regionalRecoveries"]=json!({});}
    baseline["regionalRecoveries"][&request.recovery_id]=receipt.clone();
    tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
        "UPDATE regional_service_rollouts SET observer_topology=$2,baseline_state=$3,probe_epoch=probe_epoch+1,
         probe_expires_at=NULL,deadline_at=NULL,last_observed_at=NULL,updated_at=clock_timestamp() WHERE operation_id=$1",
        vec![operation.into(),serde_json::to_string(&participants)?.into(),baseline.into()])).await?;
    // Recovery is explicit and auditable, and does not resume the rollout or
    // mark any policy, health, bake, or drain item complete.
    tx.commit().await?;
    Ok(receipt)
}
