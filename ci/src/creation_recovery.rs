//! Recover only a returned, ambiguous first-attempt VM create. Never replay it.
use anyhow::{ensure, Result};
use heyo_sdk::{Sandbox, SandboxInfo};
use sqlx::Row;
use crate::{runners::Runners, store::Store};

/// Operator evidence for a legacy request without a durable daemon receipt.
/// This is an explicit external-fencing attestation, never inferred from age or
/// empty inventory. The operator must fence delivery, execution, and surviving
/// child processes and inspect persistent VM state before supplying it.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FencedCreate {
    pub job_id: String,
    pub runner_hd_id: String,
    pub executor_boot: uuid::Uuid,
    pub failure_event_id: uuid::Uuid,
    pub fenced_at: chrono::DateTime<chrono::Utc>,
    pub evidence: String,
}

/// Recover an externally fenced legacy create only when no matching VM exists.
/// Inventory and job ownership are checked again while the job is locked. The
/// complete attestation is retained atomically with requeueing for audit/replay.
pub async fn recover_fenced(store: &Store, runners: &Runners, proof: &FencedCreate) -> Result<()> {
    ensure!(!proof.evidence.trim().is_empty() && proof.evidence.len() <= 4096,
        "external fencing evidence is required (at most 4096 bytes)");
    let evidence = serde_json::to_value(proof)?;
    let mut tx = store.pool().begin().await?;
    let row = sqlx::query("SELECT j.run_id,j.job_key,j.error,j.attempt,j.started_at,j.plan,j.status,j.executor_boot,j.runner_hd_id FROM ci_job j WHERE j.id=$1 FOR UPDATE")
        .bind(&proof.job_id).fetch_one(&mut *tx).await?;
    let recorded: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_event_outbox WHERE job_id=$1 AND event_type='ci.job.creation_fenced.v1' AND payload->'fencing'=$2)")
        .bind(&proof.job_id).bind(&evidence).fetch_one(&mut *tx).await?;
    if recorded { return Ok(()); }
    ensure!(row.get::<String,_>("status") == "running" && row.get::<i32,_>("attempt") == 1
        && row.get::<Option<uuid::Uuid>,_>("executor_boot") == Some(proof.executor_boot)
        && row.get::<Option<String>,_>("runner_hd_id").as_deref() == Some(&proof.runner_hd_id),
        "job attempt or executor ownership changed");
    let error: String = row.try_get::<Option<String>,_>("error")?.unwrap_or_default();
    let name = failed_create_name(&error)?;
    let work = sqlx::query("SELECT job_id FROM ci_host_work WHERE job_id=$1 AND runner_hd_id=$2 AND executor_boot=$3 AND attempt=1 AND phase='execution' AND (image_submission IS NULL OR image_submission='acknowledged') FOR UPDATE")
        .bind(&proof.job_id).bind(&proof.runner_hd_id).bind(proof.executor_boot)
        .fetch_optional(&mut *tx).await?;
    ensure!(work.is_some(), "matching execution ownership is required");
    let eligible: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_job j JOIN ci_run r ON r.id=j.run_id WHERE j.id=$1 AND r.status='running' AND j.sandbox_id IS NULL) AND NOT EXISTS(SELECT 1 FROM ci_step WHERE job_id=$1 AND idx>=-2) AND NOT EXISTS(SELECT 1 FROM ci_vm_pool WHERE claimed_by_job=$1 OR last_job=$1) AND NOT EXISTS(SELECT 1 FROM ci_vm_cleanup WHERE job_id=$1) AND NOT EXISTS(SELECT 1 FROM ci_service_deployment WHERE job_id=$1)")
        .bind(&proof.job_id).fetch_one(&mut *tx).await?;
    ensure!(eligible, "job has executed work or a VM/cleanup/deployment owner");
    let returned: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT transitioned_at FROM ci_event_outbox WHERE id=$1 AND job_id=$2 AND event_type='ci.job.status.v1' AND status='running' AND error=$3")
        .bind(proof.failure_event_id).bind(&proof.job_id).bind(&error)
        .fetch_optional(&mut *tx).await?.ok_or_else(|| anyhow::anyhow!("returned create failure event is required"))?;
    let since: chrono::DateTime<chrono::Utc> = row.get("started_at");
    ensure!(returned >= since && proof.fenced_at > returned && proof.fenced_at <= chrono::Utc::now(),
        "fencing must follow the returned failure and cannot be in the future");
    let plan: crate::plan::JobPlan = serde_json::from_value(row.get("plan"))?;
    let competing: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_job WHERE id<>$1 AND runner_hd_id=$2 AND plan->>'base_id'=$3 AND started_at IS NOT NULL AND COALESCE(finished_at,now()) >= $4)")
        .bind(&proof.job_id).bind(&proof.runner_hd_id).bind(&plan.base_id).bind(since)
        .fetch_one(&mut *tx).await?;
    ensure!(!competing, "another attempt could own this create name");
    runners.evict(&proof.runner_hd_id).await;
    let connection = runners.options_for(&proof.runner_hd_id).await?;
    let inventory = Sandbox::list(connection.options.clone()).await?;
    ensure!(!inventory.iter().any(|vm| vm.name == name),
        "matching VM still exists; use verified VM cleanup instead");
    let event = Store::add_event(&mut tx, &row.get::<String,_>("run_id"), Some(&proof.job_id),
        Some(&row.get::<String,_>("job_key")), None, "ci.job.creation_fenced.v1", "passed",
        Some("Operator fenced legacy create; fresh inventory confirmed no matching VM")).await?;
    sqlx::query("UPDATE ci_event_outbox SET payload=payload || jsonb_build_object('fencing',$2::jsonb) WHERE id=$1")
        .bind(event).bind(evidence).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM ci_host_work WHERE job_id=$1 AND attempt=1 AND executor_boot=$2")
        .bind(&proof.job_id).bind(proof.executor_boot).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_job SET status='pending',runner_hd_id=NULL,sandbox_id=NULL,fingerprint=NULL,executor_boot=NULL,finished_at=NULL,infra_retries=infra_retries+1 WHERE id=$1")
        .bind(&proof.job_id).execute(&mut *tx).await?;
    Store::add_event(&mut tx, &row.get::<String,_>("run_id"), Some(&proof.job_id),
        Some(&row.get::<String,_>("job_key")), None, "ci.job.status.v1", "pending",
        Some("Retrying after operator fencing of an interrupted first create")).await?;
    tx.commit().await?;
    Ok(())
}

/// Legacy creates have no daemon operation receipt. Positive inventory evidence
/// is required; an empty inventory cannot prove that a delayed create will not run.
pub(crate) fn created_vm<'a>(inventory: &'a [SandboxInfo], name: &str,
    since: chrono::DateTime<chrono::Utc>, until: chrono::DateTime<chrono::Utc>) -> Result<&'a SandboxInfo> {
    let matches: Vec<_> = inventory.iter().filter(|vm| vm.name == name).collect();
    ensure!(matches.len() == 1, "create identity is absent or ambiguous; ownership retained");
    let vm = matches[0];
    let created = chrono::DateTime::parse_from_rfc3339(vm.created_at.as_deref()
        .ok_or_else(|| anyhow::anyhow!("daemon omitted creation time"))?)?;
    ensure!(created >= since && created <= until, "VM predates this attempt or appeared after recovery began");
    ensure!(vm.account_id.as_deref().is_none_or(str::is_empty), "customer-owned VM cannot be recovered as CI work");
    ensure!(vm.image.starts_with("ci-img-"), "VM is not a CI image");
    ensure!(matches!(vm.status, heyo_sdk::SandboxStatus::Running | heyo_sdk::SandboxStatus::Stopped),
        "creation has not reached a usable VM; ownership retained");
    ensure!(!vm.id.is_empty(), "daemon omitted VM identity");
    Ok(vm)
}

/// One transaction holds the original job/host-work locks through inventory
/// lookup and transfers ownership to existing durable cleanup. It never deletes
/// a VM or clears a fence itself. Cleanup must prove removal before requeueing.
pub async fn recover(store: &Store, runners: &Runners, job: &str) -> Result<String> {
    if let Some(id) = sqlx::query_scalar::<_, String>("SELECT sandbox_id FROM ci_vm_cleanup WHERE job_id=$1")
        .bind(job).fetch_optional(store.pool()).await? {
        return Ok(id);
    }
    let mut tx = store.pool().begin().await?;
    let row = sqlx::query("SELECT j.run_id,j.job_key,j.error,j.attempt,j.started_at,j.plan,w.runner_hd_id,w.executor_boot FROM ci_job j JOIN ci_host_work w ON w.job_id=j.id JOIN ci_run r ON r.id=j.run_id WHERE j.id=$1 AND r.status='running' AND j.status='running' AND j.attempt=1 AND j.sandbox_id IS NULL AND j.executor_boot IS NOT NULL AND w.executor_boot=j.executor_boot AND w.attempt=j.attempt AND w.runner_hd_id=j.runner_hd_id AND w.phase='execution' AND (w.image_submission IS NULL OR w.image_submission='acknowledged') AND NOT EXISTS (SELECT 1 FROM ci_step s WHERE s.job_id=j.id AND s.idx>=-2) AND NOT EXISTS (SELECT 1 FROM ci_vm_pool p WHERE p.claimed_by_job=j.id OR p.last_job=j.id) AND NOT EXISTS (SELECT 1 FROM ci_service_deployment d WHERE d.job_id=j.id) FOR UPDATE OF j,w")
        .bind(job).fetch_optional(&mut *tx).await?
        .ok_or_else(|| anyhow::anyhow!("job is not an interrupted first create with no executed steps"))?;
    let error: String = row.try_get::<Option<String>,_>("error")?.unwrap_or_default();
    let name = failed_create_name(&error)?;
    let runner: String = row.get("runner_hd_id");
    runners.evict(&runner).await;
    let connection = runners.options_for(&runner).await?;
    let inventory = Sandbox::list(connection.options.clone()).await?;
    let since: chrono::DateTime<chrono::Utc> = row.try_get("started_at")?;
    let vm = created_vm(&inventory, name, since, chrono::Utc::now())?;
    let plan: crate::plan::JobPlan = serde_json::from_value(row.get("plan"))?;
    let built_image: Option<String> = sqlx::query_scalar("SELECT image_name FROM ci_host_work WHERE job_id=$1")
        .bind(job).fetch_one(&mut *tx).await?;
    let expected_image = if plan.vm.build.is_some() { built_image.as_deref() } else { plan.vm.image.as_deref() };
    ensure!(expected_image == Some(vm.image.as_str()), "exact requested image is unavailable or differs; ownership retained");
    let driver = serde_json::to_value(plan.vm.driver)?;
    ensure!(vm.backend_type.as_deref() == driver.as_str(), "VM driver differs from the recorded job");
    // The fingerprint and nonce were generated locally before submission. Keep
    // the original fingerprint for ownership evidence; this VM is never reused.
    let base: String = plan.base_id.chars().map(|c| if c.is_ascii_alphanumeric() {c} else {'-'}).collect();
    let prefix = format!("ci-{base}-");
    let suffix = name.strip_prefix(&prefix).ok_or_else(|| anyhow::anyhow!("name does not belong to this job"))?;
    let (fingerprint, nonce) = suffix.rsplit_once('-').ok_or_else(|| anyhow::anyhow!("invalid CI create name"))?;
    ensure!(fingerprint.len()==12 && fingerprint.bytes().all(|c| c.is_ascii_hexdigit())
        && (12..=32).contains(&nonce.len()) && nonce.bytes().all(|c| c.is_ascii_hexdigit()), "invalid CI create identity");
    // Older controllers used process-local counters. Two overlapping executors
    // could have submitted the same name, even if only one VM is visible yet.
    let competing: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_job WHERE id<>$1 AND runner_hd_id=$2 AND plan->>'base_id'=$3 AND started_at IS NOT NULL AND COALESCE(finished_at,now()) >= $4)")
        .bind(job).bind(&runner).bind(&plan.base_id).bind(since).fetch_one(&mut *tx).await?;
    ensure!(!competing, "another attempt could own this create name; ownership retained");
    let conflict: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_vm_pool WHERE sandbox_id=$1) OR EXISTS(SELECT 1 FROM ci_job WHERE sandbox_id=$1)")
        .bind(&vm.id).fetch_one(&mut *tx).await?;
    ensure!(!conflict, "VM already has an owner");
    sqlx::query("INSERT INTO ci_vm_pool(sandbox_id,runner_hd_id,fingerprint,workflow_id,status,claimed_by_job,last_job,leased_by,leased_until) VALUES($1,$2,$3,$4,'claimed',$5,$5,$6,'infinity'::timestamptz)")
        .bind(&vm.id).bind(&runner).bind(fingerprint).bind(&plan.base_id).bind(job)
        .bind(row.get::<uuid::Uuid,_>("executor_boot").to_string()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ci_vm_cleanup(sandbox_id,job_id,runner_hd_id,attempt,destroy,requeue,requeue_reason) VALUES($1,$2,$3,1,true,true,'infrastructure')")
        .bind(&vm.id).bind(job).bind(&runner).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_job SET sandbox_id=$2,fingerprint=$3 WHERE id=$1")
        .bind(job).bind(&vm.id).bind(fingerprint).execute(&mut *tx).await?;
    Store::add_event(&mut tx, &row.get::<String,_>("run_id"), Some(job), Some(&row.get::<String,_>("job_key")),
        None, "ci.job.creation_recovered.v1", "cleanup_pending", Some(&format!("Verified original create {name} as {}; cleanup must finish before retry",vm.id))).await?;
    tx.commit().await?;
    Ok(vm.id.clone())
}

fn failed_create_name(error: &str) -> Result<&str> {
    let rest = error.strip_prefix("Execution outcome requires reconciliation; automatic retry withheld: could not create VM \"")
        .ok_or_else(|| anyhow::anyhow!("job has no returned create failure"))?;
    let (name, detail) = rest.split_once("\": ").ok_or_else(|| anyhow::anyhow!("invalid create failure"))?;
    ensure!(detail.starts_with("api error (0): network error calling /sandbox-deploy:"), "failure is not an uncertain create transport outcome");
    ensure!(name.bytes().all(|c| c.is_ascii_alphanumeric() || c==b'-' || c==b'_'), "invalid create name");
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::{get, post}};
    use std::{sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}}, time::Duration};

    #[tokio::test]
    #[ignore = "requires disposable CI_TEST_DATABASE_URL; run alone"]
    async fn legacy_create_keeps_ownership_until_verified_cleanup() {
        let db=std::env::var("CI_TEST_DATABASE_URL").unwrap();
        let store=Store::connect(&db,std::env::temp_dir().join(crate::vm::new_id()),Duration::from_secs(30)).await.unwrap();
        store.migrate().await.unwrap();
        let wf=crate::workflow::Workflow::parse("test.yml","name: test\njobs:\n  build:\n    vm: {driver: firecracker, image: ci-img-fixture}\n    steps: [{run: 'true'}]\n").unwrap();
        let plan=crate::plan::Plan::build(&wf).unwrap();
        let run=crate::vm::new_id();
        store.create_run(&run,&crate::store::RunRequest::default(),&plan).await.unwrap();
        store.set_run_status(&run,crate::store::RunStatus::Running,None).await.unwrap();
        let job=format!("{run}.build");
        let boot=crate::executor::ExecutorInstance::register(store.pool().clone(),&run).await.unwrap();
        store.claim_job_for_boot(&job,&format!("fixture-{run}"),1,boot.boot_id()).await.unwrap();
        assert!(store.begin_job_execution(&job,1,boot.boot_id()).await.unwrap());
        let name="ci-build-0123456789ab-000000000004";
        let diagnostic=format!("Execution outcome requires reconciliation; automatic retry withheld: could not create VM \"{name}\": api error (0): network error calling /sandbox-deploy: response lost");
        store.set_job_status_for_boot(&job,crate::store::JobStatus::Running,Some(&diagnostic),1,boot.boot_id()).await.unwrap();
        let id=format!("sb-{run}");
        let fixture=serde_json::json!({"id":id,"name":name,"image":"ci-img-fixture","backend_type":"firecracker",
            "status":"running","status_changed_at":chrono::Utc::now().to_rfc3339(),"created_at":chrono::Utc::now().to_rfc3339()});
        let removed=Arc::new(AtomicBool::new(false));
        let confirmed=removed.clone();
        let visible=Arc::new(AtomicBool::new(true));
        let listed=visible.clone();
        let app=Router::new().route("/deployed-sandboxes",get(move || {
            let vm=fixture.clone(); let listed=listed.clone();
            async move {Json(if listed.load(Ordering::SeqCst) {vec![vm]} else {vec![]})}
        }))
            .route("/deployed-sandboxes/{id}",get(move || {
                let confirmed=confirmed.clone(); async move {
                    if confirmed.load(Ordering::SeqCst) { axum::http::StatusCode::NOT_FOUND }
                    else { axum::http::StatusCode::SERVICE_UNAVAILABLE }
                }
            }));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base=format!("http://{}",listener.local_addr().unwrap());
        let server=tokio::spawn(async move {axum::serve(listener,app).await.unwrap()});
        unsafe {
            std::env::set_var("CI_DATABASE_URL",&db);
            std::env::set_var("CI_HEYO_API_KEY","unused-in-local-mode");
            std::env::set_var("CI_NETWORK","unused-in-local-mode");
            std::env::set_var("CI_WEBHOOK_SECRET","0123456789abcdef");
            std::env::set_var("CI_LOCAL_RUNNER",base);
        }
        let runners=Runners::new(Arc::new(crate::config::Config::from_env().unwrap()));
        // A returned step failure must never authorize creation recovery.
        sqlx::query("UPDATE ci_job SET error='Execution outcome requires reconciliation; step timed out' WHERE id=$1")
            .bind(&job).execute(store.pool()).await.unwrap();
        assert!(recover(&store,&runners,&job).await.is_err());
        assert!(store.has_host_work(&job).await.unwrap());
        sqlx::query("UPDATE ci_job SET error=$2 WHERE id=$1").bind(&job).bind(&diagnostic).execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_job SET plan=jsonb_set(plan,'{vm,image}','\"ci-img-other\"') WHERE id=$1")
            .bind(&job).execute(store.pool()).await.unwrap();
        assert!(recover(&store,&runners,&job).await.is_err(), "a different CI image is not ownership evidence");
        assert!(store.get_job(&job).await.unwrap().unwrap().sandbox_id.is_none());
        sqlx::query("UPDATE ci_job SET plan=jsonb_set(plan,'{vm,image}','\"ci-img-fixture\"') WHERE id=$1")
            .bind(&job).execute(store.pool()).await.unwrap();
        assert_eq!(recover(&store,&runners,&job).await.unwrap(),id);
        assert_eq!(recover(&store,&runners,&job).await.unwrap(),id,"lost handoff acknowledgement is idempotent");
        assert!(store.has_host_work(&job).await.unwrap(),"handoff is not cleanup proof");
        assert_eq!(store.get_job(&job).await.unwrap().unwrap().status,"running");
        assert!(crate::vm_cleanup::recover(&store,&runners,&crate::vm::Vms::new(),&id).await.is_err());
        assert!(store.has_host_work(&job).await.unwrap(), "unreachable is not removed");
        assert_eq!(store.get_job(&job).await.unwrap().unwrap().status,"running");
        removed.store(true,Ordering::SeqCst);
        crate::vm_cleanup::recover(&store,&runners,&crate::vm::Vms::new(),&id).await.unwrap();
        assert!(!store.has_host_work(&job).await.unwrap());
        assert_eq!(store.get_job(&job).await.unwrap().unwrap().status,"pending");

        // A different first attempt lost its response and has no surviving VM.
        // Absence alone must remain insufficient; only explicit external fencing
        // tied to its durable failure may release this ownership.
        let run=crate::vm::new_id();
        store.create_run(&run,&crate::store::RunRequest::default(),&plan).await.unwrap();
        store.set_run_status(&run,crate::store::RunStatus::Running,None).await.unwrap();
        let job=format!("{run}.build");
        let runner=format!("fixture-{run}");
        store.claim_job_for_boot(&job,&runner,1,boot.boot_id()).await.unwrap();
        assert!(store.begin_job_execution(&job,1,boot.boot_id()).await.unwrap());
        store.set_job_status_for_boot(&job,crate::store::JobStatus::Running,Some(&diagnostic),1,boot.boot_id()).await.unwrap();
        let failure=sqlx::query("SELECT id,transitioned_at FROM ci_event_outbox WHERE job_id=$1 AND error=$2")
            .bind(&job).bind(&diagnostic).fetch_one(store.pool()).await.unwrap();
        let returned: chrono::DateTime<chrono::Utc> = failure.get("transitioned_at");
        let mut proof=FencedCreate {job_id:job.clone(),runner_hd_id:runner,executor_boot:boot.boot_id(),
            failure_event_id:failure.get("id"),fenced_at:chrono::Utc::now(),
            evidence:"Test operator fenced delivery and execution; no surviving child or persistent VM".into()};
        visible.store(false,Ordering::SeqCst);
        assert!(recover(&store,&runners,&job).await.is_err(), "absence alone cannot authorize retry");
        proof.fenced_at=returned;
        assert!(recover_fenced(&store,&runners,&proof).await.is_err(), "fence must follow return");
        proof.fenced_at=chrono::Utc::now()+chrono::Duration::hours(1);
        assert!(recover_fenced(&store,&runners,&proof).await.is_err(), "future fencing is not evidence");
        proof.fenced_at=chrono::Utc::now();
        proof.failure_event_id=uuid::Uuid::new_v4();
        assert!(recover_fenced(&store,&runners,&proof).await.is_err(), "failure event must exist");
        proof.failure_event_id=failure.get("id");
        proof.executor_boot=uuid::Uuid::new_v4();
        assert!(recover_fenced(&store,&runners,&proof).await.is_err(), "must match the owning boot");
        proof.executor_boot=boot.boot_id();
        visible.store(true,Ordering::SeqCst);
        assert!(recover_fenced(&store,&runners,&proof).await.is_err(), "existing VM requires cleanup");
        assert!(store.has_host_work(&job).await.unwrap());
        assert_eq!(store.get_job(&job).await.unwrap().unwrap().status,"running");
        visible.store(false,Ordering::SeqCst);
        let step=format!("{job}.checkout");
        store.create_step(&step,&job,-2,"checkout",None).await.unwrap();
        assert!(recover_fenced(&store,&runners,&proof).await.is_err(), "checkout may already have effects");
        sqlx::query("DELETE FROM ci_step WHERE id=$1").bind(&step).execute(store.pool()).await.unwrap();
        sqlx::query("UPDATE ci_job SET status='cancelled' WHERE id=$1").bind(&job).execute(store.pool()).await.unwrap();
        assert!(recover_fenced(&store,&runners,&proof).await.is_err(), "operator recovery cannot undo cancellation");
        sqlx::query("UPDATE ci_job SET status='running' WHERE id=$1").bind(&job).execute(store.pool()).await.unwrap();
        recover_fenced(&store,&runners,&proof).await.unwrap();
        recover_fenced(&store,&runners,&proof).await.unwrap();
        assert!(!store.has_host_work(&job).await.unwrap());
        assert_eq!(store.get_job(&job).await.unwrap().unwrap().status,"pending");
        let audited: serde_json::Value = sqlx::query_scalar("SELECT payload->'fencing' FROM ci_event_outbox WHERE job_id=$1 AND event_type='ci.job.creation_fenced.v1'")
            .bind(&job).fetch_one(store.pool()).await.unwrap();
        assert_eq!(audited,serde_json::to_value(&proof).unwrap());
        let retries: i32 = sqlx::query_scalar("SELECT infra_retries FROM ci_job WHERE id=$1")
            .bind(&job).fetch_one(store.pool()).await.unwrap();
        assert_eq!(retries,1,"repeating recovery must not spend another retry");
        server.abort();
    }

    #[tokio::test]
    async fn lost_create_response_recovers_only_one_matching_vm_without_reposting() {
        for case in ["valid", "missing", "duplicate", "old", "customer", "wrong-image", "wrong-driver"] {
            let count = Arc::new(AtomicUsize::new(0));
            let calls = count.clone();
            let app = Router::new().route("/sandbox-deploy", post(move || {
                let calls=calls.clone(); async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Json(serde_json::json!({"id":"sb-created"}))
                }
            })).route("/deployed-sandboxes", get(move || async move {
                let now=chrono::Utc::now();
                let vm=serde_json::json!({"id":"sb-created","name":"ci-build-0123456789ab-000000000004",
                    "status":"running","status_changed_at":now.to_rfc3339(),
                    "backend_type":if case=="wrong-driver" {"libvirt"} else {"firecracker"},
                    "image":if case=="wrong-image" {"ci-img-other"} else {"ci-img-fixture"},
                    "created_at":if case=="old" {(now-chrono::Duration::days(1)).to_rfc3339()} else {now.to_rfc3339()},
                    "account_id":if case=="customer" {Some("customer")} else {None}});
                Json(match case {"missing"=>vec![],"duplicate"=>vec![vm.clone(),vm],_=>vec![vm]})
            }));
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base=format!("http://{}",listener.local_addr().unwrap());
            let server=tokio::spawn(async move {axum::serve(listener,app).await.unwrap()});
            let spec=crate::vm::VmSpec {image:Some("ci-img-fixture".into()),..Default::default()};
            let result=crate::vm::Vms::new().create(heyo_sdk::HeyoClientOptions {
                base_url:Some(base),api_key:None,timeout:Some(Duration::from_millis(150))},
                "ci-build-0123456789ab-000000000004",&spec,Duration::from_secs(600)).await;
            assert_eq!(result.is_ok(),case=="valid","{case}");
            if let Ok(vm)=result {assert_eq!(vm.id(),"sb-created")}
            assert_eq!(count.load(Ordering::SeqCst),1,"ambiguous creation must not create another VM: {case}");
            server.abort();
        }
    }
}
