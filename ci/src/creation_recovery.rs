//! Recover only a returned, ambiguous first-attempt VM create. Never replay it.
use anyhow::{ensure, Result};
use heyo_sdk::{Sandbox, SandboxInfo};
use sqlx::Row;
use crate::{runners::Runners, store::Store};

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
        let app=Router::new().route("/deployed-sandboxes",get(move || {let vm=fixture.clone();async move {Json(vec![vm])}}))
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
