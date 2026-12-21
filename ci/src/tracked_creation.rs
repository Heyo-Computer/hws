//! Durable cold-create intent, serialized with job ownership and cancellation.
//! Recovery cancels the original operation before handing its exact ID to cleanup.
use anyhow::{Result, ensure, Context};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::time::Duration;
use crate::{dispatch::Dispatcher, plan::JobPlan, runners::Connection, store::Store, vm::{Vm, VmSpec}};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    request_digest: String,
    kind: String,
    request: Value,
}

impl Request {
    fn new(name: &str, spec: &VmSpec, ttl: Duration) -> Result<Self> {
        let mut request = json!({"name":name,"backend_type":"firecracker",
            "size_class":spec.size_class,"disk_size_gb":spec.disk_size_gb,
            "working_directory":spec.working_directory,"env_vars":spec.env_vars,
            "setup_hooks":spec.setup_hooks,"ttl_seconds":spec.ttl_seconds.unwrap_or(ttl.as_secs())});
        if let Some(image) = &spec.image { request["image"] = json!(image); }
        request.sort_all_objects();
        let request_digest = digest(&json!({"kind":"plain","request":request}))?;
        Ok(Self {request_digest,kind:"plain".into(),request})
    }
}

fn digest(body: &Value) -> Result<String> {
    let mut body = body.clone();
    body.sort_all_objects();
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(&body)?)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    operation_id: String,
    sandbox_id: String,
    request_digest: String,
    backend_request_digest: String,
    #[serde(default)]
    cancelled: bool,
}

async fn request(connection: &Connection, token: &str, id: &str, body: &Request, cancel: bool) -> Result<Receipt> {
    let base = connection.options.base_url.as_deref().context("runner URL is required")?;
    let path = format!("{}/sandbox-creations/{id}{}", base.trim_end_matches('/'), if cancel {"/cancel"} else {""});
    let client = reqwest::Client::builder().timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none()).build()?;
    // Never inherit HEYO_API_KEY, follow redirects, or fall back to an untracked POST.
    let response: std::result::Result<Receipt, reqwest::Error> = async {
        client.post(&path).bearer_auth(token).json(body).send().await?
            .error_for_status()?.json().await
    }.await;
    let receipt = match response {
        Ok(receipt) => receipt,
        // Reading the same receipt cannot create another VM. A missing receipt
        // remains pending for durable cancellation, never an untracked retry.
        Err(_) if !cancel => client.get(&path).bearer_auth(token).send().await?
            .error_for_status()?.json().await?,
        other => other?,
    };
    ensure!(receipt.operation_id == id && receipt.request_digest == body.request_digest
        && receipt.backend_request_digest == digest(&json!({"kind":body.kind,"request":body.request}))?,
        "creation receipt does not match persisted intent");
    ensure!(receipt.sandbox_id.len()==35 && receipt.sandbox_id.starts_with("sb-")
        && receipt.sandbox_id[3..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid creation sandbox identity");
    ensure!(receipt.cancelled == cancel, "unexpected creation cancellation state");
    Ok(receipt)
}

pub async fn create(d: &Dispatcher, runner: &str, plan: &JobPlan, fingerprint: &str,
    job: &str, connection: Connection) -> Result<Vm> {
    let token = d.config.heyvm.creation_token.as_deref().context("creation credential is required")?;
    let id = format!("ci-{}", uuid::Uuid::new_v4().simple());
    let body = Request::new(&id, &plan.vm, d.config.heyvm.vm_ttl)?;
    // Commit the immutable request before any daemon IO. A crash before POST is
    // recoverable too: cancellation creates a tombstone for the delayed request.
    let mut tx = d.store.pool().begin().await?;
    let j = sqlx::query("SELECT attempt,executor_boot,status FROM ci_job WHERE id=$1 FOR UPDATE")
        .bind(job).fetch_one(&mut *tx).await?;
    ensure!(j.get::<String,_>("status")=="running"
        && j.get::<Option<uuid::Uuid>,_>("executor_boot")==Some(d.executor.boot_id()), "creation owner changed");
    let attempt: i32 = j.get("attempt");
    sqlx::query("INSERT INTO ci_vm_creation(operation_id,job_id,attempt,executor_boot,runner_hd_id,request,fingerprint,workflow_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(&id).bind(job).bind(attempt).bind(d.executor.boot_id()).bind(runner)
        .bind(serde_json::to_value(&body)?).bind(fingerprint).bind(&plan.base_id).execute(&mut *tx).await?;
    tx.commit().await?;

    // Both the sender and the reconciler lock the job first. A returned error or
    // process crash releases this lock; neither a lease age nor an empty list
    // authorizes a second create. All handoff writes use this transaction.
    let mut tx = d.store.pool().begin().await?;
    let j = sqlx::query("SELECT status,attempt,executor_boot FROM ci_job WHERE id=$1 FOR UPDATE")
        .bind(job).fetch_one(&mut *tx).await?;
    let phase: String = sqlx::query_scalar("SELECT phase FROM ci_vm_creation WHERE operation_id=$1")
        .bind(&id).fetch_one(&mut *tx).await?;
    ensure!(phase=="pending" && j.get::<String,_>("status")=="running"
        && j.get::<i32,_>("attempt")==attempt
        && j.get::<Option<uuid::Uuid>,_>("executor_boot")==Some(d.executor.boot_id()), "creation already recovered or cancelled");
    let receipt = request(&connection, token, &id, &body, false).await?;
    let vm = d.vms.open(connection, receipt.sandbox_id.clone()).await?;
    sqlx::query("INSERT INTO ci_vm_pool(sandbox_id,runner_hd_id,fingerprint,workflow_id,size_class,status,claimed_by_job,last_job,leased_by,leased_until) VALUES($1,$2,$3,$4,$5,'claimed',$6,$6,$7,now()+make_interval(secs=>$8))")
        .bind(&receipt.sandbox_id).bind(runner).bind(fingerprint).bind(&plan.base_id)
        .bind(plan.vm.size_class.map(|s|s.as_str())).bind(job).bind(&d.config.instance_id)
        .bind(d.config.vm_lease.as_secs() as f64).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_job SET sandbox_id=$2,fingerprint=$3 WHERE id=$1")
        .bind(job).bind(&receipt.sandbox_id).bind(fingerprint).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_vm_creation SET phase='attached' WHERE operation_id=$1")
        .bind(&id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(vm)
}

pub async fn reconcile(d: &Dispatcher) -> Result<()> {
    let Some(token) = d.config.heyvm.creation_token.as_deref() else { return Ok(()) };
    let runners: Vec<_> = d.runners.snapshot().all_runners().map(|r|r.id.clone()).collect();
    let pending = sqlx::query("SELECT operation_id,job_id,runner_hd_id FROM ci_vm_creation WHERE phase IN ('pending','attached') AND runner_hd_id=ANY($1) AND next_attempt_at<=now() ORDER BY next_attempt_at LIMIT 1")
        .bind(runners).fetch_optional(d.store.pool()).await?;
    let Some(row) = pending else { return Ok(()) };
    let id: String = row.get("operation_id");
    let job: String = row.get("job_id");
    let runner: String = row.get("runner_hd_id");
    let result = tokio::time::timeout(Duration::from_secs(60), recover(&d.store, &d.runners, token,
        &id, &job, d.config.heyvm.infra_retries)).await;
    let error = match result { Ok(Ok(())) => return Ok(()), Ok(Err(e)) => format!("{e:#}"), Err(_) => "creation recovery timed out".into() };
    d.runners.evict(&runner).await;
    sqlx::query("UPDATE ci_vm_creation SET last_error=$2,next_attempt_at=now()+interval '30 seconds' WHERE operation_id=$1 AND phase IN ('pending','attached')")
        .bind(id).bind(&error).execute(d.store.pool()).await?;
    anyhow::bail!("{error}")
}

async fn recover(store: &Store, runners: &crate::runners::Runners, token: &str,
    id: &str, job: &str, max: u32) -> Result<()> {
    let mut tx = store.pool().begin().await?;
    let Some(j) = sqlx::query("SELECT run_id,job_key,attempt,executor_boot,status,infra_retries,sandbox_id FROM ci_job WHERE id=$1 FOR UPDATE SKIP LOCKED")
        .bind(job).fetch_optional(&mut *tx).await? else { return Ok(()) };
    let c = sqlx::query("SELECT * FROM ci_vm_creation WHERE operation_id=$1 AND job_id=$2 AND phase IN ('pending','attached')")
        .bind(id).bind(job).fetch_optional(&mut *tx).await?;
    let Some(c) = c else { return Ok(()) };
    let attempt: i32 = c.get("attempt");
    let runner: String = c.get("runner_hd_id");
    let boot: uuid::Uuid = c.get("executor_boot");
    ensure!(j.get::<i32,_>("attempt")==attempt && j.get::<Option<uuid::Uuid>,_>("executor_boot")==Some(boot), "creation ownership changed");
    let safe: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ci_host_work WHERE job_id=$1 AND attempt=$2 AND executor_boot=$3 AND runner_hd_id=$4 AND phase='execution') AND NOT EXISTS(SELECT 1 FROM ci_step WHERE job_id=$1 AND idx>=-2) AND NOT EXISTS(SELECT 1 FROM ci_service_deployment WHERE job_id=$1) AND NOT EXISTS(SELECT 1 FROM ci_vm_cleanup WHERE job_id=$1)")
        .bind(job).bind(attempt).bind(boot).bind(&runner).fetch_one(&mut *tx).await?;
    ensure!(safe, "creation has already handed off ownership or executed work");
    let attached = c.get::<String,_>("phase")=="attached";
    let claims = sqlx::query("SELECT sandbox_id,runner_hd_id,status FROM ci_vm_pool WHERE claimed_by_job=$1 FOR UPDATE")
        .bind(job).fetch_all(&mut *tx).await?;
    let saved_id: Option<String> = j.get("sandbox_id");
    ensure!(if attached { claims.len()==1 && saved_id.as_deref()==Some(claims[0].get::<String,_>("sandbox_id").as_str())
        && claims[0].get::<String,_>("runner_hd_id")==runner && claims[0].get::<String,_>("status")=="claimed" }
        else {claims.is_empty() && saved_id.is_none()}, "creation pool ownership changed");
    let body: Request = serde_json::from_value(c.get("request"))?;
    runners.evict(&runner).await;
    let connection = runners.options_for(&runner).await?;
    // A status receipt alone does not prove execution ended. Cancellation takes
    // the daemon's cross-process execution lock and permanently rejects late POSTs.
    let receipt = request(&connection, token, id, &body, true).await?;
    let requeue = j.get::<String,_>("status")=="running" && i64::from(j.get::<i32,_>("infra_retries")) < i64::from(max);
    if attached {
        ensure!(saved_id.as_deref()==Some(receipt.sandbox_id.as_str()),"cancellation returned another VM");
        sqlx::query("UPDATE ci_vm_pool SET leased_until='infinity'::timestamptz WHERE sandbox_id=$1")
            .bind(&receipt.sandbox_id).execute(&mut *tx).await?;
    } else {
    sqlx::query("INSERT INTO ci_vm_pool(sandbox_id,runner_hd_id,fingerprint,workflow_id,status,claimed_by_job,last_job,leased_by,leased_until) VALUES($1,$2,$3,$4,'claimed',$5,$5,$6,'infinity'::timestamptz)")
        .bind(&receipt.sandbox_id).bind(&runner).bind(c.get::<String,_>("fingerprint"))
        .bind(c.get::<String,_>("workflow_id")).bind(job).bind(boot.to_string()).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO ci_vm_cleanup(sandbox_id,job_id,runner_hd_id,attempt,destroy,requeue,requeue_reason) VALUES($1,$2,$3,$4,true,$5,'infrastructure')")
        .bind(&receipt.sandbox_id).bind(job).bind(&runner).bind(attempt).bind(requeue).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_job SET sandbox_id=$2,infra_retries=infra_retries+CASE WHEN $3 THEN 1 ELSE 0 END,error=CASE WHEN status='running' AND NOT $3 THEN 'Tracked VM creation failed; infrastructure retry budget exhausted' ELSE error END,status=CASE WHEN status='running' AND NOT $3 THEN 'failure' ELSE status END,finished_at=CASE WHEN status='running' AND NOT $3 THEN now() ELSE finished_at END WHERE id=$1")
        .bind(job).bind(&receipt.sandbox_id).bind(requeue).execute(&mut *tx).await?;
    sqlx::query("UPDATE ci_vm_creation SET phase='cleanup',last_error=NULL WHERE operation_id=$1")
        .bind(id).execute(&mut *tx).await?;
    Store::add_event(&mut tx, &j.get::<String,_>("run_id"), Some(job), Some(&j.get::<String,_>("job_key")),
        None, "ci.job.creation_recovered.v1", "cleanup_pending", Some("Tracked creation cancelled; exact VM cleanup must finish before retry")).await?;
    tx.commit().await?;
    Ok(())
}

/// Even an acknowledged create may still be queued when boot fails. Fence it
/// before cleanup accepts NotFound, or a delayed worker could create an orphan.
pub async fn fence_cleanup(store: &Store, runners: &crate::runners::Runners,
    job: &str, sandbox: &str) -> Result<()> {
    // The operator cleanup command also runs before a controller upgrade has
    // applied migrations. Such a schema cannot have admitted tracked creates.
    let tracked_schema: bool = sqlx::query_scalar("SELECT to_regclass('ci_vm_creation') IS NOT NULL")
        .fetch_one(store.pool()).await?;
    if !tracked_schema { return Ok(()) }
    let row = sqlx::query("SELECT c.operation_id,c.request,c.runner_hd_id FROM ci_vm_creation c JOIN ci_job j ON j.id=c.job_id AND j.attempt=c.attempt WHERE c.job_id=$1 AND c.phase IN ('attached','executing','cleanup')")
        .bind(job).fetch_optional(store.pool()).await?;
    let Some(row) = row else {return Ok(())};
    let token = runners.creation_token().context("tracked VM cleanup requires its creation credential")?;
    let connection = runners.options_for(&row.get::<String,_>("runner_hd_id")).await?;
    let receipt = request(&connection, token, &row.get::<String,_>("operation_id"),
        &serde_json::from_value(row.get("request"))?, true).await?;
    ensure!(receipt.sandbox_id==sandbox, "cancellation returned another VM; retaining cleanup claim");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, Json, extract::{Path, State}, http::{HeaderMap, StatusCode}, response::IntoResponse, routing::{get, post}};
    use std::{collections::HashMap, sync::{Arc, atomic::{AtomicUsize, AtomicBool, Ordering}}};
    use tokio::sync::{Mutex, Notify};

    #[derive(Default)]
    struct Daemon {
        receipts: Mutex<HashMap<String, Value>>,
        mode: AtomicUsize,
        deny_cancel: AtomicBool,
        bad_receipt: AtomicBool,
        admitted: Notify,
        delayed: Notify,
        late_finished: Notify,
        live: AtomicUsize,
    }

    async fn operation(State(state): State<Arc<Daemon>>, Path(id): Path<String>, headers: HeaderMap,
        Json(body): Json<Value>) -> axum::response::Response {
        assert_eq!(headers["authorization"], "Bearer fixture-internal");
        assert_eq!(body["kind"], "plain");
        assert_eq!(body["request"]["backend_type"], "firecracker");
        assert_eq!(body["request"]["disk_size_gb"], 17);
        assert_eq!(body["request"]["ttl_seconds"], 321);
        let mode = state.mode.load(Ordering::SeqCst);
        let reply = {
            let mut receipts = state.receipts.lock().await;
            receipts.entry(id.clone()).or_insert_with(|| {
                json!({"operationId":id,"sandboxId":format!("sb-{}",uuid::Uuid::new_v4().simple()),
                    "requestDigest":body["requestDigest"],"backendRequestDigest":body["requestDigest"],"cancelled":false})
            }).clone()
        };
        state.admitted.notify_one();
        if mode==2 {
            let worker=state.clone();
            tokio::spawn(async move {
                worker.delayed.notified().await;
                let cancelled = worker.receipts.lock().await[&id]["cancelled"]==true;
                if !cancelled {worker.live.fetch_add(1,Ordering::SeqCst);}
                worker.late_finished.notify_one();
            });
            std::future::pending::<()>().await;
        }
        if mode==1 {return StatusCode::BAD_GATEWAY.into_response();}
        if mode==3 {
            return axum::response::Response::new(axum::body::Body::from_stream(
                futures::stream::once(async {Err::<axum::body::Bytes,_>(std::io::Error::other("lost create response"))})));
        }
        Json(reply).into_response()
    }

    async fn cancel(State(state): State<Arc<Daemon>>, Path(id): Path<String>, headers: HeaderMap,
        Json(body): Json<Value>) -> axum::response::Response {
        assert_eq!(headers["authorization"], "Bearer fixture-internal");
        if state.deny_cancel.load(Ordering::SeqCst) {return StatusCode::SERVICE_UNAVAILABLE.into_response();}
        let mut receipts = state.receipts.lock().await;
        let reply = receipts.entry(id.clone()).or_insert_with(||json!({"operationId":id,
            "sandboxId":format!("sb-{}",uuid::Uuid::new_v4().simple()),
            "requestDigest":body["requestDigest"],"backendRequestDigest":body["requestDigest"]}));
        reply["cancelled"]=json!(true);
        let mut reply = reply.clone();
        if state.bad_receipt.load(Ordering::SeqCst) {reply["backendRequestDigest"]=json!("0".repeat(64));}
        Json(reply).into_response()
    }

    #[tokio::test]
    #[ignore = "requires disposable CI_TEST_DATABASE_URL and CI_TEST_NATS_URL; run alone"]
    async fn failures_recover_after_restart_without_duplicate_vms_or_replaying_cancelled_jobs() {
        let state = Arc::new(Daemon::default());
        let app = Router::new().route("/sandbox-creations/{id}",post(operation).get(
            |State(state): State<Arc<Daemon>>,Path(id):Path<String>| async move {
                if state.mode.load(Ordering::SeqCst)==1 {return StatusCode::SERVICE_UNAVAILABLE.into_response();}
                Json(state.receipts.lock().await[&id].clone()).into_response()
            }))
            .route("/sandbox-creations/{id}/cancel",post(cancel))
            .route("/deployed-sandboxes/{id}",get(||async {StatusCode::NOT_FOUND}))
            .with_state(state.clone());
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base=format!("http://{}",listener.local_addr().unwrap());
        let server=tokio::spawn(async move {axum::serve(listener,app).await.unwrap()});
        unsafe {
            std::env::set_var("CI_TEST_DAEMON",&base);
            std::env::set_var("CI_HEYVM_CREATION_TOKEN","fixture-internal");
        }
        let root=tempfile::tempdir().unwrap();
        let wf=crate::workflow::Workflow::parse("tracked.yml","jobs:\n  build:\n    vm: {driver: firecracker, image: ci-img-fixture, disk_size_gb: 17, ttl_seconds: 321}\n    steps: [{run: 'true'}]\n").unwrap();
        let plan=crate::plan::Plan::build(&wf).unwrap();
        // Returned failure, lost controller with a delayed request, cancellation,
        // exhausted retry budget, and successful handoff all use the real store.
        for (mode, cancel_job, max) in [(1,false,2),(2,false,2),(1,true,2),(1,false,0),(0,false,2),(3,false,2),(4,false,2),(5,false,2)] {
            state.mode.store(mode,Ordering::SeqCst);
            let d=crate::dispatch::tests::test_dispatcher(root.path()).await;
            d.store.migrate().await.unwrap(); // migration is restart-safe
            let run=crate::vm::new_id();
            d.store.create_run(&run,&crate::store::RunRequest::default(),&plan).await.unwrap();
            d.store.set_run_status(&run,crate::store::RunStatus::Running,None).await.unwrap();
            let job=format!("{run}.build");
            d.store.claim_job_for_boot(&job,"hd-local",1,d.executor.boot_id()).await.unwrap();
            assert!(d.store.begin_job_execution(&job,1,d.executor.boot_id()).await.unwrap());
            let connection=d.runners.options_for("hd-local").await.unwrap();
            let task={let d=d.clone();let job=job.clone();let p=plan.jobs[0].clone();
                tokio::spawn(async move {
                    if mode==5 {
                        // Durable intent survived but the process died before
                        // sending anything. No daemon receipt or VM exists yet.
                        let id=format!("ci-{}",uuid::Uuid::new_v4().simple());
                        let body=Request::new(&id,&p.vm,d.config.heyvm.vm_ttl).unwrap();
                        sqlx::query("INSERT INTO ci_vm_creation(operation_id,job_id,attempt,executor_boot,runner_hd_id,request,fingerprint,workflow_id) VALUES($1,$2,1,$3,'hd-local',$4,'fingerprint','build')")
                            .bind(id).bind(&job).bind(d.executor.boot_id()).bind(serde_json::to_value(body).unwrap())
                            .execute(d.store.pool()).await.unwrap();
                        anyhow::bail!("simulated controller exit before POST");
                    }
                    create(&d,"hd-local",&p,"fingerprint",&job,connection).await
                })};
            if mode!=5 {tokio::time::timeout(Duration::from_secs(10),state.admitted.notified()).await.unwrap();}
            if mode==2 {
                // An in-flight sender holds the job lock. Reconciliation cannot
                // cancel its healthy create or race it into a second owner.
                reconcile(&d).await.unwrap();
                assert!(d.store.get_job(&job).await.unwrap().unwrap().sandbox_id.is_none());
                task.abort();
                assert!(matches!(task.await, Err(error) if error.is_cancelled()));
            } else {
                let result=task.await.unwrap();
                if mode==0 || mode==3 {
                    let vm=result.unwrap();
                    assert!(d.store.start_job_for_boot(&job,"hd-local",vm.id(),"fingerprint",1,d.executor.boot_id()).await.unwrap());
                    reconcile(&d).await.unwrap();
                    assert!(!state.receipts.lock().await.values().any(|r| r["sandboxId"]==vm.id() && r["cancelled"]==true),
                        "recovery must not touch an executing job");
                    crate::vm_cleanup::handoff(&d,&job,"hd-local",1,vm.id(),crate::store::JobStatus::Success,None).await.unwrap();
                    crate::vm_cleanup::recover(&d.store,&d.runners,&d.vms,vm.id()).await.unwrap();
                    assert_eq!(d.store.get_job(&job).await.unwrap().unwrap().status,"success");
                    // Operator cleanup can precede migration 065. Use a separate
                    // connection with no application tables, leaving the fixture intact.
                    let legacy = Store::connect_with_pool(&std::env::var("CI_TEST_DATABASE_URL").unwrap(),
                        root.path().to_path_buf(), Duration::from_secs(5), 1).await.unwrap();
                    sqlx::query("SET search_path TO pg_catalog").execute(legacy.pool()).await.unwrap();
                    fence_cleanup(&legacy,&d.runners,&job,vm.id()).await.unwrap();
                    legacy.pool().close().await;
                    d.bus.js_delete_streams().await.unwrap();
                    sqlx::query("DELETE FROM ci_run WHERE id=$1").bind(&run).execute(d.store.pool()).await.unwrap();
                    continue;
                }
                if mode==4 {assert!(result.is_ok());} else {assert!(result.is_err());}
            }
            if cancel_job {
                d.store.set_job_status_for_boot(&job,crate::store::JobStatus::Cancelled,None,1,d.executor.boot_id()).await.unwrap();
            }
            let id:String=sqlx::query_scalar("SELECT operation_id FROM ci_vm_creation WHERE job_id=$1")
                .bind(&job).fetch_one(d.store.pool()).await.unwrap();
            d.bus.js_delete_streams().await.unwrap();
            let original_executor = (mode == 4).then(|| d.clone());
            drop(d);
            let d=crate::dispatch::tests::test_dispatcher(root.path()).await;
            state.deny_cancel.store(true,Ordering::SeqCst);
            assert!(recover(&d.store,&d.runners,"fixture-internal",&id,&job,max).await.is_err());
            assert!(d.store.has_host_work(&job).await.unwrap());
            assert_eq!(d.store.get_job(&job).await.unwrap().unwrap().sandbox_id.is_some(),mode==4);
            state.deny_cancel.store(false,Ordering::SeqCst);
            let step=format!("{job}.checkout");
            d.store.create_step(&step,&job,-2,"checkout",None).await.unwrap();
            assert!(recover(&d.store,&d.runners,"fixture-internal",&id,&job,max).await.is_err(),
                "checkout may already have effects; never replay it");
            sqlx::query("DELETE FROM ci_step WHERE id=$1").bind(&step).execute(d.store.pool()).await.unwrap();
            state.bad_receipt.store(true,Ordering::SeqCst);
            assert!(recover(&d.store,&d.runners,"fixture-internal",&id,&job,max).await.is_err());
            state.bad_receipt.store(false,Ordering::SeqCst);
            if max==2 {reconcile(&d).await.unwrap();}
            else {recover(&d.store,&d.runners,"fixture-internal",&id,&job,max).await.unwrap();}
            recover(&d.store,&d.runners,"fixture-internal",&id,&job,max).await.unwrap();
            let sandbox=d.store.get_job(&job).await.unwrap().unwrap().sandbox_id.unwrap();
            assert!(d.store.has_host_work(&job).await.unwrap(),"handoff is not deletion proof");
            let original_boot=d.store.get_job(&job).await.unwrap().unwrap().executor_boot.unwrap();
            assert!(!d.store.start_job_for_boot(&job,"hd-local",&sandbox,"fingerprint",1,original_boot).await.unwrap(),
                "a delayed acquisition owner must not execute after recovery");
            if let Some(original) = original_executor {
                assert!(crate::vm_cleanup::handoff(&original,&job,"another-runner",1,&sandbox,
                    crate::store::JobStatus::Cancelled,None).await.is_err());
                for _ in 0..2 {
                    crate::vm_cleanup::handoff(&original,&job,"hd-local",1,&sandbox,
                        crate::store::JobStatus::Cancelled,None).await.unwrap();
                }
                assert_eq!(d.store.get_job(&job).await.unwrap().unwrap().status,"running",
                    "the losing sender must preserve recovery's retry decision");
            }
            if mode==2 {
                state.delayed.notify_one();
                tokio::time::timeout(Duration::from_secs(5),state.late_finished.notified()).await.unwrap();
                assert_eq!(state.live.load(Ordering::SeqCst),0,"delayed request must not create after cancellation");
            }
            crate::vm_cleanup::recover(&d.store,&d.runners,&d.vms,&sandbox).await.unwrap();
            let row=d.store.get_job(&job).await.unwrap().unwrap();
            assert_eq!(row.status,if cancel_job {"cancelled"} else if max==0 {"failure"} else {"pending"});
            assert!(!d.store.has_host_work(&job).await.unwrap());
            d.bus.js_delete_streams().await.unwrap();
            sqlx::query("DELETE FROM ci_run WHERE id=$1").bind(&run).execute(d.store.pool()).await.unwrap();
        }
        server.abort();
        unsafe {std::env::remove_var("CI_HEYVM_CREATION_TOKEN");std::env::remove_var("CI_TEST_DAEMON");}
    }
}
