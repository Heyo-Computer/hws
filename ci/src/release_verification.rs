//! Bounded, operator-declared post-deployment probes. No submitted shell code.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    #[serde(default)]
    pub probes: Vec<Probe>,
    pub runtime: Option<Runtime>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub url: String,
    pub region: String,
    pub image: String,
    /// Optional owned daemon; shared-pool placement must be explicitly selected.
    pub daemon_id: Option<String>,
    #[serde(default)]
    pub shared_pool: bool,
    pub owner_secret: String,
    pub other_account_secret: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub name: String,
    pub url: String,
    /// A secret name, never a credential or an expression.
    pub token_secret: Option<String>,
    /// Auth's API-key exchange, when the endpoint requires an access JWT.
    pub token_exchange_url: Option<String>,
    pub revision_header: Option<String>,
    pub status: u16,
    /// Exact JSON-pointer assertions; response bodies are not retained.
    #[serde(default)]
    pub json: BTreeMap<String, Value>,
}

impl Suite {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (!self.probes.is_empty() || self.runtime.is_some()) && self.probes.len() <= 32,
            "verification needs probes or a runtime lifecycle check"
        );
        ensure!(
            self.probes.iter().any(|p| p.revision_header.is_some()
                && (200..300).contains(&p.status)),
            "verification requires a successful response identifying the deployed revision"
        );
        let mut names = std::collections::BTreeSet::new();
        for probe in &self.probes {
            ensure!(
                !probe.name.is_empty() && names.insert(&probe.name),
                "verification probe names must be unique and nonempty"
            );
            let url = reqwest::Url::parse(&probe.url)?;
            ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
                    && url.query().is_none()
                    && !probe.url.contains("${{"),
                "verification requires a literal HTTPS URL without credentials or query parameters"
            );
            ensure!(
                (200..300).contains(&probe.status) || matches!(probe.status, 401 | 403 | 404),
                "invalid verification status"
            );
            if let Some(header) = &probe.revision_header {
                reqwest::header::HeaderName::from_bytes(header.as_bytes())?;
            }
            if let Some(exchange) = &probe.token_exchange_url {
                let exchange = reqwest::Url::parse(exchange)?;
                ensure!(probe.token_secret.is_some() && exchange.scheme() == "https"
                    && exchange.origin() == url.origin()
                    && exchange.username().is_empty() && exchange.password().is_none()
                    && exchange.query().is_none() && exchange.fragment().is_none(),
                    "token exchange requires a secret and same-origin HTTPS URL");
            }
            ensure!(
                probe
                    .json
                    .keys()
                    .all(|key| key.is_empty() || key.starts_with('/')),
                "verification assertions require JSON pointers"
            );
        }
        if let Some(runtime) = &self.runtime {
            let url = reqwest::Url::parse(&runtime.url)?;
            ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "runtime verification needs an HTTPS base URL without credentials, query or fragment"
            );
            ensure!(
                !runtime.region.is_empty()
                    && !runtime.image.is_empty()
                    && (runtime.shared_pool && runtime.daemon_id.is_none()
                        || !runtime.shared_pool && runtime.daemon_id.as_ref().is_some_and(|id| !id.is_empty())),
                "runtime verification requires an image and either an owned daemon or explicit shared-pool placement"
            );
            ensure!(
                runtime.owner_secret != runtime.other_account_secret,
                "runtime verification requires two account credentials"
            );
        }
        for name in self.secret_names() {
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
                "invalid verification secret name"
            );
        }
        ensure!(
            self.runtime.is_some()
                || self.probes.iter().any(|p| p.revision_header.is_none()
                    && !p.json.is_empty()
                    && (200..300).contains(&p.status)),
            "verification requires a functional response assertion, not only health or denial checks"
        );
        Ok(())
    }

    pub fn secret_names(&self) -> impl Iterator<Item = &String> {
        self.probes
            .iter()
            .filter_map(|p| p.token_secret.as_ref())
            .chain(
                self.runtime
                    .iter()
                    .flat_map(|r| [&r.owner_secret, &r.other_account_secret]),
            )
    }
}

pub async fn probe(
    client: &reqwest::Client,
    probe: &Probe,
    revision: &str,
    token: Option<&str>,
) -> Result<Value> {
    let started = std::time::Instant::now();
    let exchanged;
    let token = if let Some(url) = &probe.token_exchange_url {
        let response = client.post(url)
            .json(&json!({"apiKey":token.ok_or_else(|| anyhow::anyhow!("missing exchange credential"))?}))
            .timeout(Duration::from_secs(10)).send().await
            .map_err(|_| anyhow::anyhow!("probe {} token exchange transport failure", probe.name))?;
        ensure!(response.status().is_success(), "probe {} token exchange rejected", probe.name);
        let body: Value = response.json().await
            .map_err(|_| anyhow::anyhow!("probe {} invalid token exchange response", probe.name))?;
        exchanged = body.pointer("/data/tokens/accessToken").and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| anyhow::anyhow!("probe {} token exchange returned no token", probe.name))?.to_owned();
        Some(exchanged.as_str())
    } else { token };
    let mut request = client.get(&probe.url).timeout(Duration::from_secs(15));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    // Do not include reqwest errors/response bodies: URLs and bodies may carry
    // private service data. Names identify the failed assertion in CI history.
    let mut response = request
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("probe {} transport failure", probe.name))?;
    ensure!(
        response.status().as_u16() == probe.status,
        "probe {} returned HTTP {}, expected {}",
        probe.name,
        response.status().as_u16(),
        probe.status
    );
    if let Some(header) = &probe.revision_header {
        ensure!(
            response.headers().get(header).and_then(|h| h.to_str().ok()) == Some(revision),
            "probe {} revision mismatch",
            probe.name
        );
    }
    if !probe.json.is_empty() {
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("probe {} body read failed", probe.name))?
        {
            ensure!(
                bytes.len() + chunk.len() <= 1024 * 1024,
                "probe {} response too large",
                probe.name
            );
            bytes.extend_from_slice(&chunk);
        }
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("probe {} did not return JSON", probe.name))?;
        for (pointer, expected) in &probe.json {
            ensure!(
                body.pointer(pointer) == Some(expected),
                "probe {} JSON assertion failed at {}",
                probe.name,
                pointer
            );
        }
    }
    Ok(json!({"name":probe.name,"status":probe.status,"elapsed_ms":started.elapsed().as_millis()}))
}

/// Run operator probes on CI itself, without a build VM or checkout.
pub async fn run_job(
    d: &crate::dispatch::Dispatcher,
    msg: &crate::bus::JobMessage,
    plan: &crate::plan::JobPlan,
) -> Result<bool> {
    use crate::store::{JobStatus, StepStatus, Store};
    let boot = d.executor.boot_id();
    let mut tx = d.store.pool().begin().await?;
    let admitted: Option<bool> = sqlx::query_scalar(
        "SELECT NOT draining AND NOT retired FROM ci_executor_boot WHERE boot_id=$1 FOR UPDATE",
    ).bind(boot).fetch_optional(&mut *tx).await?;
    if admitted != Some(true) { return Ok(false); }
    let attempt: Option<i32> = sqlx::query_scalar(
        "UPDATE ci_job SET status='running',executor_boot=$2,attempt=attempt+1,
         started_at=COALESCE(started_at,now()) WHERE id=$1 AND status='pending' RETURNING attempt",
    ).bind(&msg.job_id).bind(boot).fetch_optional(&mut *tx).await?;
    let Some(attempt) = attempt else { return Ok(false); };
    Store::add_event(&mut tx, &msg.run_id, Some(&msg.job_id), Some(&msg.job_key), None,
        "ci.job.status.v1", "running", None).await?;
    tx.commit().await?;
    let sid = crate::store::step_id(&msg.job_id, 0);
    d.store.create_step(&sid, &msg.job_id, 0, "Deployment sanity check", Some("ci/verify-deployment")).await?;
    d.store.start_step(&sid, &sid).await?;
    let prepared = tokio::time::timeout(Duration::from_secs(30), async {
        ensure!(plan.release_policy.is_some(), "verification requires frozen operator policy");
        crate::submission::authorize_publication(&d.store, &msg.run_id).await.map_err(anyhow::Error::msg)?;
        let suite: Suite = serde_json::from_str(plan.steps[0].with.get("suite")
            .ok_or_else(|| anyhow::anyhow!("missing verification suite"))?)?;
        let run = d.store.get_run(&msg.run_id).await?
            .ok_or_else(|| anyhow::anyhow!("verification run is missing"))?;
        let mut resolved = if suite.secret_names().any(|name| name != "CI_APPLICATION_LIFECYCLE_TOKEN") {
            d.secrets.resolve_run(&d.store, &run,
                plan.env.get("CI_ENVIRONMENT").map(String::as_str).unwrap_or("default")).await?
        } else {
            crate::secrets::Resolved::default()
        };
        // CI's own lifecycle check uses its existing managed credential. Do not
        // copy that control credential into repository build-secret scopes.
        if suite.secret_names().any(|name| name == "CI_APPLICATION_LIFECYCLE_TOKEN") {
            let token = d.config.application_lifecycle_token.as_ref()
                .ok_or_else(|| anyhow::anyhow!("CI lifecycle credential is not configured"))?;
            resolved.secrets.insert("CI_APPLICATION_LIFECYCLE_TOKEN".into(), token.clone());
        }
        Ok::<_, anyhow::Error>((suite, resolved))
    }).await.unwrap_or_else(|_| Err(anyhow::anyhow!("deployment sanity check preparation exceeded 30 seconds")));
    // Do not cancel the lifecycle's cleanup when its command times out.
    let result = match prepared {
        Ok((suite, resolved)) => execute(d, msg, &sid, &suite, &resolved.secrets).await
            .map_err(|e| anyhow::anyhow!(resolved.masker().mask(&e.to_string()))),
        Err(error) => Err(error),
    };
    let (status, step_status, error, note) = match result {
        Ok(note) => (JobStatus::Success, StepStatus::Success, None, note),
        Err(error) => (JobStatus::Failure, StepStatus::Failure, Some(error.to_string()), format!("{error}\n")),
    };
    let log = d.store.log_path(&msg.run_id, &msg.job_key, 0, &sid);
    d.store.append_log(&sid, &log, &note).await?;
    d.store.finish_step(&sid, step_status, None, error.as_deref()).await?;
    d.store.set_job_status_for_boot(&msg.job_id, status, error.as_deref(), attempt, boot).await?;
    Ok(true)
}

pub async fn execute(
    d: &crate::dispatch::Dispatcher,
    msg: &crate::bus::JobMessage,
    sid: &str,
    suite: &Suite,
    secrets: &BTreeMap<String, String>,
) -> Result<String> {
    suite.validate()?;
    let bundle = crate::release_environment::bundle_for_run(&d.store, &msg.run_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("verification requires a retained promotion bundle"))?;
    let revision = bundle["manifest"]["revision"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing release revision"))?;
    // Resolve every credential before any probe, and never persist the values.
    for name in suite.secret_names() {
        ensure!(
            secrets
                .get(name)
                .is_some_and(|s| !s.is_empty() && !s.contains("${{")),
            "verification credential {name} is unavailable"
        );
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut results = tokio::time::timeout(Duration::from_secs(30), async {
        let mut results = Vec::new();
        for p in &suite.probes {
            results.push(
                probe(
                    &client,
                    p,
                    revision,
                    p.token_secret
                        .as_ref()
                        .and_then(|s| secrets.get(s))
                        .map(String::as_str),
                )
                .await?,
            );
        }
        Ok::<_, anyhow::Error>(results)
    }).await.map_err(|_| anyhow::anyhow!("deployment sanity checks exceeded 30 seconds"))??;
    if let Some(runtime) = &suite.runtime {
        results.push(
            runtime_probe(
                &client,
                runtime,
                sid,
                &secrets[&runtime.owner_secret],
                &secrets[&runtime.other_account_secret],
            )
            .await?,
        );
    }
    let suite = serde_json::to_value(suite)?;
    sqlx::query(
        "INSERT INTO ci_release_verification(step_id,run_id,revision,suite,results)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT(step_id) DO UPDATE SET
        revision=EXCLUDED.revision,suite=EXCLUDED.suite,results=EXCLUDED.results,verified_at=now()",
    )
    .bind(sid)
    .bind(&msg.run_id)
    .bind(revision)
    .bind(suite)
    .bind(json!(results))
    .execute(d.store.pool())
    .await?;
    Ok(format!(
        "[ci] post-deployment verification passed for {revision}: {} probes\n",
        results.len()
    ))
}

async fn runtime_probe(
    client: &reqwest::Client,
    config: &Runtime,
    attempt: &str,
    owner: &str,
    other: &str,
) -> Result<Value> {
    ensure!(owner != other, "runtime probe credentials must differ");
    let base = config.url.trim_end_matches('/');
    // A 401 must not masquerade as an ownership check: first establish that
    // both probe accounts have working credentials on this Cloud endpoint.
    for token in [owner, other] {
        let response = client
            .get(format!("{base}/deployed-sandboxes"))
            .bearer_auth(token)
            .timeout(Duration::from_secs(5))
            .send()
            .await?;
        ensure!(
            response.status() == 200,
            "runtime probe account authentication failed"
        );
    }
    let request = json!({"name":format!("ci-verification-{attempt}"), "region":config.region,
        "image":config.image,"driver":"firecracker","daemonId":config.daemon_id,
        "size_class":"micro","disk_size_gb":2,"ttl_seconds":600});
    let response = client
        .post(format!("{base}/sandbox-deploy"))
        .bearer_auth(owner)
        .header("Idempotency-Key", format!("ci-verify-{attempt}"))
        .json(&request)
        .timeout(Duration::from_secs(30))
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "runtime probe creation rejected: {}",
        response.status()
    );
    let body: Value = response.json().await?;
    let id = body["id"].as_str().filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        .ok_or_else(|| anyhow::anyhow!("runtime probe creation returned no valid identity; inspect idempotency key ci-verify-{attempt}"))?;
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        let status_url = format!("{base}/sandbox/{id}/status");
        let wait = |expected: &'static str| {
            let url = status_url.clone();
            async move {
                loop {
                    let response = client
                        .get(&url)
                        .bearer_auth(owner)
                        .timeout(Duration::from_secs(15))
                        .send()
                        .await?;
                    if matches!(response.status().as_u16(), 409 | 503) {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                    ensure!(response.status().is_success(), "runtime status failed");
                    let body: Value = response.json().await?;
                    if body["status"] == expected {
                        return Ok::<(), anyhow::Error>(());
                    }
                    ensure!(body["status"] != "failed", "runtime entered failed state");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        };
        wait("running").await?;
        let marker = format!("ci-{}", uuid::Uuid::new_v4().simple());
        let exec = |command: String| async move {
            let response = client
                .post(format!("{base}/sandbox/{id}/exec"))
                .bearer_auth(owner)
                .json(&json!({"command":"sh", "args":["-c", command]}))
                .timeout(Duration::from_secs(20))
                .send()
                .await?;
            ensure!(response.status().is_success(), "runtime exec failed");
            let body: Value = response.json().await?;
            ensure!(body["exit_code"] == 0, "runtime exec exited nonzero");
            Ok::<Value, anyhow::Error>(body)
        };
        // Exercise a real guest command and filesystem, without a stop/start
        // or persistent-disk acceptance cycle in the deployment sanity check.
        let body = exec(format!(
            "printf '%s' '{marker}' > /tmp/ci-verification && cat /tmp/ci-verification"
        ))
        .await?;
        ensure!(body["stdout"] == marker, "runtime exec output mismatch");
        let denied = client
            .post(format!("{base}/sandbox/{id}/exec"))
            .bearer_auth(other)
            .json(&json!({"command":"printf forbidden"}))
            .timeout(Duration::from_secs(15))
            .send()
            .await?;
        ensure!(
            matches!(denied.status().as_u16(), 403 | 404),
            "runtime ownership isolation failed"
        );
        Ok::<(), anyhow::Error>(())
    })
    .await;
    // Cleanup is outside the probe deadline and executes even on an assertion
    // failure. After a process crash, inspect the fixture/idempotency key; its
    // requested TTL is a fallback, not a confirmed cleanup receipt.
    let deleted = client
        .delete(format!("{base}/deployed-sandboxes/{id}"))
        .bearer_auth(owner)
        .timeout(Duration::from_secs(15))
        .send()
        .await?;
    ensure!(
        deleted.status() == 200 && deleted.json::<Value>().await?["status"] == "deleted",
        "runtime probe cleanup failed for {id}"
    );
    let remaining: Value = client.get(format!("{base}/deployed-sandboxes"))
        .bearer_auth(owner).timeout(Duration::from_secs(15)).send().await?
        .error_for_status()?.json().await?;
    let remaining = remaining.as_array()
        .ok_or_else(|| anyhow::anyhow!("runtime cleanup returned an invalid sandbox list"))?;
    ensure!(!remaining.iter().any(|vm| vm["id"] == id),
        "runtime probe {id} still exists after deletion");
    result.map_err(|_| anyhow::anyhow!("runtime verification timed out for {id}"))??;
    Ok(
        json!({"name":"runtime-lifecycle","sandbox_id":id,"exec":true,"ownership":true,"cleanup":true}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_supports_prefixed_https_api_bases() {
        for (url, valid) in [
            ("https://cloud.example", true),
            ("https://stage.example/cloud", true),
            ("https://stage.example/cloud/", true),
            ("http://stage.example/cloud", false),
            ("https://user:password@stage.example/cloud", false),
            ("https://stage.example/cloud?token=value", false),
            ("https://stage.example/cloud#fragment", false),
        ] {
            let suite: Suite = serde_json::from_value(json!({"probes": [{
                "name":"revision", "url":"https://service.example/health", "status":200,
                "revision_header":"x-heyo-revision"
            }], "runtime": {
                "url":url, "region":"test", "image":"test-image",
                "daemon_id":"test-daemon", "owner_secret":"OWNER",
                "other_account_secret":"OTHER"
            }}))
            .unwrap();
            assert_eq!(suite.validate().is_ok(), valid, "{url}");
            if valid {
                let mut shared = suite.clone();
                shared.runtime.as_mut().unwrap().daemon_id = None;
                assert!(shared.validate().is_err(), "no implicit pool fallback");
                shared.runtime.as_mut().unwrap().shared_pool = true;
                assert!(shared.validate().is_ok());
                shared.runtime.as_mut().unwrap().daemon_id = Some("test-daemon".into());
                assert!(shared.validate().is_err(), "placement must be unambiguous");
            }
        }
    }

    #[test]
    fn functional_success_cannot_replace_revision_evidence() {
        let mut suite: Suite = serde_json::from_value(json!({"probes":[{
            "name":"functional", "url":"https://service.example/api", "status":200,
            "json":{"/ready":true}
        }]})).unwrap();
        assert!(suite.validate().unwrap_err().to_string().contains("deployed revision"));
        let mut revision = suite.probes[0].clone();
        revision.name = "revision".into();
        revision.revision_header = Some("x-heyo-revision".into());
        suite.probes.push(revision);
        assert!(suite.validate().is_ok());
        suite.probes[0].token_secret = Some("KEY".into());
        suite.probes[0].token_exchange_url = Some("https://service.example/exchange".into());
        assert!(suite.validate().is_ok());
        suite.probes[0].token_exchange_url = Some("https://other.example/exchange".into());
        assert!(suite.validate().is_err());
        suite.probes[0].token_exchange_url = None;
        suite.probes[1].status = 403;
        assert!(suite.validate().is_err());
    }

    #[test]
    fn probes_cannot_run_as_submission_validation_or_before_merge() {
        let validation = crate::workflow::Workflow::parse(
            "test.yml",
            "on: submit\njobs:\n  smoke:\n    steps: [{uses: ci/verify-deployment}]\n",
        )
        .unwrap();
        let plan = crate::plan::Plan::build(&validation).unwrap();
        assert!(crate::submission::validate_validation_plan(&plan).is_err());
        let release = crate::workflow::Workflow::parse("release.yml",
            "on: release\njobs:\n  smoke:\n    steps: [{uses: ci/verify-deployment}]\n  merge:\n    needs: [smoke]\n    steps:\n      - uses: ci/merge-release\n        with: {manifests: '[]'}\n").unwrap();
        let plan = crate::plan::Plan::build(&release).unwrap();
        assert!(crate::submission::validate_deploy_then_merge_plan(&plan).is_err());
    }

    #[tokio::test]
    async fn runtime_lifecycle_detects_regressions_and_cleans_up() {
        use axum::{
            Json,
            extract::State,
            http::{HeaderMap, StatusCode},
        };
        use std::sync::{Arc, Mutex};
        #[derive(Default)]
        struct Fixture {
            marker: String,
            deleted: bool,
            fault: &'static str,
        }
        type Shared = Arc<Mutex<Fixture>>;
        async fn exec(
            State(s): State<Shared>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> (StatusCode, Json<Value>) {
            let mut s = s.lock().unwrap();
            if headers.get("authorization").unwrap() == "Bearer other" {
                return (
                    if s.fault == "isolation" {
                        StatusCode::OK
                    } else {
                        StatusCode::FORBIDDEN
                    },
                    Json(json!({})),
                );
            }
            let command = body["args"][1].as_str().unwrap();
            if command.contains("printf") {
                s.marker = command.split('\'').nth(3).unwrap().to_owned();
            }
            (
                StatusCode::OK,
                Json(json!({"exit_code":if s.fault == "exec" { 1 } else { 0 },
                    "stdout":if s.fault == "output" { "wrong" } else { &s.marker }})),
            )
        }
        for (fault, prefix) in [
            ("", ""),
            ("", "/cloud"),
            ("", "/cloud/"),
            ("exec", "/cloud"),
            ("isolation", "/cloud"),
            ("output", "/cloud"),
            ("cleanup", "/cloud"),
            ("remaining", "/cloud"),
            ("status", "/cloud"),
            ("timeout", "/cloud"),
        ] {
            let state = Arc::new(Mutex::new(Fixture {
                fault,
                ..Default::default()
            }));
            let app = axum::Router::new()
                .route("/deployed-sandboxes", axum::routing::get(|State(s): State<Shared>| async move {
                    let s = s.lock().unwrap();
                    Json(if s.deleted && s.fault == "remaining" { json!([{"id":"fixture"}]) } else { json!([]) })
                }))
                .route("/sandbox-deploy", axum::routing::post(|| async { (StatusCode::ACCEPTED, Json(json!({"id":"fixture"}))) }))
                .route("/sandbox/fixture/status", axum::routing::get(|State(s): State<Shared>| async move {
                    Json(json!({"status":match s.lock().unwrap().fault {
                        "status" => "failed", "timeout" => "starting", _ => "running"
                    }}))
                }))
                .route("/sandbox/fixture/exec", axum::routing::post(exec))
                .route("/deployed-sandboxes/fixture", axum::routing::delete(|State(s): State<Shared>| async move {
                    let mut s = s.lock().unwrap(); s.deleted = true;
                    Json(json!({"status":if s.fault == "cleanup" {"pending"} else {"deleted"}}))
                })).with_state(state.clone());
            let app = if prefix.is_empty() {
                app
            } else {
                axum::Router::new().nest(prefix.trim_end_matches('/'), app)
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}{prefix}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let config: Runtime =
                serde_json::from_value(json!({"url":url,"region":"test","image":"test-image",
                "daemon_id":"test-daemon","owner_secret":"OWNER","other_account_secret":"OTHER"}))
                .unwrap();
            let result =
                runtime_probe(&reqwest::Client::new(), &config, "test", "owner", "other").await;
            assert_eq!(result.is_ok(), fault.is_empty(), "{fault}: {result:?}");
            assert!(state.lock().unwrap().deleted, "cleanup after {fault}");
            server.abort();
        }
    }

    #[tokio::test]
    async fn verifies_actual_http_responses_and_rejects_false_success() {
        let router = axum::Router::new()
            .route("/exchange", axum::routing::post(|axum::Json(body): axum::Json<Value>| async move {
                if body["apiKey"] == "durable-key" {
                    (axum::http::StatusCode::OK, axum::Json(json!({"data":{"tokens":{"accessToken":"short-token"}}})))
                } else {
                    (axum::http::StatusCode::FORBIDDEN, axum::Json(json!({"error":"denied"})))
                }
            }))
            .route("/identity", axum::routing::get(|headers: axum::http::HeaderMap| async move {
                axum::Json(json!({"ready":headers.get("authorization").is_some_and(|h| h == "Bearer short-token")}))
            }))
            .route(
                "/ok",
                axum::routing::get(|| async {
                    ([("x-revision", "new")], axum::Json(json!({"ready":true})))
                }),
            )
            .route(
                "/wrong",
                axum::routing::get(|| async {
                    ([("x-revision", "old")], axum::Json(json!({"ready":true})))
                }),
            )
            .route(
                "/broken",
                axum::routing::get(|| async { axum::Json(json!({"ready":false})) }),
            )
            .route(
                "/redirect",
                axum::routing::get(|| async { axum::response::Redirect::temporary("/ok") }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut p = Probe {
            name: "fixture".into(),
            url: format!("{base}/ok"),
            token_secret: None,
            token_exchange_url: None,
            revision_header: Some("x-revision".into()),
            status: 200,
            json: BTreeMap::from([("/ready".into(), json!(true))]),
        };
        assert!(probe(&client, &p, "new", None).await.is_ok());
        p.url = format!("{base}/wrong");
        assert!(
            probe(&client, &p, "new", None)
                .await
                .unwrap_err()
                .to_string()
                .contains("revision mismatch")
        );
        p.revision_header = None;
        p.url = format!("{base}/broken");
        assert!(
            probe(&client, &p, "new", None)
                .await
                .unwrap_err()
                .to_string()
                .contains("JSON assertion")
        );
        p.url = format!("{base}/redirect");
        assert!(probe(&client, &p, "new", None).await.is_err());
        p.url = format!("{base}/identity");
        p.token_exchange_url = Some(format!("{base}/exchange"));
        assert!(probe(&client, &p, "new", Some("durable-key")).await.is_ok());
        assert!(probe(&client, &p, "new", Some("wrong-key")).await.is_err());
        assert!(probe(&client, &p, "new", None).await.is_err());
        server.abort();
    }
}
