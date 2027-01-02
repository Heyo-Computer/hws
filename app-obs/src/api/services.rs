//! A service is an explicit set of namespace/deployment pairs, never a prefix
//! match on a deployment name. Even the operator reads each pair separately.
use super::*;
use crate::query::{LogRow, MAX_SERVICE_BACKENDS};
use crate::query::monitor::Minute;
use crate::store::schema::LATENCY_BOUNDS_MS;
use crate::namespaces::{CATALOG, Target};
#[cfg(test)]
use crate::namespaces::parse_catalog;

const LOG_LIMIT: usize = 100;

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Service<'a> {
    service: &'a str,
    environment: &'a str,
}

fn index<'a>(catalog: &'a [Target], ns: Option<&str>) -> BTreeSet<Service<'a>> {
    catalog
        .iter()
        .filter(|t| ns.is_none_or(|ns| ns == t.namespace))
        .map(|t| Service {
            service: &t.service,
            environment: &t.environment,
        })
        .collect()
}

pub(super) async fn list() -> Json<BTreeSet<Service<'static>>> {
    Json(index(&CATALOG, None))
}

pub(super) async fn ns_list(
    Path(ns): Path<String>,
) -> Result<Json<BTreeSet<Service<'static>>>, ApiError> {
    Ok(Json(index(&CATALOG, Some(namespace_param(&ns)?))))
}

#[derive(Deserialize, Default)]
pub(super) struct Params {
    environment: Option<String>,
    region: Option<String>,
    deployment: Option<String>,
    instance: Option<String>,
    window: Option<String>,
}

pub(super) fn validate_scope(deployment: Option<&str>, instance: Option<&str>) -> Result<(), ApiError> {
    if let Some(id) = instance {
        if deployment.is_none_or(str::is_empty) || id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
            return Err(ApiError::BadRequest("choose a deployment and a valid instance".into()));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct PartParams {
    pub(super) view: Option<String>,
    pub(super) to: Option<i64>,
    pub(super) instance: Option<String>,
}

/// Wire format for a scoped deployment read through app-lb's existing shard
/// relay. Old peers return ordinary deployment detail: deserialization fails
/// closed and gather marks that member missing.
#[derive(Serialize, Deserialize, Default)]
pub(super) struct Part {
    target: Option<Target>,
    instance: Option<String>,
    #[serde(default)]
    buckets: BTreeMap<i64, Minute>,
    #[serde(default)]
    backends: BTreeSet<String>,
    #[serde(default)]
    live: BTreeMap<String, Option<String>>,
    reporting: bool,
    // Older peers combine log and metric observations in `reporting`.
    metrics_seen: Option<bool>,
    requests: Option<u64>,
    errors: Option<u64>,
    rows: Vec<LogRow>,
    missing: Vec<String>,
}

pub(super) async fn local_part(
    state: &ApiState,
    target: &Target,
    window: Window,
    instance: Option<&str>,
) -> Result<Part, ApiError> {
    let ns = target.namespace.as_str();
    let id = target.deployment.as_str();
    if is_platform_id(id) || !visible_in(state, ns, id) {
        return Err(ApiError::NotFound);
    }
    let mut part = Part { target: Some(target.clone()), instance: instance.map(str::to_owned), ..Default::default() };
    match state.engine.backends(window, id, Some(ns), Some(target)).await {
        Ok(ids) => {
            if ids.len() > MAX_SERVICE_BACKENDS {
                part.missing.push("instance inventory truncated".into());
            }
            part.backends.extend(ids.into_iter().take(MAX_SERVICE_BACKENDS));
        }
        Err(e) => {
            tracing::warn!(%ns, %id, error = %e, "service inventory unavailable");
            part.missing.push("instance inventory unavailable".into());
        }
    }
    {
        let snapshot = state.live.borrow();
        if !observation_is_stale(Utc::now().timestamp_millis(), snapshot.as_ref(), state.stale_after_secs) {
            for d in snapshot.iter().flat_map(|s| &s.deployments).filter(|d| {
                d.id == id && d.namespace.as_deref().unwrap_or(crate::store::schema::LEGACY_NAMESPACE) == ns
            }) {
                for vm in &d.vms {
                    part.live.insert(vm.backend.clone(), vm.host.clone().or_else(|| d.host.clone()));
                }
            }
        }
    }
    match state.engine.service_metrics(window, target, instance).await {
        Ok(buckets) => {
            part.reporting = !buckets.is_empty();
            part.metrics_seen = Some(part.reporting);
            part.requests = buckets.values().filter_map(|b| b.requests).reduce(u64::saturating_add);
            part.errors = buckets.values().filter_map(|b| b.errors).reduce(u64::saturating_add);
            part.buckets = buckets;
        }
        Err(e) => {
            tracing::warn!(%ns, %id, error = %e, "service counters unavailable");
            part.missing.push("counters unavailable".into());
        }
    }
    let filter = LogFilter {
        correlation: Default::default(),
        deployment: id.into(),
        namespace: Some(ns.into()),
        level: None,
        backend: instance.map(str::to_owned),
        search: None,
        limit: LOG_LIMIT,
        before_ms: None,
    };
    match state.engine.logs_for_target(window, &filter, Some(target)).await {
        Ok(rows) => {
            part.reporting |= !rows.is_empty();
            part.rows = rows;
        }
        Err(e) => {
            tracing::warn!(%ns, %id, error = %e, "service logs unavailable");
            part.missing.push("logs unavailable".into());
        }
    }
    part.reporting |= instance.map_or(!part.backends.is_empty(), |id| part.backends.contains(id));
    if !part.reporting && part.live.is_empty() && part.missing.is_empty() && state.directory.namespace_of(id).is_none() {
        return Err(ApiError::NotFound);
    }
    Ok(part)
}

#[derive(Serialize, Default)]
struct Region {
    region: String,
    reporting: bool,
    requests: Option<u64>,
    errors: Option<u64>,
}

#[derive(Serialize)]
struct Log {
    #[serde(flatten)]
    correlation: crate::store::schema::Correlation,
    fields: Option<String>,
    region: String,
    deployment: String,
    ts: i64,
    message: String,
    backend: Option<String>,
    level: Option<String>,
}

#[derive(Serialize)]
struct Instance {
    region: String,
    deployment: String,
    namespace: String,
    host: String,
    backend: String,
    observed: bool,
    listed_now: bool,
}

#[derive(Serialize)]
struct Rule {
    deployment: String,
    metric: AlertMetric,
    threshold: f64,
}

#[derive(Serialize, Default)]
struct Point {
    ts: i64,
    partial: bool,
    requests_per_second: Option<f64>,
    error_percent: Option<f64>,
    cpu_percent: Option<f64>,
    memory_bytes: Option<f64>,
    ready: Option<f64>,
    p50_ms: Option<u64>,
    p95_ms: Option<u64>,
    p99_ms: Option<u64>,
    p50_overflow: bool,
    p95_overflow: bool,
    p99_overflow: bool,
}

fn point(ts: i64, seconds: f64, sources: &[BTreeMap<i64, Minute>], incomplete: bool) -> Point {
    let mut p = Point { ts, partial: incomplete, ..Default::default() };
    let mut bins = [0u128; LATENCY_BOUNDS_MS.len() + 1];
    let mut requests = None::<u128>;
    let mut errors = 0u128;
    let mut paired = true;
    for source in sources {
        let Some(b) = source.get(&ts) else { p.partial = true; continue };
        // Sum each pool's mean, not the average of all samples: collectors
        // with more frequent polling don't own a larger share of the service.
        if b.cpu_count > 0 { *p.cpu_percent.get_or_insert(0.) += b.cpu_sum / b.cpu_count as f64; }
        if b.memory_count > 0 { *p.memory_bytes.get_or_insert(0.) += b.memory_sum / b.memory_count as f64; }
        if let Some(v) = b.ready { *p.ready.get_or_insert(0.) += v; }
        if let Some(n) = b.requests { *requests.get_or_insert(0) += u128::from(n); }
        paired &= b.requests.is_some() && b.errors.is_some();
        errors += u128::from(b.errors.unwrap_or_default());
        if b.histogram.len() == bins.len() {
            for (sum, n) in bins.iter_mut().zip(&b.histogram) { *sum += u128::from(*n); }
        }
    }
    if let Some(n) = requests {
        p.requests_per_second = Some(n as f64 / seconds);
        if paired && !p.partial && n > 0 && errors <= n {
            p.error_percent = Some(100. * errors as f64 / n as f64);
        }
    }
    let count = bins.iter().sum::<u128>();
    if count > 0 {
        let percentile = |q: u128| {
            let mut rank = (count * q).div_ceil(100);
            for (n, bound) in bins.iter().zip(LATENCY_BOUNDS_MS) {
                if rank <= *n { return (Some(*bound), false); }
                rank -= n;
            }
            (None, true)
        };
        (p.p50_ms, p.p50_overflow) = percentile(50);
        (p.p95_ms, p.p95_overflow) = percentile(95);
        (p.p99_ms, p.p99_overflow) = percentile(99);
    }
    p
}

#[derive(Serialize)]
pub(super) struct Detail {
    available_regions: BTreeSet<String>,
    available_deployments: BTreeSet<String>,
    step_secs: u32,
    series: Vec<Point>,
    inventory_partial: bool,
    instances: Vec<Instance>,
    rules: Vec<Rule>,
    deployments: BTreeSet<String>,
    error_percent: Option<f64>,
    service: String,
    environment: String,
    regions: Vec<Region>,
    logs: Vec<Log>,
    partial: bool,
    missing: BTreeSet<String>,
}

pub(super) async fn detail(
    State(state): State<ApiState>,
    Path(service): Path<String>,
    Query(params): Query<Params>,
) -> Result<Json<Detail>, ApiError> {
    view(&state, &CATALOG, None, &service, params)
        .await
        .map(Json)
}

pub(super) async fn ns_detail(
    State(state): State<ApiState>,
    Path((ns, service)): Path<(String, String)>,
    Query(params): Query<Params>,
) -> Result<Json<Detail>, ApiError> {
    view(
        &state,
        &CATALOG,
        Some(namespace_param(&ns)?),
        &service,
        params,
    )
    .await
    .map(Json)
}

async fn view(
    state: &ApiState,
    catalog: &[Target],
    ns: Option<&str>,
    service: &str,
    params: Params,
) -> Result<Detail, ApiError> {
    let targets: Vec<_> = catalog
        .iter()
        .filter(|t| {
            t.service == service
                && ns.is_none_or(|ns| t.namespace == ns)
                && params
                    .environment
                    .as_ref()
                    .is_none_or(|env| &t.environment == env)
        })
        .collect();
    let environment = targets
        .first()
        .ok_or(ApiError::NotFound)?
        .environment
        .clone();
    if targets.iter().any(|t| t.environment != environment) {
        return Err(ApiError::BadRequest("choose a service environment".into()));
    }
    validate_scope(params.deployment.as_deref(), params.instance.as_deref())?;
    let available_regions = targets.iter().map(|t| t.region.clone()).collect();
    let available_deployments = targets.iter().filter(|t| params.region.as_ref().is_none_or(|r| r == &t.region))
        .map(|t| t.deployment.clone()).collect();
    let (label, window) = resolve_window(params.window.as_deref());
    let mut query = format!("view=service&window={label}&to={}", window.end_ms());
    if let Some(id) = &params.instance {
        form_urlencoded::Serializer::new(&mut query).append_pair("instance", id).finish();
    }
    let mut sources = Vec::new();
    let mut incomplete = false;
    let mut regions = BTreeMap::<String, Region>::new();
    let mut logs = Vec::new();
    let mut missing = BTreeSet::new();
    let mut instances = Vec::new();
    let mut inventory_partial = false;
    let mut deployments = BTreeSet::new();
    let mut complete_counts = true;
    let mut rules = Vec::new();
    let local = state.shards.as_ref().map(|s| s.members().this_host)
        .filter(|s| !s.is_empty()).unwrap_or_else(|| "local".into());
    for t in targets
        .into_iter()
        .filter(|t| params.region.as_ref().is_none_or(|r| r == &t.region))
        .filter(|t| params.deployment.as_ref().is_none_or(|d| d == &t.deployment))
    {
        deployments.insert(t.deployment.clone());
        for a in state.alerts.read().await.iter().filter(|a| {
            a.deployment == t.deployment && a.namespace.as_deref() == Some(t.namespace.as_str())
        }) {
            rules.push(Rule { deployment: a.deployment.clone(), metric: a.metric, threshold: a.threshold });
        }
        let region = regions.entry(t.region.clone()).or_insert_with(|| Region {
            region: t.region.clone(),
            ..Default::default()
        });
        let mut parts = Vec::new();
        if let Ok(part) = local_part(state, t, window, params.instance.as_deref()).await {
            parts.push((local.clone(), part));
        }
        if let Some(shards) = &state.shards {
            let path = format!("/ns/{}/api/deployments/{}", t.namespace, t.deployment);
            let gathered = shards.gather::<Part>(&path, Some(&query)).await;
            parts.extend(gathered.parts);
            missing.extend(
                gathered
                    .missing
                    .into_iter()
                    .map(|why| format!("{}: {why}", t.region)),
            );
        }
        let mut observed = false;
        let before = sources.len();
        for (member, mut part) in parts {
            if part.instance != params.instance {
                missing.insert(format!("{}: {} ({member}: incompatible instance scope)", t.region, t.deployment));
                continue;
            }
            if let Some(source) = &part.target {
                if source.namespace != t.namespace || source.deployment != t.deployment
                    || source.service != t.service || source.environment != t.environment || source.region != t.region {
                    missing.insert(format!("{}: {} ({member}: catalog mismatch)", t.region, t.deployment));
                    continue;
                }
                observed |= params.instance.as_ref().map_or(!part.backends.is_empty(), |id| part.backends.contains(id));
                if !part.buckets.is_empty() {
                    sources.push(part.buckets);
                } else if part.metrics_seen == Some(true) {
                    incomplete = true;
                }
                let live_ids = part.live.keys().cloned().collect();
                for backend in part.backends.union(&live_ids) {
                    instances.push(Instance {
                        namespace: t.namespace.clone(), region: t.region.clone(), deployment: t.deployment.clone(),
                        host: part.live.get(backend).cloned().flatten().unwrap_or_else(|| member.clone()),
                        observed: part.backends.contains(backend), listed_now: part.live.contains_key(backend), backend: backend.clone(),
                    });
                }
            } else if part.reporting {
                inventory_partial = true;
            }
            if part.reporting || !part.live.is_empty() {
                complete_counts &= part.requests.is_some() && part.errors.is_some();
            }
            // On an old peer a counter delta (including zero), or reporting
            // without any logs, proves a metric was observed independently.
            observed |= part.metrics_seen.unwrap_or_else(|| {
                part.requests.is_some() || part.errors.is_some() || (part.reporting && part.rows.is_empty())
            });
            // Recheck peers before counting logs: older collectors don't
            // filter identity and a peer's catalog may still be out of date.
            part.rows.retain(|r| {
                r.namespace.as_deref().unwrap_or(crate::store::schema::LEGACY_NAMESPACE) == t.namespace
                    && r.service.as_ref().is_none_or(|s| s == &t.service)
                    && r.environment.as_ref().is_none_or(|e| e == &t.environment)
                    && r.region.as_ref().is_none_or(|region| region == &t.region)
                    && params.instance.as_ref().is_none_or(|id| r.backend.as_ref() == Some(id))
            });
            observed |= !part.rows.is_empty();
            if let Some(n) = part.requests {
                region.requests = Some(region.requests.unwrap_or_default().saturating_add(n));
            }
            if let Some(n) = part.errors {
                region.errors = Some(region.errors.unwrap_or_default().saturating_add(n));
            }
            missing.extend(
                part.missing
                    .into_iter()
                    .map(|why| format!("{}: {} ({member}: {why})", t.region, t.deployment)),
            );
            logs.extend(part.rows.into_iter().map(|r| Log {
                correlation: r.correlation,
                fields: r.fields,
                region: t.region.clone(),
                deployment: t.deployment.clone(),
                ts: r.ts,
                message: r.message,
                backend: r.backend,
                level: r.level,
            }));
        }
        incomplete |= sources.len() == before;
        region.reporting |= observed;
        if !observed {
            missing.insert(format!("{}: {} (no observations)", t.region, t.deployment));
        }
    }
    if regions.is_empty() {
        return Err(ApiError::NotFound);
    }
    logs.sort_by_key(|r| std::cmp::Reverse(r.ts));
    logs.truncate(LOG_LIMIT);
    let requests = regions.values().filter_map(|r| r.requests).map(u128::from).sum::<u128>();
    let errors = regions.values().filter_map(|r| r.errors).map(u128::from).sum::<u128>();
    let error_percent = (complete_counts && missing.is_empty() && requests > 0)
        .then(|| errors as f64 * 100.0 / requests as f64);
    let step_secs = window.step_secs(180);
    let step = i64::from(step_secs) * 1000;
    let series = (window.start_ms()..window.end_ms()).step_by(step as usize).map(|ts| {
        point(ts, step.min(window.end_ms() - ts) as f64 / 1000., &sources, incomplete || !missing.is_empty())
    }).collect();
    Ok(Detail {
        available_regions, available_deployments, step_secs, series,
        inventory_partial: inventory_partial || !missing.is_empty(),
        instances, deployments, rules, error_percent,
        service: service.into(),
        environment,
        regions: regions.into_values().collect(),
        logs,
        partial: !missing.is_empty(),
        missing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::schema::{LogRecord, MetricRecord, Record};
    use crate::store::writer::Writer;
    use std::time::Duration;

    async fn test_state(dir: &std::path::Path) -> ApiState {
        let (sink, _rx) = Sink::new(16);
        let (_tx, live) = tokio::sync::watch::channel(None);
        ApiState {
            engine: Arc::new(Engine::new(dir, 2, Duration::from_secs(30)).await.unwrap()),
            sink,
            api_token: None,
            buffered: Arc::default(),
            flush_secs: 60,
            retain_days: 30,
            live,
            stale_after_secs: 30,
            ui_cookies: Arc::default(),
            alerts: Arc::default(),
            alerts_file: String::new(),
            directory: Arc::new(Directory::new(false)),
            shards: None,
            fleet_rules: None,
            monitor: None,
        }
    }

    #[tokio::test]
    async fn previous_mapping_neither_reports_nor_displaces_older_logs() {
        let dir = std::env::temp_dir().join(format!("app-obs-remap-{}-{}", std::process::id(), new_id()));
        let mut writer = Writer::new(&dir, 1000, Duration::from_secs(3600));
        let now = Utc::now().timestamp_millis() - 10_000;
        let index = crate::namespaces::target_index(Some("default"), "ci-us3").unwrap();
        for i in 0..=LOG_LIMIT + 1 {
            writer.push(Record::Log(LogRecord {
                level_resolved: true,
                target: (i != 0).then_some(std::borrow::Cow::Borrowed(&crate::namespaces::CATALOG[index])),
                correlation: Default::default(),
                ts_millis: if i == 0 { now - 5_400_000 } else { now + i as i64 },
                deployment: "ci-us3".into(),
                namespace: Some("default".into()),
                backend: Some(if i == 0 { "quiet" } else { "busy" }.into()),
                source: "stdout".into(),
                level: None,
                message: i.to_string(),
                fields: None,
                host: None,
            })).unwrap();
        }
        // One sample counts as reporting even though no delta is available.
        writer.push(Record::Metric(MetricRecord {
            ts_millis: now - 1_800_000,
            deployment: "ci-us3".into(),
            namespace: Some("default".into()),
            requests_total: Some(1),
            ..Default::default()
        })).unwrap();
        writer.flush_all().unwrap();
        let state = test_state(&dir).await;
        let matching = view(&state, &CATALOG, Some("default"), "ci", Params {
            environment: Some("staging".into()), region: Some("us3".into()), window: Some("2h".into()),
            ..Default::default()
        }).await.ok().unwrap();
        assert_eq!(matching.logs.len(), LOG_LIMIT);
        assert!(matching.logs.iter().all(|r| r.backend.as_deref() == Some("busy")));
        assert_eq!(matching.instances.iter().map(|i| i.backend.as_str()).collect::<Vec<_>>(), ["busy", "quiet"]);
        let quiet = view(&state, &CATALOG, Some("default"), "ci", Params {
            deployment: Some("ci-us3".into()), instance: Some("quiet".into()), window: Some("2h".into()),
            ..Default::default()
        }).await.ok().unwrap();
        assert_eq!(quiet.logs.len(), 1);
        assert_eq!(quiet.logs[0].message, "0");
        assert_eq!(quiet.regions.len(), 1);
        for (service, env, region) in [
            ("other", "staging", "us3"),
            ("ci", "prod", "us3"),
            ("ci", "staging", "eu1"),
        ] {
            let catalog = [Target {
                namespace: "default".into(), deployment: "ci-us3".into(),
                service: service.into(), environment: env.into(), region: region.into(),
                log_stale_after_secs: None,
            }];
            for (window, reporting, logs) in [("15m", false, 0), ("1h", true, 0), ("2h", true, 1)] {
                let params = Params { window: Some(window.into()), ..Default::default() };
                let result = view(&state, &catalog, Some("default"), service, params).await.ok().unwrap();
                assert_eq!(result.regions[0].reporting, reporting);
                assert_eq!(result.partial, !reporting);
                assert_eq!(result.logs.len(), logs);
                assert_eq!(result.instances.len(), logs);
                if logs == 1 {
                    assert_eq!(result.logs[0].message, "0");
                }
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn custom_catalog_rejects_ambiguous_deployments_and_invalid_namespaces() {
        let target = r#"{"namespace":"shop","deployment":"api-1","service.name":"checkout","deployment.environment.name":"prod","region":"west"}"#;
        assert!(parse_catalog(&format!("[{target},{target}]")).is_err());
        assert!(parse_catalog(&format!("[{target}]").replace("shop", "../shop")).is_err());
        let catalog = parse_catalog(&format!("[{target}]")).unwrap();
        assert_eq!(
            index(&catalog, Some("shop")).first().unwrap().service,
            "checkout"
        );
        assert!(index(&catalog, Some("default")).is_empty());
    }

    #[tokio::test]
    async fn service_error_percentage_weights_traffic_and_excludes_other_namespaces_rules() {
        let dir = std::env::temp_dir().join(format!("app-obs-rate-{}", new_id()));
        let mut writer = Writer::new(&dir, 1000, Duration::from_secs(3600));
        let now = Utc::now().timestamp_millis();
        for (deployment, requests) in [("ci-us3", 100), ("ci-eu1", 900)] {
            for (age, count, errors) in [(2000, 0, 0), (1000, requests, 1)] {
                let mut bins = vec![0u64; LATENCY_BOUNDS_MS.len() + 1];
                bins[if deployment == "ci-us3" { 5 } else { 1 }] = count;
                bins[0] = 10_000; // old traffic must not dominate the window
                writer.push(Record::Metric(MetricRecord {
                    ts_millis: now - age,
                    deployment: deployment.into(),
                    namespace: Some("default".into()),
                    requests_total: Some(count),
                    errors_total: Some(errors),
                    latency_count: Some(10_000 + count),
                    latency_buckets: Some(serde_json::to_string(&bins).unwrap()),
                    ready: Some(2), cpu_percent: Some(12.), memory_bytes: Some(300),
                    ..Default::default()
                })).unwrap();
            }
        }
        writer.push(Record::Metric(MetricRecord {
            ts_millis: now - 1000, deployment: "ci-us3".into(), namespace: Some("default".into()),
            backend: Some("one".into()), cpu_percent: Some(4.), memory_bytes: Some(90),
            ..Default::default()
        })).unwrap();
        writer.flush_all().unwrap();
        let state = test_state(&dir).await;
        for ns in ["default", "other"] {
            state.alerts.write().await.push(Alert {
                id: new_id(), deployment: "ci-us3".into(), metric: AlertMetric::Errors,
                threshold: 5.0, namespace: Some(ns.into()), webhook_url: "https://example.org/private".into(),
            });
        }
        let result = view(&state, &CATALOG, Some("default"), "ci", Params {
            environment: Some("staging".into()), region: None, window: Some("15m".into()),
            ..Default::default()
        }).await.ok().unwrap();
        assert_eq!(result.error_percent, Some(0.2));
        let last = result.series.iter().find(|p| p.requests_per_second.is_some()).unwrap();
        assert_eq!((last.requests_per_second, last.error_percent), (Some(100.), Some(0.2)));
        assert_eq!((last.p50_ms, last.p95_ms, last.p99_ms), (Some(2), Some(50), Some(50)));
        assert_eq!((last.cpu_percent, last.memory_bytes, last.ready), (Some(24.), Some(600.), Some(4.)));
        assert!(result.series[0].partial && result.series[0].cpu_percent.is_none());
        let vm = view(&state, &CATALOG, Some("default"), "ci", Params {
            deployment: Some("ci-us3".into()), instance: Some("one".into()), window: Some("15m".into()),
            ..Default::default()
        }).await.ok().unwrap();
        let sample = vm.series.iter().find(|p| p.cpu_percent.is_some()).unwrap();
        assert_eq!((sample.cpu_percent, sample.memory_bytes), (Some(4.), Some(90.)));
        assert!(vm.series.iter().all(|p| p.requests_per_second.is_none() && p.ready.is_none()));
        assert_eq!(result.rules.len(), 1);
        assert!(!serde_json::to_string(&result).unwrap().contains("example.org"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn service_observations_follow_the_catalog_not_the_deployment_id_alone() {
        let target = |ns: &str, id: &str, region: &str| Target {
            log_stale_after_secs: None,
            namespace: ns.into(),
            deployment: id.into(),
            region: region.into(),
            service: "web".into(),
            environment: "staging".into(),
        };
        let catalog = [
            target("alpha", "app", "west"),
            target("bravo", "app", "east"),
            target("alpha", "quiet", "north"),
        ];
        assert_eq!(index(&catalog, None).len(), 1);
        assert!(index(&catalog, Some("other")).is_empty());
        let dir = std::env::temp_dir().join(format!(
            "app-obs-service-{}-{}",
            std::process::id(),
            new_id()
        ));
        let now = Utc::now().timestamp_millis() - 10_000;
        let mut writer = Writer::new(&dir, 1000, Duration::from_secs(3600));
        // All samples fall within a single chart bucket. Bravo has a measured
        // zero; alpha resets within the bucket. The third namespace is unmapped.
        for (ns, counts, offset) in [
            ("alpha", [100, 107, 3], 0),
            ("bravo", [30, 30, 30], 4),
            ("stranger", [0, 999, 999], 8),
        ] {
            for (i, n) in counts.into_iter().enumerate() {
                writer
                    .push(Record::Metric(MetricRecord {
                        ts_millis: now + offset + i as i64,
                        deployment: "app".into(),
                        namespace: Some(ns.into()),
                        requests_total: Some(n),
                        errors_total: None,
                        ..Default::default()
                    }))
                    .unwrap();
            }
            writer.push(Record::Metric(MetricRecord {
                ts_millis: now + offset,
                deployment: "app".into(), namespace: Some(ns.into()),
                backend: Some(format!("{ns}-quiet")), ..Default::default()
            })).unwrap();
            writer
                .push(Record::Log(LogRecord {
                    level_resolved: true,
                    target: None,
                    correlation: Default::default(),
                    ts_millis: now + offset,
                    deployment: "app".into(),
                    namespace: Some(ns.into()),
                    backend: None,
                    source: "stdout".into(),
                    level: None,
                    message: ns.into(),
                    fields: None,
                    host: None,
                }))
                .unwrap();
        }
        writer.flush_all().unwrap();
        let state = test_state(&dir).await;
        let params = |region: Option<&str>| Params {
            environment: Some("staging".into()),
            region: region.map(str::to_string),
            window: Some("15m".into()),
            ..Default::default()
        };
        let all = view(&state, &catalog, None, "web", params(None))
            .await
            .ok()
            .unwrap();
        assert_eq!(
            all.regions
                .iter()
                .map(|r| (r.region.as_str(), r.reporting, r.requests, r.errors))
                .collect::<Vec<_>>(),
            [
                ("east", true, Some(0), None),
                ("north", false, None, None),
                ("west", true, Some(10), None)
            ]
        );
        assert_eq!(
            all.logs
                .iter()
                .map(|r| (r.region.as_str(), r.message.as_str()))
                .collect::<Vec<_>>(),
            [("east", "bravo"), ("west", "alpha")]
        );
        assert!(all.partial && all.missing.len() == 1);
        let one = view(&state, &catalog, Some("alpha"), "web", params(Some("west")))
            .await
            .ok()
            .unwrap();
        assert!(!one.partial && one.missing.is_empty());
        assert_eq!(one.regions.len(), 1);
        assert_eq!(one.logs.len(), 1);
        assert_eq!(one.instances.len(), 1);
        assert_eq!(one.instances[0].backend, "alpha-quiet");
        assert!(one.error_percent.is_none());
        assert_eq!(one.logs[0].message, "alpha");
        assert!(matches!(
            view(&state, &catalog, Some("alpha"), "web", params(Some("east"))).await,
            Err(ApiError::NotFound)
        ));
        let quiet = view(&state, &catalog, None, "web", params(Some("north")))
            .await
            .ok()
            .unwrap();
        assert!(quiet.partial && !quiet.regions[0].reporting && quiet.logs.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
