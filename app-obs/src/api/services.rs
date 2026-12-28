//! A service is an explicit set of namespace/deployment pairs, never a prefix
//! match on a deployment name. Even the operator reads each pair separately.
use super::*;
use crate::query::LogRow;
use std::sync::LazyLock;

const LOG_LIMIT: usize = 100;

#[derive(Deserialize)]
struct Target {
    namespace: String,
    deployment: String,
    #[serde(rename = "service.name")]
    service: String,
    #[serde(rename = "deployment.environment.name")]
    environment: String,
    region: String,
}

static CATALOG: LazyLock<Vec<Target>> = LazyLock::new(|| {
    let file = std::env::var_os("APP_OBS_SERVICE_TARGETS_FILE");
    let contents = file.map(|path| {
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read service catalog {path:?}: {e}"))
    });
    parse_catalog(contents.as_deref().unwrap_or(SERVICE_TARGETS)).expect("invalid service catalog")
});

fn parse_catalog(contents: &str) -> Result<Vec<Target>, String> {
    let targets: Vec<Target> = serde_json::from_str(contents).map_err(|e| e.to_string())?;
    let mut keys = BTreeSet::new();
    for t in &targets {
        if !is_valid_namespace(&t.namespace)
            || is_platform_id(&t.deployment)
            || crate::store::partition::check_deployment(&t.deployment).is_err()
            || crate::store::partition::check_deployment(&t.service).is_err()
            || t.environment.trim().is_empty()
            || t.region.trim().is_empty()
            || !keys.insert((&t.namespace, &t.deployment))
        {
            return Err(format!(
                "invalid or duplicate mapping for {}/{}",
                t.namespace, t.deployment
            ));
        }
    }
    Ok(targets)
}

pub(super) fn validate_catalog() {
    LazyLock::force(&CATALOG);
}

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

#[derive(Deserialize)]
pub(super) struct Params {
    environment: Option<String>,
    region: Option<String>,
    window: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct PartParams {
    pub(super) view: Option<String>,
    pub(super) to: Option<i64>,
}

/// Wire format for a scoped deployment read through app-lb's existing shard
/// relay. Old peers return ordinary deployment detail: deserialization fails
/// closed and gather marks that member missing.
#[derive(Serialize, Deserialize, Default)]
pub(super) struct Part {
    reporting: bool,
    requests: Option<u64>,
    errors: Option<u64>,
    rows: Vec<LogRow>,
    missing: Vec<String>,
}

pub(super) async fn local_part(
    state: &ApiState,
    ns: &str,
    id: &str,
    window: Window,
) -> Result<Part, ApiError> {
    if is_platform_id(id) || !visible_in(state, ns, id) {
        return Err(ApiError::NotFound);
    }
    let mut part = Part::default();
    match state.engine.observed_counts(window, id, ns).await {
        Ok((seen, requests, errors)) => {
            part.reporting = seen;
            part.requests = requests;
            part.errors = errors;
        }
        Err(e) => {
            tracing::warn!(%ns, %id, error = %e, "service counters unavailable");
            part.missing.push("counters unavailable".into());
        }
    }
    let filter = LogFilter {
        deployment: id.into(),
        namespace: Some(ns.into()),
        level: None,
        backend: None,
        search: None,
        limit: LOG_LIMIT,
        before_ms: None,
    };
    match state.engine.logs(window, &filter).await {
        Ok(rows) => {
            part.reporting |= !rows.is_empty();
            part.rows = rows;
        }
        Err(e) => {
            tracing::warn!(%ns, %id, error = %e, "service logs unavailable");
            part.missing.push("logs unavailable".into());
        }
    }
    if !part.reporting && part.missing.is_empty() && state.directory.namespace_of(id).is_none() {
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
    region: String,
    deployment: String,
    ts: i64,
    message: String,
    backend: Option<String>,
    level: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Detail {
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
    let (label, window) = resolve_window(params.window.as_deref());
    let query = format!("view=service&window={label}&to={}", window.end_ms());
    let mut regions = BTreeMap::<String, Region>::new();
    let mut logs = Vec::new();
    let mut missing = BTreeSet::new();
    for t in targets
        .into_iter()
        .filter(|t| params.region.as_ref().is_none_or(|r| r == &t.region))
    {
        let region = regions.entry(t.region.clone()).or_insert_with(|| Region {
            region: t.region.clone(),
            ..Default::default()
        });
        let mut parts = Vec::new();
        if let Ok(part) = local_part(state, &t.namespace, &t.deployment, window).await {
            parts.push(("local".to_string(), part));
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
        for (member, part) in parts {
            observed |= part.reporting;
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
                region: t.region.clone(),
                deployment: t.deployment.clone(),
                ts: r.ts,
                message: r.message,
                backend: r.backend,
                level: r.level,
            }));
        }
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
    Ok(Detail {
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
    async fn service_observations_follow_the_catalog_not_the_deployment_id_alone() {
        let target = |ns: &str, id: &str, region: &str| Target {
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
            writer
                .push(Record::Log(LogRecord {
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
        let (sink, _rx) = Sink::new(16);
        let (_tx, live) = tokio::sync::watch::channel(None);
        let state = ApiState {
            engine: Arc::new(Engine::new(&dir, 2, Duration::from_secs(30)).await.unwrap()),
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
        };
        let params = |region: Option<&str>| Params {
            environment: Some("staging".into()),
            region: region.map(str::to_string),
            window: Some("15m".into()),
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
