//! Service rules use the same settled minutes for replay and live evaluation.
//! app-lb owns the rule version, incident transitions and delivery claims.
use super::*;
use crate::namespaces::{CATALOG, Gate, Target};
use crate::query::{monitor::Minute, search::Search};
use crate::store::schema::LATENCY_BOUNDS_MS;
use serde_json::{Value, json};
use std::time::Duration;

const MIN: i64 = 60_000;
type Series = BTreeMap<i64, Minute>;
type Result<T> = std::result::Result<T, Response>;

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error":message}))).into_response()
}

fn invalid(message: &str) -> Response {
    error(StatusCode::BAD_REQUEST, message)
}

fn incomplete() -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, "Incomplete collector coverage. Try again when all collectors are available.")
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    service: String,
    environment: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    instance: String,
    #[serde(default)]
    expression: String,
    metric: String,
    comparison: String,
    threshold: f64,
    window_minutes: i64,
    sustain_minutes: i64,
    repeat_minutes: i64,
    severity: String,
    receiver: String,
    enabled: bool,
}

impl Rule {
    fn targets(&self, st: &ApiState, ns: &str) -> Result<Vec<&'static Target>> {
        let targets: Vec<_> = CATALOG.iter().filter(|t| {
            t.namespace == ns && t.service == self.service && t.environment == self.environment
                && (self.region.is_empty() || t.region == self.region)
                && visible_in(st, ns, &t.deployment)
        }).collect();
        if targets.is_empty() {
            return Err(invalid("Select a service, environment and region in this namespace"));
        }
        Ok(targets)
    }

    fn validate(&self) -> Result<Option<Search>> {
        if self.name.trim().is_empty() || self.name.len() > 128 || self.name.chars().any(char::is_control)
            || self.instance.len() > 256 || self.receiver.len() > 128
            || !(1..=1440).contains(&self.window_minutes) || !(0..=1440).contains(&self.sustain_minutes)
            || !(1..=10080).contains(&self.repeat_minutes) || !self.threshold.is_finite()
            || !matches!(self.severity.as_str(), "warning" | "critical")
            || !matches!(self.comparison.as_str(), "gt" | "gte" | "lt" | "lte") {
            return Err(invalid("Invalid rule name, timing, severity or comparison"));
        }
        match self.metric.as_str() {
            "log_count" | "log_rate" | "heartbeat" => {
                if !self.expression.trim().is_empty() {
                    return Search::parse(&self.expression).map(Some).map_err(invalid);
                }
            }
            "missing_logs" | "cpu_percent" | "memory_bytes" => (),
            "requests_per_second" | "error_percent" | "missing_metrics" | "ready" | "healthy" | "latency_p99_ms" => {
                if !self.instance.is_empty() {
                    return Err(invalid("This metric is only measured per deployment"));
                }
            }
            _ => return Err(invalid("Unsupported alert metric")),
        }
        Ok(None)
    }

    fn evaluate(&self, total: &Totals) -> Option<(bool, f64)> {
        let m = &total.data;
        let seconds = (60 * self.window_minutes) as f64;
        let value = match self.metric.as_str() {
            "heartbeat" => return Some((m.matches == 0, m.matches as f64)),
            "missing_logs" => return Some((m.logs == 0, m.logs as f64)),
            "missing_metrics" => return Some((m.metrics == 0, m.metrics as f64)),
            "log_count" if m.logs > 0 => m.matches as f64,
            "log_rate" if m.logs > 0 => m.matches as f64 / seconds,
            "requests_per_second" if total.traffic > 0 => m.requests? as f64 / seconds,
            "error_percent" if total.traffic > 0 && m.requests? > 0 => 100.0 * m.errors? as f64 / m.requests? as f64,
            "cpu_percent" if m.cpu_count > 0 => m.cpu_sum / m.cpu_count as f64,
            "memory_bytes" if m.memory_count > 0 => m.memory_sum / m.memory_count as f64,
            "ready" | "healthy" if total.ready_minutes > 0 => m.ready? / total.ready_minutes as f64,
            "latency_p99_ms" => {
                let count: u64 = m.histogram.iter().sum();
                if count == 0 { return None; }
                let mut rank = count - count / 100;
                let index = m.histogram.iter().position(|n| {
                    rank = rank.saturating_sub(*n);
                    rank == 0
                })?;
                // Upper bound estimate. Overflow has no finite upper bound.
                LATENCY_BOUNDS_MS.get(index).map_or(f64::INFINITY, |v| *v as f64)
            }
            _ => return None,
        };
        let breach = match self.comparison.as_str() {
            "gt" => value > self.threshold,
            "gte" => value >= self.threshold,
            "lt" => value < self.threshold,
            "lte" => value <= self.threshold,
            _ => return None,
        };
        Some((breach, value))
    }
}

// Sum deployment gauges within a minute, then average those sums over time.
// Count actual observations separately so expiration never manufactures zero.
#[derive(Default)]
struct Totals {
    data: Minute,
    ready_minutes: u64,
    traffic: u64,
}

impl Totals {
    fn adjust(&mut self, row: &Minute, add: bool) {
        let m = &mut self.data;
        let update = |n: &mut u64, v| if add { *n += v } else { *n -= v };
        let sign = if add { 1.0 } else { -1.0 };
        update(&mut m.logs, row.logs);
        update(&mut m.matches, row.matches);
        update(&mut m.metrics, row.metrics);
        update(&mut m.cpu_count, row.cpu_count);
        update(&mut m.memory_count, row.memory_count);
        m.cpu_sum += sign * row.cpu_sum;
        m.memory_sum += sign * row.memory_sum;
        if let Some(ready) = row.ready {
            update(&mut self.ready_minutes, 1);
            *m.ready.get_or_insert(0.0) += sign * ready;
        }
        if let Some(requests) = row.requests {
            update(&mut self.traffic, 1);
            update(m.requests.get_or_insert(0), requests);
            if let Some(errors) = row.errors {
                update(m.errors.get_or_insert(0), errors);
            }
        }
        if row.histogram.len() == LATENCY_BOUNDS_MS.len() + 1 {
            m.histogram.resize(row.histogram.len(), 0);
            for (n, v) in m.histogram.iter_mut().zip(&row.histogram) { update(n, *v); }
        }
    }
}

fn merge(series: &mut Series, part: Series) {
    for (key, row) in part {
        let slot = series.entry(key).or_default();
        let mut totals = Totals { data: std::mem::take(slot), ..Totals::default() };
        totals.adjust(&row, true);
        *slot = totals.data;
    }
}

fn preview(rule: &Rule, series: &Series, start: i64, end: i64) -> Value {
    let mut total = Totals::default();
    let mut pending = None;
    let mut firing = false;
    let mut fires = 0;
    let mut unknown = 0;
    let width = rule.window_minutes * MIN;
    // Warm both the window and the sustain timer before counting transitions.
    let first = start - (rule.sustain_minutes + 1) * MIN;
    for t in ((first - width + MIN)..end).step_by(MIN as usize) {
        if let Some(row) = series.get(&t) { total.adjust(row, true); }
        if let Some(row) = series.get(&(t - width)) { total.adjust(row, false); }
        if t < first { continue; }
        match rule.evaluate(&total) {
            None => {
                pending = None;
                if t >= start { unknown += 1; }
            }
            Some((false, _)) => { pending = None; firing = false; }
            Some((true, _)) => {
                let since = *pending.get_or_insert(t);
                if !firing && t - since >= rule.sustain_minutes * MIN {
                    firing = true;
                    if t >= start { fires += 1; }
                }
            }
        }
    }
    json!({"fires":fires,"unknown_minutes":unknown,"evaluated_minutes":(end-start)/MIN - unknown})
}

fn scope(path: &BTreeMap<String,String>, requested: Option<&str>) -> Result<String> {
    let fixed = path.get("ns").map(String::as_str);
    if let (Some(ns), Some(other)) = (fixed, requested) && ns != other {
        return Err(error(StatusCode::FORBIDDEN, "Namespace mismatch"));
    }
    let ns = fixed.or(requested).unwrap_or("default");
    namespace_param(ns).map(str::to_owned).map_err(IntoResponse::into_response)
}

async fn lb(st: &ApiState, body: Value) -> Result<Value> {
    let client = st.monitor.as_ref().ok_or_else(incomplete)?;
    let response = client.applb(reqwest::Method::POST, "/fleet/monitor").json(&body)
        .send().await.map_err(|e| {
            tracing::warn!(%e, "monitor store unavailable");
            incomplete()
        })?;
    let status = response.status();
    if !status.is_success() {
        let msg = match status.as_u16() {
            400 | 422 => "Invalid rule or receiver. Check your namespace notification settings.",
            409 => "The rule changed. Refresh and try again.",
            404 => "Rule or monitor endpoint not found",
            _ => "Alerting service unavailable",
        };
        return Err(error(status, msg));
    }
    response.json().await.map_err(|_| incomplete())
}

pub(super) async fn list(State(st): State<ApiState>, Path(path): Path<BTreeMap<String,String>>,
    Query(params): Query<BTreeMap<String,String>>) -> Result<Json<Value>> {
    let ns = scope(&path, params.get("namespace").map(String::as_str))?;
    let mut data = lb(&st, json!({"action":"list","namespace":ns})).await?;
    data["targets"] = Value::Array(CATALOG.iter().filter(|t| t.namespace == ns && visible_in(&st, &ns, &t.deployment))
        .map(|t| json!({"deployment":t.deployment,"service":t.service,"environment":t.environment,"region":t.region})).collect());
    Ok(Json(data))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    namespace: Option<String>,
    action: String,
    id: Option<String>,
    revision: Option<String>,
    fingerprint: Option<String>,
    until: Option<u64>,
    rule: Option<Rule>,
    days: Option<i64>,
}

pub(super) async fn change(State(st): State<ApiState>, Path(path): Path<BTreeMap<String,String>>,
    Json(body): Json<Change>) -> Result<Json<Value>> {
    let ns = scope(&path, body.namespace.as_deref())?;
    let mut request = json!({"namespace":ns,"action":body.action});
    if !matches!(body.action.as_str(), "preview" | "create") {
        request["id"] = json!(body.id.ok_or_else(|| invalid("Missing rule id"))?);
        request["revision"] = json!(body.revision.ok_or_else(|| invalid("Missing revision"))?);
    }
    match body.action.as_str() {
        "preview" | "create" | "update" => {
            let rule = body.rule.ok_or_else(|| invalid("Missing rule"))?;
            rule.validate()?;
            rule.targets(&st, &ns)?;
            if body.action == "preview" {
                let days = body.days.filter(|d| matches!(d, 1 | 7)).ok_or_else(|| invalid("Preview 1 or 7 days"))?;
                let end = due(&st) + MIN;
                let start = end - days * 1440 * MIN;
                let from = start - (rule.window_minutes + rule.sustain_minutes) * MIN;
                let series = collect(&st, &ns, &rule, from, end).await?;
                return Ok(Json(preview(&rule, &series, start, end)));
            }
            request["rule"] = json!(rule);
        }
        "ack" => request["fingerprint"] = json!(body.fingerprint.ok_or_else(|| invalid("Missing incident"))?),
        "silence" => request["until"] = json!(body.until.ok_or_else(|| invalid("Missing silence expiry"))?),
        "delete" => (),
        _ => return Err(invalid("Unknown action")),
    }
    lb(&st, request).await.map(Json)
}

fn due(st: &ApiState) -> i64 {
    crate::alerts::due_minute(Utc::now().timestamp_millis(), Duration::from_secs(st.flush_secs))
}

async fn local(st: &ApiState, ns: &str, rule: &Rule, from: i64, to: i64) -> Result<Series> {
    match st.directory.gate() {
        Gate::Open => (),
        Gate::Installed(set) if set.contains(ns) => (),
        _ => return Err(incomplete()),
    }
    let search = rule.validate()?;
    let window = Window {
        from: DateTime::from_timestamp_millis(from).ok_or_else(|| invalid("Invalid start"))?,
        to: DateTime::from_timestamp_millis(to).ok_or_else(|| invalid("Invalid end"))?,
    };
    let mut series = Series::new();
    for target in rule.targets(st, ns)? {
        let rows = st.engine.monitor(window, target, &rule.instance, search.as_ref(), &rule.metric)
            .await.map_err(|e| {
                tracing::warn!(%e, %ns, "monitor scan failed");
                incomplete()
            })?;
        merge(&mut series, rows);
    }
    Ok(series)
}

#[derive(Deserialize)]
pub(super) struct Part {
    namespace: String,
    rule: String,
    from: i64,
    to: i64,
    shard: String,
}

pub(super) async fn part(State(st): State<ApiState>, Query(p): Query<Part>) -> Result<Json<Series>> {
    if p.shard != "local" || !is_valid_namespace(&p.namespace) || p.from < 0 || p.from >= p.to
        || p.from % MIN != 0 || p.to % MIN != 0 || p.to - p.from > 9 * 1440 * MIN
        || p.to > Utc::now().timestamp_millis() {
        return Err(invalid("Invalid collector range"));
    }
    let rule = serde_json::from_str(&p.rule).map_err(|_| invalid("Invalid collector rule"))?;
    local(&st, &p.namespace, &rule, p.from, p.to).await.map(Json)
}

async fn collect(st: &ApiState, ns: &str, rule: &Rule, from: i64, to: i64) -> Result<Series> {
    let Some(shards) = &st.shards else { return local(st, ns, rule, from, to).await };
    let members = shards.members();
    if members.this_host.is_empty() || !members.down.is_empty() { return Err(incomplete()); }
    let mut url = reqwest::Url::parse("http://localhost/api/monitor/part").unwrap();
    url.query_pairs_mut().append_pair("namespace", ns)
        .append_pair("from", &from.to_string()).append_pair("to", &to.to_string())
        .append_pair("rule", &serde_json::to_string(rule).map_err(|_| invalid("Invalid rule"))?);
    let (mine, peers) = tokio::join!(local(st, ns, rule, from, to), shards.gather::<Series>(url.path(), url.query()));
    let mut data = mine?;
    // Unlike an exploratory search, a partial answer must not fire or resolve
    // a rule. In particular a 404 from a pre-upgrade collector is not zero.
    if !peers.missing.is_empty() || peers.parts.len() != members.peers.len() || members != shards.members() {
        return Err(incomplete());
    }
    for (_, part) in peers.parts { merge(&mut data, part); }
    Ok(data)
}

#[derive(Deserialize)]
struct Entry {
    namespace: String,
    id: String,
    revision: String,
    rule: Rule,
}

#[derive(Default)]
struct Rolling {
    end: i64,
    rows: Series,
}

impl Rolling {
    async fn sample(&mut self, st: &ApiState, entry: &Entry, minute: i64) -> Result<Option<(bool, f64)>> {
        let rule = &entry.rule;
        let end = minute + MIN;
        let start = end - rule.window_minutes * MIN;
        // Bootstrap after a restart, lease takeover or edit. In steady state
        // only the newly settled minute is read, even for day-long windows.
        let from = self.end.max(start);
        let new = collect(st, &entry.namespace, rule, from, end).await?;
        self.rows.retain(|t, _| *t >= start && *t < from);
        self.rows.extend(new);
        self.end = end;
        let mut total = Totals::default();
        for row in self.rows.values() { total.adjust(row, true); }
        Ok(rule.evaluate(&total))
    }
}

pub(crate) async fn run(st: ApiState, mut ticks: tokio::sync::watch::Receiver<i64>) {
    let mut clock = tokio::time::interval(Duration::from_secs(5));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = 0;
    let mut cache = BTreeMap::new();
    loop {
        let minute = if st.shards.is_some() {
            if ticks.changed().await.is_err() { return; }
            *ticks.borrow_and_update()
        } else {
            clock.tick().await;
            due(&st)
        };
        if minute <= last { continue; }
        last = minute;
        let Ok(feed) = lb(&st, json!({"action":"all"})).await else {
            tracing::warn!("unable to load service alert rules");
            continue;
        };
        let mut next = BTreeMap::new();
        for value in feed["rules"].as_array().into_iter().flatten() {
            let Ok(entry) = serde_json::from_value::<Entry>(value.clone()) else {
                tracing::warn!("skipping unreadable monitor rule");
                continue;
            };
            if !entry.rule.enabled || !is_valid_namespace(&entry.namespace) { continue; }
            let key = (entry.namespace.clone(), entry.id.clone(), entry.revision.clone());
            let mut rolling: Rolling = cache.remove(&key).unwrap_or_default();
            let result = match rolling.sample(&st, &entry, minute).await {
                Ok(observation) => { next.insert(key, rolling); observation }
                Err(e) => {
                    tracing::warn!(rule = %entry.id, status = %e.status(), "incomplete alert evaluation");
                    None
                }
            };
            let rule = &entry.rule;
            let summary = result.filter(|(breach, _)| *breach).map(|(_, value)| {
                format!("{}: {} in {} · {} = {:.3} over {} min", rule.name, rule.service,
                    rule.environment, rule.metric, value, rule.window_minutes)
            });
            let command = json!({"action":"evaluate", "namespace":entry.namespace, "id":entry.id,
                "revision":entry.revision,"minute":minute,"summary":summary,"unknown":result.is_none()});
            if let Err(e) = lb(&st, command).await {
                tracing::warn!(rule = %entry.id, status = %e.status(), "incident update rejected");
            }
        }
        cache = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(metric: &str) -> Rule {
        serde_json::from_value(json!({
            "name":"Checkout", "service":"checkout", "environment":"staging", "metric":metric,
            "comparison":"gte", "threshold":2, "window_minutes":1, "sustain_minutes":0,
            "repeat_minutes":30, "severity":"critical", "receiver":"", "enabled":true
        })).unwrap()
    }

    #[test]
    fn replay_counts_transitions_not_repeats_and_breaks_pending_on_unknown() {
        let mut r = rule("log_count");
        r.sustain_minutes = 1;
        let data = [2,0,2,3,2,1,2,2].into_iter().enumerate().map(|(i,n)| {
            (i as i64 * MIN, Minute { logs:n, matches:n, ..Default::default() })
        }).collect();
        assert_eq!(preview(&r, &data, 0, 8*MIN), json!({"fires":2,"unknown_minutes":1,"evaluated_minutes":7}));
        r.comparison = "gt".into();
        assert_eq!(preview(&r, &data, 0, 8*MIN)["fires"], 0);
        r.window_minutes = 2;
        assert_eq!(preview(&r, &data, 0, 8*MIN)["fires"], 1);
    }

    #[test]
    fn heartbeat_expires_at_ten_minutes_and_zero_matches_requires_logs() {
        let mut r = rule("heartbeat");
        r.window_minutes = 10;
        let rows = BTreeMap::from([(0, Minute { logs:1, matches:1, ..Default::default() })]);
        assert_eq!(preview(&r, &rows, MIN, 10*MIN)["fires"], 0);
        assert_eq!(preview(&r, &rows, MIN, 11*MIN)["fires"], 1);
        let mut total = Totals::default();
        assert_eq!(rule("log_count").evaluate(&total), None);
        assert_eq!(rule("missing_logs").evaluate(&total), Some((true, 0.0)));
        total.adjust(&Minute { logs:3, ..Default::default() }, true);
        assert_eq!(rule("log_count").evaluate(&total), Some((false, 0.0)));
        assert_eq!(rule("missing_metrics").evaluate(&total), Some((true, 0.0)));
    }

    #[test]
    fn fleet_combines_denominators_and_bins_before_applying_thresholds() {
        let sample = |requests, errors, bin| {
            let mut histogram = vec![0; LATENCY_BOUNDS_MS.len()+1];
            histogram[bin] = requests;
            Minute { errors:Some(errors), requests:Some(requests), histogram, ..Default::default() }
        };
        let mut rows = BTreeMap::from([(0, sample(99, 1, 2))]);
        merge(&mut rows, BTreeMap::from([(0, sample(1, 1, 10))]));
        let mut total = Totals::default();
        total.adjust(&rows[&0], true);
        assert_eq!(rule("error_percent").evaluate(&total), Some((true, 2.0)));
        assert_eq!(rule("latency_p99_ms").evaluate(&total), Some((true, 5.0)));
        total.adjust(&rows[&0], false);
        assert_eq!(rule("latency_p99_ms").evaluate(&total), None);
        assert_eq!(rule("error_percent").evaluate(&total), None);
        total.adjust(&sample(1, 0, 10), true);
        assert_eq!(rule("latency_p99_ms").evaluate(&total), Some((true, 2500.0)));
    }
}
