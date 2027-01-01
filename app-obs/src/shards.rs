//! Fleet-wide answers from per-host collectors.
//!
//! With `APP_OBS_SCOPE=host` every fleet member runs its own app-obs, and
//! each one holds only what ran on its host. A query is answered by whichever
//! collector receives it: its own part from its own store, and every other
//! live member's part through app-lb's `GET /fleet/obs/<member>/<path>`, which
//! forwards one hop to that member and reads its app-obs on loopback. No
//! app-obs listens beyond loopback, and none needs to know where another one
//! is.
//!
//! A part asked of a peer carries `shard=local`, so the peer answers from its
//! own store and never fans out in turn.
//!
//! A member that is down, times out or answers with an error is named in the
//! answer's `missing`, which makes it `partial`; the query itself never fails
//! for it. A member that answers `404` simply has nothing for that query.
//!
//! The merge rules live here as pure functions:
//! - **Log lines:** newest first across all parts, cut to the page size. Each
//!   part returns its own newest `limit` lines before the same `before`
//!   cursor, so the merged page is exact, and the next page's cursor (the
//!   oldest line returned, inclusive) works across every member.
//! - **Metric buckets:** joined on the bucket start, which is anchored at the
//!   epoch, so the same window gives the same buckets everywhere. Rates,
//!   counts, CPU and memory add up. Mean latency and p50 are averaged,
//!   weighted by request rate; p90 and p99 take the highest member's value.
//!   Percentiles cannot be combined exactly without histograms, so the fleet
//!   figure for them is an approximation.
//! - **Log volume:** lines and errors add up per bucket.

use crate::query::{LogBucket, LogRow, MetricBucket};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::RwLock;
use std::time::Duration;

/// The query parameter that marks a part asked of a peer.
pub const SHARD_PARAM: &str = "shard";
pub const SHARD_LOCAL: &str = "local";

/// Whether a request's query string asks for this member's part only.
pub fn is_local_only(query: Option<&str>) -> bool {
    query.is_some_and(|q| {
        q.split('&')
            .any(|pair| pair.split_once('=') == Some((SHARD_PARAM, SHARD_LOCAL)))
    })
}

/// The fleet's members as this collector's app-lb last reported them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members {
    /// This member's own name. Empty until the first answer.
    pub this_host: String,
    /// Live members other than this one: asked for their part.
    pub peers: Vec<String>,
    /// Members the fleet knows but that are not live: not asked, and always
    /// named as missing.
    pub down: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct FleetHosts {
    this_host: String,
    #[serde(default)]
    hosts: Vec<FleetHost>,
}

#[derive(Debug, Deserialize)]
struct FleetHost {
    host: String,
    #[serde(default)]
    live: bool,
}

impl Members {
    fn from_answer(answer: FleetHosts) -> Self {
        let mut peers = Vec::new();
        let mut down = Vec::new();
        for h in answer.hosts {
            if h.host == answer.this_host {
                continue;
            }
            if h.live {
                peers.push(h.host)
            } else {
                down.push(h.host)
            }
        }
        peers.sort();
        peers.dedup();
        down.sort();
        down.dedup();
        Self {
            this_host: answer.this_host,
            peers,
            down,
        }
    }
}

/// What the peers said about one query.
#[derive(Debug)]
pub struct Gathered<T> {
    /// Each answering member's part, in member order.
    pub parts: Vec<(String, T)>,
    /// Members whose part is not in this answer, with why.
    pub missing: Vec<String>,
}

/// Reaches every other fleet member's app-obs through this host's app-lb.
pub struct Shards {
    client: reqwest::Client,
    applb_base: String,
    auth: Option<(String, String)>,
    token: Option<String>,
    members: RwLock<Members>,
}

impl Shards {
    pub fn new(
        applb_url: &str,
        user: Option<String>,
        password: Option<String>,
        token: Option<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            applb_base: applb_url.trim_end_matches('/').to_string(),
            auth: password.map(|p| (user.unwrap_or_else(|| "admin".into()), p)),
            token,
            members: RwLock::new(Members::default()),
        }
    }

    pub fn members(&self) -> Members {
        self.members.read().unwrap().clone()
    }

    /// A request to this collector's app-lb, at `path`, with its credentials.
    pub fn applb(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.authorize(
            self.client
                .request(method, format!("{}{path}", self.applb_base)),
        )
    }

    fn get(&self, url: String) -> reqwest::RequestBuilder {
        self.authorize(self.client.get(url))
    }

    /// The service token when there is one, else Basic: every request to
    /// app-lb, the fleet alert routes included, carries the same credential.
    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(token) = &self.token {
            request.bearer_auth(token)
        } else if let Some((user, password)) = &self.auth {
            request.basic_auth(user, Some(password))
        } else {
            request
        }
    }

    /// Ask app-lb who the members are. A failure keeps the last answer: a
    /// blip in app-lb must not make every peer look gone. An app-lb outside a
    /// fleet answers `404`, which leaves no peers.
    pub async fn refresh(&self) {
        let url = format!("{}/fleet-hosts", self.applb_base);
        let response = match self.get(url.clone()).send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(%url, error = %e, "fleet member list unavailable; keeping the last one");
                return;
            }
        };
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            *self.members.write().unwrap() = Members::default();
            return;
        }
        let answer = match response.error_for_status() {
            Ok(r) => r.json::<FleetHosts>().await,
            Err(e) => {
                tracing::warn!(%url, error = %e, "fleet member list unavailable; keeping the last one");
                return;
            }
        };
        match answer {
            Ok(answer) => {
                let members = Members::from_answer(answer);
                let mut current = self.members.write().unwrap();
                if *current != members {
                    tracing::info!(this_host = %members.this_host, peers = ?members.peers, down = ?members.down, "fleet members");
                    *current = members;
                }
            }
            Err(e) => {
                tracing::warn!(%url, error = %e, "unreadable fleet member list; keeping the last one")
            }
        }
    }

    /// Refresh the member list every `every` until the process ends.
    pub async fn run(self: std::sync::Arc<Self>, every: Duration) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.refresh().await;
        }
    }

    /// Ask every live peer for its part of `path?query`, at once.
    pub async fn gather<T: DeserializeOwned>(
        &self,
        path: &str,
        query: Option<&str>,
    ) -> Gathered<T> {
        let members = self.members();
        let query = match query.filter(|q| !q.is_empty()) {
            Some(q) => format!("{q}&{SHARD_PARAM}={SHARD_LOCAL}"),
            None => format!("{SHARD_PARAM}={SHARD_LOCAL}"),
        };
        let mut asks = Vec::new();
        for member in &members.peers {
            let url = format!("{}/fleet/obs/{member}{path}?{query}", self.applb_base);
            let request = self.get(url);
            asks.push((
                member.clone(),
                tokio::spawn(async move {
                    match request.send().await {
                        Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => Ok(None),
                        Ok(r) if r.status().is_success() => r
                            .json::<serde_json::Value>()
                            .await
                            .map(Some)
                            .map_err(|e| format!("unreadable answer: {e}")),
                        Ok(r) => Err(format!("HTTP {}", r.status().as_u16())),
                        Err(e) if e.is_timeout() => Err("timed out".to_string()),
                        Err(e) => Err(e.to_string()),
                    }
                }),
            ));
        }
        let mut parts = Vec::new();
        let mut missing: Vec<String> = members
            .down
            .iter()
            .map(|m| format!("{m} (not live)"))
            .collect();
        for (member, ask) in asks {
            let outcome = match ask.await {
                Ok(Ok(Some(value))) => serde_json::from_value::<T>(value)
                    .map(Some)
                    .map_err(|e| format!("unreadable answer: {e}")),
                Ok(other) => other.map(|_| None),
                Err(e) => Err(format!("query task failed: {e}")),
            };
            match outcome {
                Ok(Some(part)) => parts.push((member, part)),
                Ok(None) => {}
                Err(why) => {
                    tracing::warn!(%member, %path, error = %why, "a fleet member's part is missing from a query");
                    missing.push(format!("{member} ({why})"));
                }
            }
        }
        Gathered { parts, missing }
    }
}

// ---- merging ---------------------------------------------------------------

fn sum(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a + b),
        (a, b) => a.or(b),
    }
}

fn max(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// A mean of `values`, weighted by request rate where every one has a rate
/// above zero, plain otherwise. `None` when no part reported the measure.
fn weighted(values: &[(Option<f64>, Option<f64>)]) -> Option<f64> {
    let present: Vec<(f64, Option<f64>)> = values
        .iter()
        .filter_map(|(v, w)| v.map(|v| (v, *w)))
        .collect();
    if present.is_empty() {
        return None;
    }
    let weights: Option<Vec<f64>> = present
        .iter()
        .map(|(_, w)| w.filter(|w| *w > 0.0))
        .collect();
    match weights {
        Some(ws) => {
            let total: f64 = ws.iter().sum();
            Some(
                present
                    .iter()
                    .zip(&ws)
                    .map(|((v, _), w)| v * w)
                    .sum::<f64>()
                    / total,
            )
        }
        None => Some(present.iter().map(|(v, _)| v).sum::<f64>() / present.len() as f64),
    }
}

/// Every part's metric series as one, joined on bucket start.
pub fn merge_metric_buckets(parts: Vec<Vec<MetricBucket>>) -> Vec<MetricBucket> {
    let mut by_t: BTreeMap<i64, Vec<MetricBucket>> = BTreeMap::new();
    for part in parts {
        for bucket in part {
            by_t.entry(bucket.t).or_default().push(bucket);
        }
    }
    by_t.into_iter()
        .map(|(t, buckets)| {
            let mut out = MetricBucket {
                t,
                ..Default::default()
            };
            let latency: Vec<_> = buckets
                .iter()
                .map(|b| (b.mean_latency_ms, b.requests_per_sec))
                .collect();
            let p50: Vec<_> = buckets
                .iter()
                .map(|b| (b.p50_ms, b.requests_per_sec))
                .collect();
            for b in &buckets {
                out.requests_per_sec = sum(out.requests_per_sec, b.requests_per_sec);
                out.errors_per_sec = sum(out.errors_per_sec, b.errors_per_sec);
                out.cpu_percent = sum(out.cpu_percent, b.cpu_percent);
                out.memory_bytes = sum(out.memory_bytes, b.memory_bytes);
                out.in_flight = sum(out.in_flight, b.in_flight);
                out.ready = sum(out.ready, b.ready);
                out.pending = sum(out.pending, b.pending);
                out.draining = sum(out.draining, b.draining);
                out.p90_ms = max(out.p90_ms, b.p90_ms);
                out.p99_ms = max(out.p99_ms, b.p99_ms);
            }
            out.mean_latency_ms = weighted(&latency);
            out.p50_ms = weighted(&p50);
            out
        })
        .collect()
}

/// Every part's log volume as one, joined on bucket start.
pub fn merge_log_buckets(parts: Vec<Vec<LogBucket>>) -> Vec<LogBucket> {
    let mut by_t: BTreeMap<i64, LogBucket> = BTreeMap::new();
    for part in parts {
        for b in part {
            let e = by_t.entry(b.t).or_insert(LogBucket {
                t: b.t,
                lines: 0,
                errors: 0,
            });
            e.lines += b.lines;
            e.errors += b.errors;
        }
    }
    by_t.into_values().collect()
}

/// Every part's newest lines as one page of at most `limit`, newest first.
///
/// `parts` are this member's first, then the peers' in member order, each
/// tagged with the member it came from; a line that names no host is given
/// its member's name. Lines with the same timestamp keep that order, so the
/// page is the same however often it is asked for.
pub fn merge_log_rows(parts: Vec<(String, Vec<LogRow>)>, limit: usize) -> Vec<LogRow> {
    let mut rows: Vec<LogRow> = parts
        .into_iter()
        .flat_map(|(member, rows)| {
            rows.into_iter().map(move |mut r| {
                if r.host.is_none() && !member.is_empty() {
                    r.host = Some(member.clone());
                }
                r
            })
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.ts));
    rows.truncate(limit);
    rows
}

/// The next page's cursor for a merged page: the oldest line's timestamp
/// when the page filled up, as a single member's page does.
pub fn next_before(rows: &[LogRow], limit: usize) -> Option<i64> {
    (rows.len() >= limit)
        .then(|| rows.last().map(|r| r.ts))
        .flatten()
}

#[cfg(test)]
mod tests {

    #[test]
    fn fleet_alert_requests_carry_the_service_token() {
        let shards = Shards::new(
            "http://127.0.0.1:9090",
            None,
            Some("pw".into()),
            Some("applb_x".into()),
            Duration::from_secs(1),
        );
        let request = shards
            .applb(reqwest::Method::POST, "/fleet/obs-alerts-lease")
            .build()
            .unwrap();
        assert_eq!(request.headers()["authorization"], "Bearer applb_x");

        let basic = Shards::new(
            "http://x",
            None,
            Some("pw".into()),
            None,
            Duration::from_secs(1),
        );
        let request = basic
            .applb(reqwest::Method::GET, "/fleet/obs-alerts")
            .build()
            .unwrap();
        assert_eq!(request.headers()["authorization"], "Basic YWRtaW46cHc=");
    }

    use super::*;

    fn row(ts: i64, message: &str) -> LogRow {
        LogRow {
            namespace: None,
            service: None,
            environment: None,
            region: None,
            correlation: Default::default(),
            ts,
            level: None,
            source: "stdout".into(),
            message: message.into(),
            backend: Some("sb-1".into()),
            host: None,
            fields: None,
        }
    }

    fn bucket(t: i64) -> MetricBucket {
        MetricBucket {
            t,
            ..Default::default()
        }
    }

    #[test]
    fn a_merged_page_is_the_newest_lines_across_members() {
        let us5 = vec![row(90, "a"), row(70, "b"), row(50, "c")];
        let us4 = vec![row(80, "d"), row(70, "e"), row(10, "f")];
        let page = merge_log_rows(vec![("us5".into(), us5), ("us4".into(), us4)], 4);
        let got: Vec<_> = page
            .iter()
            .map(|r| (r.ts, r.message.as_str(), r.host.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                (90, "a", Some("us5")),
                (80, "d", Some("us4")),
                (70, "b", Some("us5")),
                (70, "e", Some("us4"))
            ]
        );
        assert_eq!(next_before(&page, 4), Some(70));
        // A short page is the end of the data.
        assert_eq!(next_before(&page[..3], 4), None);
    }

    #[test]
    fn paging_through_a_merged_stream_matches_one_combined_store() {
        // Two members' lines, interleaved and with timestamp collisions.
        let us5: Vec<LogRow> = (0..40)
            .map(|i| row(1000 - i * 7, &format!("us5-{i}")))
            .collect();
        let us4: Vec<LogRow> = (0..30)
            .map(|i| row(1000 - i * 9, &format!("us4-{i}")))
            .collect();
        let page_of = |rows: &[LogRow], before: Option<i64>, limit: usize| -> Vec<LogRow> {
            rows.iter()
                .filter(|r| before.is_none_or(|b| r.ts <= b))
                .take(limit)
                .cloned()
                .collect()
        };
        let mut combined: Vec<LogRow> = us5.iter().chain(&us4).cloned().collect();
        combined.sort_by_key(|r| std::cmp::Reverse(r.ts));

        let limit = 8;
        let mut before = None;
        let mut seen: Vec<String> = Vec::new();
        loop {
            let page = merge_log_rows(
                vec![
                    ("us5".into(), page_of(&us5, before, limit)),
                    ("us4".into(), page_of(&us4, before, limit)),
                ],
                limit,
            );
            for r in &page {
                // The cursor is inclusive: the caller drops what it already has.
                if !seen.contains(&r.message) {
                    seen.push(r.message.clone());
                }
            }
            match next_before(&page, limit) {
                Some(b) => before = Some(b),
                None => break,
            }
            assert!(seen.len() <= combined.len());
        }
        let mut expected: Vec<String> = combined.iter().map(|r| r.message.clone()).collect();
        expected.sort();
        seen.sort();
        assert_eq!(seen, expected, "every line exactly once across all pages");
    }

    #[test]
    fn metric_buckets_add_rates_and_counts_and_weight_latency() {
        let mut a = bucket(60_000);
        a.requests_per_sec = Some(3.0);
        a.errors_per_sec = Some(1.0);
        a.mean_latency_ms = Some(10.0);
        a.p50_ms = Some(10.0);
        a.p99_ms = Some(50.0);
        a.ready = Some(2.0);
        let mut b = bucket(60_000);
        b.requests_per_sec = Some(1.0);
        b.mean_latency_ms = Some(30.0);
        b.p50_ms = Some(30.0);
        b.p99_ms = Some(90.0);
        b.ready = Some(1.0);
        let only_b = bucket(120_000);
        let merged = merge_metric_buckets(vec![vec![a], vec![b, only_b]]);
        assert_eq!(merged.len(), 2);
        let m = &merged[0];
        assert_eq!(m.t, 60_000);
        assert_eq!(m.requests_per_sec, Some(4.0));
        assert_eq!(m.errors_per_sec, Some(1.0));
        assert_eq!(m.ready, Some(3.0));
        // (10*3 + 30*1) / 4
        assert_eq!(m.mean_latency_ms, Some(15.0));
        assert_eq!(m.p50_ms, Some(15.0));
        assert_eq!(m.p99_ms, Some(90.0));
        // Not reported anywhere stays not reported.
        assert_eq!(m.cpu_percent, None);
        assert_eq!(merged[1].t, 120_000);
    }

    #[test]
    fn latency_without_request_rates_is_a_plain_mean() {
        let mut a = bucket(0);
        a.p50_ms = Some(10.0);
        let mut b = bucket(0);
        b.p50_ms = Some(20.0);
        b.requests_per_sec = Some(0.0);
        assert_eq!(
            merge_metric_buckets(vec![vec![a], vec![b]])[0].p50_ms,
            Some(15.0)
        );
    }

    #[test]
    fn log_volume_adds_up_per_bucket() {
        let merged = merge_log_buckets(vec![
            vec![
                LogBucket {
                    t: 0,
                    lines: 3,
                    errors: 1,
                },
                LogBucket {
                    t: 60,
                    lines: 1,
                    errors: 0,
                },
            ],
            vec![LogBucket {
                t: 0,
                lines: 2,
                errors: 2,
            }],
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!((merged[0].lines, merged[0].errors), (5, 3));
        assert_eq!((merged[1].lines, merged[1].errors), (1, 0));
    }

    #[test]
    fn only_shard_local_marks_a_peer_part() {
        assert!(is_local_only(Some("window=1h&shard=local")));
        assert!(!is_local_only(Some("window=1h")));
        assert!(!is_local_only(Some("shard=fleet")));
        assert!(!is_local_only(None));
    }

    #[test]
    fn members_are_the_live_others_and_the_rest_are_down() {
        let answer: FleetHosts = serde_json::from_value(serde_json::json!({
            "this_host": "us5",
            "hosts": [
                {"host": "us1", "live": true},
                {"host": "us4", "live": true},
                {"host": "us5", "live": true},
                {"host": "us6", "live": false},
            ],
        }))
        .unwrap();
        let m = Members::from_answer(answer);
        assert_eq!(m.this_host, "us5");
        assert_eq!(m.peers, ["us1", "us4"]);
        assert_eq!(m.down, ["us6"]);
    }
}
