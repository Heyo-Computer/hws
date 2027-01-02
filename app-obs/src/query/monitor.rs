//! Sparse, half-open minute buckets for one stored deployment at a time.
use super::search::Search;
use super::*;
use crate::namespaces::Target;
use crate::store::schema::LATENCY_BOUNDS_MS;
use futures_util::StreamExt;

const MINUTE: i64 = 60_000;

#[derive(Default, Clone, Debug, Serialize, serde::Deserialize)]
pub struct Minute {
    pub logs: u64,
    pub matches: u64,
    pub metrics: u64,
    pub requests: Option<u64>,
    pub errors: Option<u64>,
    pub cpu_sum: f64,
    pub cpu_count: u64,
    pub memory_sum: f64,
    pub memory_count: u64,
    pub ready: Option<f64>,
    pub histogram: Vec<u64>,
}

impl Engine {
    pub(crate) async fn monitor(
        &self,
        window: Window,
        target: &Target,
        instance: &str,
        search: Option<&Search>,
        metric: &str,
    ) -> Result<BTreeMap<i64, Minute>, QueryError> {
        check_deployment(&target.deployment)
            .map_err(|_| QueryError::BadDeployment(target.deployment.clone()))?;
        let logs = match metric {
            "log_count" | "log_rate" | "heartbeat" | "missing_logs" => true,
            "missing_metrics" | "requests_per_second" | "error_percent" | "cpu_percent"
            | "memory_bytes" | "ready" | "healthy" | "latency_p99_ms" => false,
            _ => return Err(DataFusionError::Plan(format!("unknown monitor metric {metric}")).into()),
        };
        let counters = matches!(metric, "requests_per_second" | "error_percent" | "latency_p99_ms");
        let _permit = self.permit()?;
        self.deadline(async {
            let table = if logs { Table::Logs } else { Table::Metrics };
            let mut scan = window;
            if counters {
                scan.from -= ChronoDuration::milliseconds(MINUTE);
            }
            let mut filter = scan_filter(scan, Some(&target.deployment), logs)
                .and(col("ts").lt(lit(utc_millis(window.end_ms()))))
                .and(namespace_filter(&target.namespace));
            if logs {
                filter = filter.and(target_filter(target));
            }
            if !instance.is_empty() {
                filter = filter.and(col("backend").eq(lit(instance.to_owned())));
            } else if !logs {
                // Pool samples already include VM usage. Never sum both levels.
                filter = filter.and(col("backend").is_null());
            }
            let mut df = self.ctx.table(table.name()).await?.filter(filter)?;
            if logs && search.is_some() {
                df = df.with_column("level", effective_level())?;
            } else if logs || metric == "missing_metrics" {
                df = df.select_columns(&["ts"])?;
            } else {
                df = match metric {
                    "latency_p99_ms" => df.select_columns(&["ts", "latency_count", "latency_buckets"]),
                    "error_percent" => df.select_columns(&["ts", "requests_total", "errors_total"]),
                    "requests_per_second" => df.select_columns(&["ts", "requests_total"]),
                    _ => df.select_columns(&["ts", metric]),
                }?;
                if counters || matches!(metric, "ready" | "healthy") {
                    df = df.sort(vec![col("ts").sort(true, true)])?;
                }
            }

            let mut minutes = BTreeMap::<i64, Minute>::new();
            let mut previous = None;
            let mut ready_count = 0u64;
            let mut stream = df.execute_stream().await?;
            while let Some(batch) = stream.next().await {
                let batch = batch?;
                for row in 0..batch.num_rows() {
                    if row % 256 == 0 {
                        tokio::task::yield_now().await;
                    }
                    let Some(ts) = millis_at(&batch, "ts", row) else { continue };
                    let key = ts.div_euclid(MINUTE) * MINUTE;
                    if logs {
                        let minute = minutes.entry(key).or_default();
                        minute.logs += 1;
                        if search.is_none_or(|s| s.matches_row(&batch, row, target)) {
                            minute.matches += 1;
                        }
                        continue;
                    }

                    let sample = counters.then(|| Counters::read(&batch, row, ts));
                    if ts < window.start_ms() {
                        previous = sample;
                        continue;
                    }
                    let minute = minutes.entry(key).or_default();
                    minute.metrics += 1;
                    if let Some(curr) = sample {
                        if let Some(prev) = &previous {
                            curr.accumulate(prev, minute, metric)?;
                        }
                        previous = Some(curr);
                        continue;
                    }
                    let Some(value) = number_at(&batch, metric, row).filter(|v| v.is_finite()) else {
                        continue;
                    };
                    match metric {
                        "cpu_percent" => {
                            minute.cpu_sum += value;
                            minute.cpu_count += 1;
                        }
                        "memory_bytes" => {
                            minute.memory_sum += value;
                            minute.memory_count += 1;
                        }
                        "ready" | "healthy" => {
                            if minute.ready.is_none() {
                                ready_count = 0;
                            }
                            ready_count += 1;
                            let mean = minute.ready.unwrap_or_default();
                            minute.ready = Some(mean + (value - mean) / ready_count as f64);
                        }
                        _ => {}
                    }
                }
            }
            Ok(minutes)
        })
        .await
    }
}

struct Counters {
    ts: i64,
    requests: Option<u64>,
    errors: Option<u64>,
    bins: Option<Vec<u64>>,
}

impl Counters {
    fn read(batch: &RecordBatch, row: usize, ts: i64) -> Self {
        // Preserve exact deltas even once cumulative totals exceed 2^53.
        let total = |name| {
            let values = batch.column_by_name(name)?.as_any().downcast_ref::<UInt64Array>()?;
            values.is_valid(row).then(|| values.value(row))
        };
        let bins = string_at(batch, "latency_buckets", row)
            .and_then(|s| serde_json::from_str::<Vec<u64>>(s).ok())
            .filter(|bins| {
                bins.len() == LATENCY_BOUNDS_MS.len() + 1
                    && bins.iter().copied().try_fold(0u64, u64::checked_add)
                        .is_some_and(|sum| Some(sum) == total("latency_count"))
            });
        Self { ts, requests: total("requests_total"), errors: total("errors_total"), bins }
    }

    // Attribute each interval to its right endpoint. A reset or stale baseline
    // loses just that interval; the current sample becomes the next baseline.
    fn accumulate(&self, prev: &Self, minute: &mut Minute, metric: &str) -> Result<(), DataFusionError> {
        if !(1..=MINUTE).contains(&(self.ts - prev.ts)) {
            return Ok(());
        }
        let add = |a: u64, b: u64| {
            a.checked_add(b).ok_or_else(|| DataFusionError::Execution("monitor counter overflow".into()))
        };
        if metric == "latency_p99_ms" {
            let (Some(before), Some(after)) = (&prev.bins, &self.bins) else { return Ok(()) };
            if before.iter().zip(after).any(|(a, b)| b < a) {
                return Ok(());
            }
            minute.histogram.resize(after.len(), 0);
            for (bin, (a, b)) in minute.histogram.iter_mut().zip(before.iter().zip(after)) {
                *bin = add(*bin, b - a)?;
            }
        } else if let Some(requests) = self.requests.zip(prev.requests).and_then(|(b, a)| b.checked_sub(a)) {
            if metric == "error_percent" {
                // Only include a denominator if the numerator covers the same interval.
                let Some(errors) = self.errors.zip(prev.errors).and_then(|(b, a)| b.checked_sub(a))
                    .filter(|&errors| errors <= requests) else { return Ok(()) };
                minute.errors = Some(add(minute.errors.unwrap_or_default(), errors)?);
            }
            minute.requests = Some(add(minute.requests.unwrap_or_default(), requests)?);
        }
        Ok(())
    }
}
