//! Reading app-lb's security findings back out.
//!
//! The table holds *snapshots*: app-lb ships a finding when it is raised and
//! again as repeats fold into it, each time with a higher `seq` and `count`.
//! There are two ways to read that, and they want different things:
//!
//! - **The list** collapses each finding to its newest snapshot in the range,
//!   which is what a person or an agent triaging "what happened in the last
//!   hour" wants. Newest first, paged backward with `before`.
//! - **The feed** returns every snapshot in the order app-obs learned of it,
//!   which is what an agent polling for "anything new since I last looked"
//!   wants. Paged forward with an `after` cursor.
//!
//! # Why the feed lags
//!
//! A snapshot is queryable only once its partition flushes, and partitions
//! flush independently. A cursor that simply advanced to the newest row seen
//! could step past a row that was ingested earlier but flushed later, and that
//! row would never be returned. So the feed only returns rows ingested at least
//! [`FEED_SETTLE_MS`] ago, by which time every partition has flushed; the cost
//! is that an agent hears about a finding up to that long after it happened.
//! Delivery is at-least-once: a consumer keys on `(event_id, seq)`.

use super::{Engine, QueryError, Window, millis_at, namespace_filter, number_at, string_at};
use crate::store::schema::{SEVERITIES, Table};
use chrono::{TimeZone, Utc};
use datafusion::prelude::{Expr, col, lit};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// How long after ingest a snapshot is certainly on disk: the writer holds a
/// security partition up to [`crate::store::writer::SECURITY_FLUSH`], checks
/// on a tick of the same length, and the margin covers the write itself.
pub const FEED_SETTLE_MS: i64 = 2 * crate::store::writer::SECURITY_FLUSH.as_millis() as i64 + 5_000;

/// Most snapshots one list or summary request will read before collapsing. The
/// table's volume is bounded by app-lb's alert ceiling, so this is generous;
/// reaching it is reported as `truncated` rather than hidden.
pub const SCAN_CAP: usize = 20_000;

/// Most findings one request returns.
pub const MAX_SECURITY_LIMIT: usize = 1000;

/// Which findings to return.
#[derive(Debug, Clone, Default)]
pub struct SecurityFilter {
    pub namespace: Option<String>,
    pub deployment: Option<String>,
    /// Minimum severity rank, 0 (info) to 4 (critical).
    pub min_severity: Option<u32>,
    /// A rule name or a prefix of one: `auth.` matches every auth finding.
    pub rule: Option<String>,
    /// Bot class, e.g. `ai-crawler`.
    pub class: Option<String>,
    pub client: Option<String>,
    pub limit: usize,
}

/// The automated client a `bot.*` finding is about.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BotView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
}

/// One snapshot of a finding, as the API returns it.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityEvent {
    pub event_id: String,
    pub seq: u64,
    /// The newest occurrence folded in, epoch milliseconds UTC.
    pub ts: i64,
    pub first_ts: i64,
    /// When app-obs received this snapshot.
    pub ingested_ts: i64,
    /// `None` for a finding app-lb could not attribute to a deployment.
    pub deployment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub rule: String,
    pub severity: String,
    pub title: String,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub technique: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot: Option<BotView>,
    /// The app-lb host that raised it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The normalized ECS event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs: Option<serde_json::Value>,
}

/// A feed position: everything at or before it has been returned.
///
/// `ingested` alone is not enough, because one ingest batch stamps every row
/// with the same millisecond; the `(event_id, seq)` tie-break is what lets a
/// page end in the middle of a batch. An empty `event_id` means "strictly
/// after `ingested`", which is where a page that drained the settled rows
/// leaves the cursor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cursor {
    pub ingested: i64,
    pub event_id: String,
    pub seq: u64,
}

impl Cursor {
    /// `<ms>` or `<ms>:<event_id>:<seq>`. Anything else is refused rather than
    /// guessed at: a cursor misread as "the beginning" replays a month.
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.splitn(3, ':');
        let ingested = parts.next()?.parse().ok()?;
        match (parts.next(), parts.next()) {
            (None, None) => Some(Self {
                ingested,
                ..Self::default()
            }),
            (Some(id), Some(seq)) if !id.is_empty() && is_event_id(id) => Some(Self {
                ingested,
                event_id: id.to_string(),
                seq: seq.parse().ok()?,
            }),
            _ => None,
        }
    }

    pub fn encode(&self) -> String {
        if self.event_id.is_empty() {
            self.ingested.to_string()
        } else {
            format!("{}:{}:{}", self.ingested, self.event_id, self.seq)
        }
    }

    fn of(e: &SecurityEvent) -> Self {
        Self {
            ingested: e.ingested_ts,
            event_id: e.event_id.clone(),
            seq: e.seq,
        }
    }

    /// Rows strictly after this position.
    fn after_expr(&self) -> Expr {
        let ms = lit(super::utc_millis(self.ingested));
        if self.event_id.is_empty() {
            return col("ingested").gt(ms);
        }
        col("ingested")
            .gt(ms.clone())
            .or(col("ingested").eq(ms).and(
                col("event_id")
                    .gt(lit(self.event_id.clone()))
                    .or(col("event_id")
                        .eq(lit(self.event_id.clone()))
                        .and(col("seq").gt(lit(self.seq)))),
            ))
    }
}

/// The characters an event id may hold. app-lb sends hex; a legacy id has a
/// `legacy-` prefix. Kept narrow so a cursor cannot carry a `:` of its own.
fn is_event_id(id: &str) -> bool {
    id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// One page of the feed.
#[derive(Debug, Serialize)]
pub struct FeedPage {
    pub events: Vec<SecurityEvent>,
    /// Pass back as `after` for the next page. Always set: an empty page
    /// still advances it to the settled edge.
    pub next_after: String,
    /// More settled rows are waiting; ask again immediately.
    pub more: bool,
    /// Rows ingested after this were not considered yet. See the module docs.
    pub settled_to: i64,
}

/// One page of the list.
#[derive(Debug, Serialize)]
pub struct ListPage {
    pub events: Vec<SecurityEvent>,
    /// Pass back as `before` for the next page, or `None` at the end.
    /// Inclusive, like the logs route: drop findings you already have.
    pub next_before_ms: Option<i64>,
    /// The scan hit [`SCAN_CAP`]; narrow the range or the filters.
    pub truncated: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct RuleCount {
    pub rule: String,
    pub severity: String,
    /// Distinct findings.
    pub events: u64,
    /// Occurrences folded into them.
    pub occurrences: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct ClientCount {
    pub client: String,
    pub events: u64,
    pub occurrences: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub events: u64,
    pub occurrences: u64,
    /// Distinct findings per severity, lowest first.
    pub by_severity: BTreeMap<String, u64>,
    /// Most findings first.
    pub by_rule: Vec<RuleCount>,
    /// The ten clients behind the most findings.
    pub top_clients: Vec<ClientCount>,
    pub truncated: bool,
}

impl Engine {
    /// The newest snapshot of each finding in the window, newest first.
    pub async fn security_list(
        &self,
        window: Window,
        filter: &SecurityFilter,
        before_ms: Option<i64>,
    ) -> Result<ListPage, QueryError> {
        let limit = filter.limit.clamp(1, MAX_SECURITY_LIMIT);
        let (mut events, truncated) = self.security_latest(window, filter).await?;
        if let Some(before) = before_ms {
            events.retain(|e| e.ts <= before);
        }
        let more = events.len() > limit;
        events.truncate(limit);
        Ok(ListPage {
            next_before_ms: more.then(|| events.last().map(|e| e.ts)).flatten(),
            events,
            truncated,
        })
    }

    /// Counts over the newest snapshot of each finding in the window.
    pub async fn security_summary(
        &self,
        window: Window,
        filter: &SecurityFilter,
    ) -> Result<Summary, QueryError> {
        let (events, truncated) = self.security_latest(window, filter).await?;
        Ok(summarize(&events, truncated))
    }

    /// Every snapshot ingested after `cursor` and at least [`FEED_SETTLE_MS`]
    /// ago, in ingest order.
    pub async fn security_feed(
        &self,
        cursor: &Cursor,
        filter: &SecurityFilter,
        now_ms: i64,
    ) -> Result<FeedPage, QueryError> {
        let limit = filter.limit.clamp(1, MAX_SECURITY_LIMIT);
        let settled = now_ms - FEED_SETTLE_MS;
        if cursor.ingested >= settled {
            return Ok(FeedPage {
                events: Vec::new(),
                next_after: cursor.encode(),
                more: false,
                settled_to: settled,
            });
        }
        // `ts` and `ingested` differ by transit time; an hour of slack keeps
        // the partition pruning from ever excluding a row the cursor admits.
        let window = Window {
            from: at(cursor.ingested - 3_600_000),
            to: at(now_ms),
        };
        let mut events = self
            .security_scan(
                window,
                filter,
                vec![
                    cursor.after_expr(),
                    col("ingested").lt_eq(lit(super::utc_millis(settled))),
                ],
                vec![
                    col("ingested").sort(true, true),
                    col("event_id").sort(true, true),
                    col("seq").sort(true, true),
                ],
                limit + 1,
            )
            .await?;
        let more = events.len() > limit;
        events.truncate(limit);
        let next = match (more, events.last()) {
            (true, Some(last)) => Cursor::of(last),
            // Drained: everything settled has been returned, so the next page
            // starts strictly after the settled edge.
            _ => Cursor {
                ingested: settled,
                ..Cursor::default()
            },
        };
        Ok(FeedPage {
            events,
            next_after: next.encode(),
            more,
            settled_to: settled,
        })
    }

    /// The window's snapshots collapsed to the newest of each finding, newest
    /// first, and whether the scan was cut short.
    async fn security_latest(
        &self,
        window: Window,
        filter: &SecurityFilter,
    ) -> Result<(Vec<SecurityEvent>, bool), QueryError> {
        let rows = self
            .security_scan(
                window,
                filter,
                Vec::new(),
                vec![col("ts").sort(false, true), col("seq").sort(false, true)],
                SCAN_CAP,
            )
            .await?;
        let truncated = rows.len() >= SCAN_CAP;
        Ok((collapse(rows), truncated))
    }

    async fn security_scan(
        &self,
        window: Window,
        filter: &SecurityFilter,
        extra: Vec<Expr>,
        order: Vec<datafusion::logical_expr::SortExpr>,
        limit: usize,
    ) -> Result<Vec<SecurityEvent>, QueryError> {
        if let Some(d) = &filter.deployment {
            crate::store::partition::check_deployment(d)
                .map_err(|_| QueryError::BadDeployment(d.clone()))?;
        }
        let _permit = self.permit()?;
        let batches = self
            .deadline(async {
                let mut df =
                    self.ctx
                        .table(Table::Security.name())
                        .await?
                        .filter(super::scan_filter(
                            window,
                            filter.deployment.as_deref(),
                            false,
                        ))?;
                if let Some(ns) = &filter.namespace {
                    df = df.filter(namespace_filter(ns))?;
                }
                if let Some(min) = filter.min_severity {
                    df = df.filter(col("severity_rank").gt_eq(lit(min)))?;
                }
                // Caller-supplied text, compared as literals and never parsed.
                if let Some(rule) = &filter.rule {
                    df = df.filter(if rule.ends_with('.') {
                        datafusion::functions::expr_fn::starts_with(col("rule"), lit(rule.clone()))
                    } else {
                        col("rule").eq(lit(rule.clone()))
                    })?;
                }
                if let Some(class) = &filter.class {
                    df = df.filter(col("bot_class").eq(lit(class.clone())))?;
                }
                if let Some(client) = &filter.client {
                    df = df.filter(col("client").eq(lit(client.clone())))?;
                }
                for e in extra {
                    df = df.filter(e)?;
                }
                df.sort(order)?.limit(0, Some(limit))?.collect().await
            })
            .await?;

        let mut out = Vec::new();
        for batch in &batches {
            for row in 0..batch.num_rows() {
                if let Some(e) = event_at(batch, row) {
                    out.push(e);
                }
            }
        }
        Ok(out)
    }
}

fn at(ms: i64) -> chrono::DateTime<Utc> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
}

fn event_at(
    batch: &datafusion::arrow::record_batch::RecordBatch,
    row: usize,
) -> Option<SecurityEvent> {
    let s = |name: &str| string_at(batch, name, row).map(str::to_string);
    let deployment = s("deployment").filter(|d| !crate::namespaces::is_platform_id(d));
    let bot = BotView {
        agent: s("bot_agent"),
        class: s("bot_class"),
        verification: s("bot_verification"),
    };
    let bot = (bot.agent.is_some() || bot.class.is_some()).then_some(bot);
    Some(SecurityEvent {
        event_id: s("event_id")?,
        seq: number_at(batch, "seq", row).unwrap_or(1.0) as u64,
        ts: millis_at(batch, "ts", row)?,
        first_ts: millis_at(batch, "first", row)?,
        ingested_ts: millis_at(batch, "ingested", row)?,
        namespace: s("namespace").filter(|n| n != crate::store::schema::UNATTRIBUTED),
        deployment,
        rule: s("rule")?,
        severity: s("severity")?,
        title: s("title").unwrap_or_default(),
        count: number_at(batch, "count", row).unwrap_or(1.0) as u64,
        client: s("client"),
        path: s("path"),
        technique: s("technique"),
        bot,
        host: s("host"),
        ecs: string_at(batch, "fields", row).and_then(|f| serde_json::from_str(f).ok()),
    })
}

/// Keep the newest snapshot of each finding: the highest `seq`, which is also
/// the latest `ts`. Input order is preserved for the survivors, so rows sorted
/// newest first stay that way.
fn collapse(rows: Vec<SecurityEvent>) -> Vec<SecurityEvent> {
    let mut best: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<SecurityEvent> = Vec::new();
    for row in rows {
        match best.get(&row.event_id) {
            Some(&i) if out[i].seq >= row.seq => {}
            Some(&i) => out[i] = row,
            None => {
                best.insert(row.event_id.clone(), out.len());
                out.push(row);
            }
        }
    }
    out.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| a.event_id.cmp(&b.event_id)));
    out
}

fn summarize(events: &[SecurityEvent], truncated: bool) -> Summary {
    let mut summary = Summary {
        truncated,
        ..Summary::default()
    };
    for s in SEVERITIES {
        summary.by_severity.insert((*s).to_string(), 0);
    }
    let mut rules: BTreeMap<(String, String), RuleCount> = BTreeMap::new();
    let mut clients: BTreeMap<String, ClientCount> = BTreeMap::new();
    for e in events {
        summary.events += 1;
        summary.occurrences += e.count;
        *summary.by_severity.entry(e.severity.clone()).or_default() += 1;
        let r = rules
            .entry((e.rule.clone(), e.severity.clone()))
            .or_insert_with(|| RuleCount {
                rule: e.rule.clone(),
                severity: e.severity.clone(),
                ..RuleCount::default()
            });
        r.events += 1;
        r.occurrences += e.count;
        if let Some(client) = &e.client {
            let c = clients
                .entry(client.clone())
                .or_insert_with(|| ClientCount {
                    client: client.clone(),
                    ..ClientCount::default()
                });
            c.events += 1;
            c.occurrences += e.count;
        }
    }
    summary.by_rule = rules.into_values().collect();
    summary
        .by_rule
        .sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.rule.cmp(&b.rule)));
    let mut top: Vec<ClientCount> = clients.into_values().collect();
    top.sort_by(|a, b| {
        b.events
            .cmp(&a.events)
            .then_with(|| b.occurrences.cmp(&a.occurrences))
            .then_with(|| a.client.cmp(&b.client))
    });
    top.truncate(10);
    summary.top_clients = top;
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::schema::{Record, SecurityRecord};
    use crate::store::writer::Writer;
    use std::path::PathBuf;
    use std::time::Duration;

    /// 2026-07-28T17:34:56Z
    const TS: i64 = 1_785_260_096_000;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "app-obs-security-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id(),
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn snap(id: &str, seq: u64, ts: i64, ingested: i64, ns: &str, rule: &str) -> Record {
        Record::Security(SecurityRecord {
            ts_millis: ts,
            ingested_ms: ingested,
            first_ms: TS,
            event_id: id.into(),
            seq,
            deployment: if ns == "_" {
                "_lb".into()
            } else {
                "web".into()
            },
            rule: rule.into(),
            severity: "high".into(),
            severity_rank: 3,
            title: format!("{rule} from 203.0.113.9"),
            count: seq * 10,
            client: Some("203.0.113.9".into()),
            path: Some("/.env".into()),
            technique: Some("T1190".into()),
            fields: Some(r#"{"source.ip":"203.0.113.9"}"#.into()),
            namespace: Some(ns.into()),
            ..SecurityRecord::default()
        })
    }

    async fn engine(dir: &PathBuf, records: Vec<Record>) -> Engine {
        let mut writer = Writer::new(dir, 10_000, Duration::from_secs(3600));
        for r in records {
            writer.push(r).unwrap();
        }
        writer.flush_all().unwrap();
        Engine::new(dir, 2, Duration::from_secs(30)).await.unwrap()
    }

    fn filter() -> SecurityFilter {
        SecurityFilter {
            limit: 100,
            ..SecurityFilter::default()
        }
    }

    fn window() -> Window {
        Window {
            from: at(TS - 3_600_000),
            to: at(TS + 3_600_000),
        }
    }

    #[test]
    fn cursors_round_trip_and_refuse_garbage() {
        let c = Cursor {
            ingested: 42,
            event_id: "ab12".into(),
            seq: 3,
        };
        assert_eq!(Cursor::parse(&c.encode()), Some(c));
        assert_eq!(Cursor::parse("42").unwrap().ingested, 42);
        for bad in ["", "x", "42:", "42::3", "42:ab12", "42:a:b:c", "42:a b:1"] {
            assert_eq!(Cursor::parse(bad), None, "{bad:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_list_shows_each_finding_once_at_its_newest_snapshot() {
        let dir = tmpdir("collapse");
        let e = engine(
            &dir,
            vec![
                snap("aaa", 1, TS, TS, "team-a", "web.secret-probe"),
                snap(
                    "aaa",
                    2,
                    TS + 30_000,
                    TS + 31_000,
                    "team-a",
                    "web.secret-probe",
                ),
                snap(
                    "aaa",
                    3,
                    TS + 60_000,
                    TS + 61_000,
                    "team-a",
                    "web.secret-probe",
                ),
                snap(
                    "bbb",
                    1,
                    TS + 10_000,
                    TS + 10_000,
                    "team-a",
                    "auth.brute-force",
                ),
            ],
        )
        .await;
        let page = e.security_list(window(), &filter(), None).await.unwrap();
        assert_eq!(page.events.len(), 2);
        assert_eq!(page.events[0].event_id, "aaa");
        assert_eq!(page.events[0].seq, 3);
        assert_eq!(page.events[0].count, 30);
        assert_eq!(page.events[0].first_ts, TS);
        assert_eq!(page.events[0].deployment.as_deref(), Some("web"));
        assert_eq!(
            page.events[0].ecs.as_ref().unwrap()["source.ip"],
            "203.0.113.9"
        );
        assert_eq!(page.events[1].event_id, "bbb");
        assert!(!page.truncated);

        let summary = e.security_summary(window(), &filter()).await.unwrap();
        assert_eq!(summary.events, 2);
        assert_eq!(summary.occurrences, 40);
        assert_eq!(summary.by_severity["high"], 2);
        assert_eq!(summary.top_clients[0].client, "203.0.113.9");

        let auth = SecurityFilter {
            rule: Some("auth.".into()),
            ..filter()
        };
        let page = e.security_list(window(), &auth, None).await.unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].rule, "auth.brute-force");

        let exact = SecurityFilter {
            rule: Some("auth".into()),
            ..filter()
        };
        assert!(
            e.security_list(window(), &exact, None)
                .await
                .unwrap()
                .events
                .is_empty(),
            "a rule without a trailing dot is exact, not a prefix"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_namespace_never_sees_another_or_the_unattributed() {
        let dir = tmpdir("ns");
        let e = engine(
            &dir,
            vec![
                snap("aaa", 1, TS, TS, "team-a", "web.sqli"),
                snap("bbb", 1, TS, TS, "team-b", "web.sqli"),
                snap("ccc", 1, TS, TS, "_", "auth.brute-force"),
            ],
        )
        .await;
        let a = SecurityFilter {
            namespace: Some("team-a".into()),
            ..filter()
        };
        let page = e.security_list(window(), &a, None).await.unwrap();
        assert_eq!(
            page.events
                .iter()
                .map(|e| e.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["aaa"]
        );

        let all = e.security_list(window(), &filter(), None).await.unwrap();
        assert_eq!(all.events.len(), 3, "the operator sees everything");
        let unattributed = all.events.iter().find(|e| e.event_id == "ccc").unwrap();
        assert_eq!(unattributed.deployment, None);
        assert_eq!(unattributed.namespace, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_feed_pages_forward_without_gaps_or_repeats() {
        let dir = tmpdir("feed");
        // One ingest batch stamps every row with the same millisecond, so a
        // page boundary must be able to fall inside it.
        let mut records: Vec<Record> = (0..5)
            .map(|i| snap(&format!("e{i}"), 1, TS, TS, "team-a", "web.sqli"))
            .collect();
        records.push(snap(
            "e0",
            2,
            TS + 30_000,
            TS + 30_000,
            "team-a",
            "web.sqli",
        ));
        // Not settled yet when the feed is read at `now`.
        records.push(snap(
            "late",
            1,
            TS + 100_000,
            TS + 100_000,
            "team-a",
            "web.sqli",
        ));
        let e = engine(&dir, records).await;
        let now = TS + 100_000 + FEED_SETTLE_MS / 2;
        let small = SecurityFilter {
            limit: 2,
            ..filter()
        };

        let mut cursor = Cursor::parse(&(TS - 1).to_string()).unwrap();
        let mut seen = Vec::new();
        for _ in 0..10 {
            let page = e.security_feed(&cursor, &small, now).await.unwrap();
            seen.extend(
                page.events
                    .iter()
                    .map(|e| format!("{}#{}", e.event_id, e.seq)),
            );
            cursor = Cursor::parse(&page.next_after).unwrap();
            if !page.more {
                break;
            }
        }
        assert_eq!(seen, vec!["e0#1", "e1#1", "e2#1", "e3#1", "e4#1", "e0#2"]);

        // Drained: nothing more until `late` settles, and then exactly it.
        let page = e.security_feed(&cursor, &small, now).await.unwrap();
        assert!(page.events.is_empty());
        let later = TS + 100_000 + FEED_SETTLE_MS + 1;
        let page = e.security_feed(&cursor, &small, later).await.unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].event_id, "late");
    }
}
