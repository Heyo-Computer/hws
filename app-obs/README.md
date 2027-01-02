# app-obs

Logs and metrics for the deployments [app-lb](../app-lb) manages. Collects logs
pushed by applications, polls app-lb for metrics, stores both as partitioned
parquet, and ages partitions out.

Runs as a **static (`proxy_pass`) deployment** registered with app-lb — it is a
host process, not a microVM, so it is fronted the same way the pg-fc dashboard
is.

> **Status: phase 2.** Collection, storage, retention-by-deletion, the query API,
> the dashboard and webhook alerts work. S3 tiering is not built yet.

## How logs arrive: native tail, or push

Two paths, complementary:

**Native tail (no guest cooperation).** The daemon now captures each sandbox's
serial console and its `start_command`'s stdout/stderr natively and serves
them over a WebSocket at `GET /sandboxes/:id/logs/stream`. With `HEYVM_URL`
set, app-obs tails that stream for every VM the app-lb poll reports, so every
line a managed VM prints is collected — attributed to its deployment and
sandbox, with `source` `stdout`, `stderr`, or `console` — without a shipper,
an ingest token, or any code inside the guest. Which sandboxes to tail, and
which deployment each belongs to, comes from the app-lb poll: app-lb is the
authority on that mapping, the daemon only knows sandbox ids.

The native tail prefers a leading logger level (including ANSI-colored tracing
output) or a JSON `level` or `severity` over the daemon's inferred level.
Queries also correct older console records before matching, paging and counting
errors, without rewriting stored files. Old records lack an ingestion marker:
this correction applies to `stdout`, `stderr` or `console` with an `sb-` backend
and no host or fields. An old HTTP push with exactly that shape is indistinguishable
from a console line. New pushes keep the sender's own level.

This used to be impossible — the daemon's log store held nothing but
`execute_command` output, which is why this collector was built push-only.
That constraint is gone; the push paths remain because they carry things the
console never sees.

**Push (structured, app-authored).** An application that knows its levels and
fields ships records itself over HTTP or syslog, as below. Note an app that
both prints to stdout *and* pushes the same lines will store them twice, under
different `source` values — pick one per line.

**Gateway access logs.** A static site has no application process in a VM, and
a proxy target's stdout belongs to its upstream. For both, app-lb can send a
record for each request with `source=access`. For a single-port managed
collector, use the [managed host example](examples/app-obs-managed-host.json):
bind ingest and the API to the same port and give the regional gateway the
matching `APP_LB_OBS_TOKEN` through its secret configuration. Point
`APP_LB_OBS_URL` at the regional collector's trusted ingest origin, not the
namespace plugin URL. Do not distribute this credential to tenants: it lets
the sender attribute records to deployments. Avoid routing the shipper's own
POST through a gateway that logs that POST back into the same collector.

Metrics are polled from app-lb, which already measures everything worth
keeping.

**Sandboxes outside every deployment.** app-lb also reports the sandboxes on
its host that it does not manage — made through `heyvm`, the cloud API or the
desktop — as `host_sandboxes` on `/metrics`. app-obs tails the live ones
exactly as it tails a pool's VMs, attributed to the deployment `_unmanaged`
with `backend` set to the sandbox id, and records their CPU and memory the
same way (a rollup row for the fleet view, then one row per sandbox). The
fleet page lists what is on the host right now under **Host sandboxes**, each
row linking straight to that sandbox's lines. Nothing is written under
`_unmanaged` when the list is empty, so an app-lb that predates the field
leaves no trace of it. Like `_host`, the name is app-obs's own — don't
register a deployment under it.

The latest successful poll also backs `GET /api/platform-status`. This is the
live topology view: backend probe health, administrative drain state, in-flight
requests, pool capacity, and whether the observation itself is stale. It does
not query parquet, so an expensive historical query cannot make status disappear.

## Where guests send logs

Every microVM sits on its **own /30**: the host is at `guest_ip - 1`. There is no
single address that works for every guest, so guests send to their **default
gateway**, which is always this host on their subnet. app-obs binds `0.0.0.0` so
it is reachable on all of them.

```sh
# inside a guest — the gateway is the collector
GW=$(ip route | awk '/^default/ {print $3}')
curl -XPOST "http://$GW:9500/ingest" \
  -H 'content-type: application/json' \
  -H "authorization: Bearer $DEPLOYMENT_TOKEN" \
  -d '{
    "deployment": "demo",
    "records": [
      {"ts": 1785260096000, "level": "info", "message": "started"},
      {"level": "error", "message": "boom", "fields": {"request_id": "r1"}}
    ]
  }'
```

Configure `APP_OBS_DEPLOYMENT_TOKENS_FILE` with a protected JSON array of
objects containing `token`, `namespace` and `deployment`. Restart after rotation.
Use a separate token per deployment. The collector checks current ownership and
installation at admission, rejects conflicting deployments and security findings,
and discards guest-supplied backend and host. A scoped token supplies the default
deployment. Do not share the fleet write credential with guests.

For trusted fleet shippers, `deployment`, `backend`, and `host` set at the batch level apply to every
record that doesn't state its own. `backend` identifies which instance produced
the line — a sandbox id for a VM deployment, a `host:port` for a static upstream;
`sandbox_id` is accepted as an alias since a guest knows itself by that name.

`ts` accepts epoch milliseconds, epoch seconds, or RFC 3339, and defaults to arrival time — a shipper that doesn't know
the time is better than a dropped line. A record with no resolvable
`deployment` is rejected; retrying will not help.

Syslog works too, for senders that can't be taught JSON:

```sh
logger -n "$GW" -P 9514 -t demo "hello from syslog"
```

Syslog is unauthenticated. Records stay in the unattributed `syslog` partition;
the tag is metadata only. Restrict network access to this listener.

Before storage, the collector masks nested JSON fields whose normalized keys
contain password, passwd, secret, token, cookie, authorization, API key or private
key. This covers structured HTTP fields and valid JSON object/array messages,
including guest console lines. Remove secrets from free text, URLs, correlation
IDs and malformed JSON at the source. Existing data is unchanged.

### Ingestion receipts and overload

No producer waits for queue space. HTTP `202` confirms a local write-ahead log
(WAL) sync for the `accepted` records only. Check `dropped` and `rejected` even
on success. `filtered` is the subset of `rejected` that the namespace install
policy excluded from fleet writes. Only `accepted + dropped + rejected` sums
to the batch size. `429` means overload with no accepted records. `503` means a write
failed or the 10-second sync wait expired. Some rows may already be durable;
retrying can duplicate them. Syslog and internal producers remain best effort
until sync. A receipt covers process restarts on the same disk, not disk loss,
replication or immediate searchability.

`GET /stats` counts queue admissions as `accepted`. Under `durability`, watch
`queue_bytes` and `wal_bytes` for backlog, `synced` and `replayed` for progress,
`wal_failed` for unconfirmed records, `disk_pressure` for reserve refusals and
`checkpoint_failed` for failed attempts to publish Parquet and retire the WAL.

## Storage

Hive-partitioned parquet, so a query filtered by deployment and day reads only
those directories:

```
data/logs/deployment=<id>/date=YYYY-MM-DD/hour=HH/<ts>-wal-<uuid>.parquet
data/metrics/deployment=<id>/date=YYYY-MM-DD/<ts>-wal-<uuid>.parquet
data/security/deployment=<id>/date=YYYY-MM-DD/<ts>-wal-<uuid>.parquet
```

One collector locks the data directory. It journals attributed records in a
private `.hmonitor-<uuid>.wal` and checkpoints the whole generation when a row,
byte or age threshold fires. Security rows use a shorter timer. Failed checkpoints
keep the journal and retry before accepting more writes. Leave space for Parquet
and compaction: the disk floor applies to new WAL appends only.

Before serving, the collector replays complete frames within UTC retention to
the same filenames, so a crash midway through publishing cannot add a second
copy. It ignores an incomplete final frame. Checksum errors stop startup;
preserve the file for investigation. If a lower byte limit prevents recovery,
restore the previous limit. Before rolling back to a pre-WAL binary, drain and
stop the collector and verify that no `.hmonitor-*.wal` remains.

Logs partition hourly because their volume is unbounded and bursty; metrics
partition daily because they arrive at a fixed poll rate and hourly directories
would just multiply tiny files. `deployment`, `date`, and `hour` live in the
path, not inside the files. Files are written under a temporary name and renamed
into place, so a reader never sees a partial parquet.

The flush interval trades file count for freshness: rows become queryable within
a minute, at the cost of one small file per partition per flush — which, left
alone, is over a thousand files under a day-wide query, most of whose budget
would go to parquet footers rather than rows. A background compactor pays that
debt back, periodically merging each partition's files into one; the steady state
per partition is one compacted file plus whatever has been flushed since the last
pass. Swaps happen with the query pool quiesced, so a scan never sees a partition
half-swapped, and the rename protocol is crash-recoverable from file names alone
— an interrupted merge is either rolled back or its leftovers swept on the next
pass, never duplicated.

Whole-host CPU and memory land under the reserved deployment id `_host`, since
they belong to no deployment.

Metrics report **p50/p90/p99** — the percentiles app-lb's histogram actually
measures. There is no p95; interpolating one would invent a number the source
never produced. A metric that was not reported stays null rather than becoming
zero, because "not measured" and "measured as zero" mean different things on a
chart.

Those percentiles are **cumulative since app-lb started**: its histogram never
decays, so a stored p50 is a lifetime figure that barely moves and drops back
when app-lb restarts. Putting it on a time axis would be close to meaningless, so
`latency_count` and `latency_sum` are stored alongside it. Differencing those
between consecutive samples gives the mean latency *over that interval*, which is
what the dashboard charts; the percentiles appear as a figure, labelled for what
they are.

`requests_total` and `errors_total` are cumulative for the same reason and reset
the same way. Rates are differenced, and a decrease means app-lb restarted, not
negative traffic — so that interval reports null and the chart shows a gap. A
clamped zero would draw a convincing idle patch that never happened.

## Reading it back

Open [hMonitor on staging](https://admin.heyo.work/namespaces/default/plugins/obs/ui)
or `/dashboard` on a standalone collector. Search for `auth` and choose `staging`.
The directory lists the namespace's configured services, including those with
no data. No regional endpoint or server selection is needed. `#/fleet` opens
infrastructure, and `#/s/auth?environment=staging` opens the service directly.

The service dashboard combines all regions by default. Region, deployment and
instance filters narrow the charts and logs together. `GET api/services/{service}`
accepts `environment`, `window`, `region`, `deployment` and `instance` (requires
`deployment`). Each `series` point covers up to `step_secs` seconds. Collectors
difference counters before aggregation. Error percentages use combined counts;
p50, p95 and p99 use merged interval histograms, with overflow above 10 seconds.
CPU, memory and ready replicas sum each pool's average. Gaps are not zeroes.
Instance rows only measure resources, so they omit traffic and replica charts.

**Search logs** searches the selected time window across all catalogued services
and instances, or just the scope selected on a service dashboard.
Try `service:cl* AND level:(error OR warn) AND NOT message:"user cancelled"`,
`fields.account_id:abc?23`, or `trace_id:4bf92f3577b34da6a3ce929d0e0e4736`.
Unquoted `*` matches any number of characters and `?` matches one. Quote or
backslash-escape literal wildcards. Matching ignores case. Message terms match
substrings, metadata terms match whole values, and bare words search across
fields. Adjacent terms imply OR. Use `_exists_:trace_id` or `_missing_:host`
to check presence. Queries allow 2048 bytes, 32 terms and 12 nesting levels.

`GET api/fleet?view=search&q=...` accepts `window`, `service`, `environment`,
`region`, `deployment` and `instance`. It counts matches before returning the newest 100 and flags
missing collectors as partial. Deployment log filters still treat `q` literally.

The service view starts with all regions. Each collector differences its own
deployment counters before the dashboard sums them. The error percentage uses
total errors divided by total requests, never an average of regional rates.
Missing counts, incomplete coverage or zero requests leave the rate unknown.
The alert list shows configured namespace rules, not firing state or webhook URLs.

The instance list combines distinct backends from logs and per-VM metrics over
the whole window with fresh load balancer inventory. An instance may be listed
now without reporting, or have reported before disappearing. Select an instance
to narrow the service dashboard to that backend. The latest 100 service
log lines are a separate sample. Valid trace IDs link to the operator Jaeger UI
on staging's default namespace; other installations show the ID as text.

The bundled [service catalog](service-targets.json) covers staging services.
To use your fleet's own services, set `APP_OBS_SERVICE_TARGETS_FILE` to a JSON
file in the same format on each collector and restart it. The file replaces
the defaults; use one entry per namespace/deployment, including the expected
region even when it isn't reporting. Unreadable or invalid catalogs stop
startup. No binary rebuild or dashboard change is needed. Map deployment IDs
explicitly: a CI trial or candidate does not automatically count toward CI.
Services running directly on a host need attributed deployment telemetry
before they can appear with meaningful counts. A namespace view uses only that namespace's
targets and telemetry. These identity fields do not enable OTLP ingestion or
export, and this view does not change alert evaluation.

### hMonitor log identity and pipeline health

Each new log records the collector's service, environment and region for the
admitted namespace/deployment pair. Unmapped and legacy rows have null identity
columns. The service view uses the current catalog for legacy rows and excludes
conflicting historical stamps. Deployment history retains the original stamps.
Keep ingest restricted to trusted shippers: the shared write token does **not**
authenticate individual deployments. Never give that token to tenant workloads.

HTTP records can carry `trace_id`, `span_id` and `request_id` at the top level or
inside `fields` (top level wins). Guest console JSON also supports these fields.
Trace and span IDs are nonzero 32- and 16-digit hex, stored lowercase; request
IDs are case-sensitive, up to 256 bytes without control characters. Use the
same names as exact-match query parameters on deployment logs. They combine
with `q` and namespace restrictions. Correlation IDs grant no trace access.

The operator's `/stats` includes local `log_sources` per catalog target: accepted
and dropped logs, last receipt, age and signed sender lag in milliseconds. Set
`log_stale_after_secs` to a positive integer only for sources expected to emit
regularly on this collector. Status is `missing` until first receipt, `fresh`
until the threshold, then `stale`; omitted thresholds mean `unmonitored`.
`persisted`, `last_persisted_ms` and `persistence_status` track successful Parquet
renames independently. `persist_failed` counts rows in failed partition or write
attempts, including retries. Counters reset on restart. Neither stage proves searchability.

Use `log_streams` on that same protected endpoint to compare `connected` with
`targets` on this collector. The client sends a WebSocket ping every 20 seconds
even on a busy stream, and reconnects if the pong misses the next heartbeat.
`connections_total`, `pongs_total`, `retries_total`, `failures_total` and
`heartbeat_timeouts_total` reset on restart. Clean closes cause retries too.
These counters replace per-retry debug messages. A pong confirms the WebSocket
peer is responsive, not that the application is emitting logs.

From an independent checker, run `python3 app-obs/deploy/log-probe.py https://collector.example.org`
with separate `APP_OBS_INGEST_TOKEN` and `APP_OBS_API_TOKEN` credentials. Supply
`--ingest https://ingest.example.org` for a separate listener. The probe writes
one synthetic `_hmonitor` record and checks its IDs through the log API. It emits
JSON latency on success and exits nonzero on errors or timeout (default 120s;
allow for the flush interval). It retries transient searches only, with exponential
backoff (`--initial-backoff 1 --max-backoff 8`, seconds). Schedule it externally
once per minute per collector. The built-in `_hmonitor` source is missing until
first receipt and stale after five minutes. Alert externally on failed or missing
checks. It does not test guest forwarding or send alerts.

## Service alerts

Open **Alerts** or start from a service log search. Pick a service and
environment from `APP_OBS_SERVICE_TARGETS_FILE`. Include a namespace's
deployments there before offering it service rules. Leave region and instance
blank to aggregate across the service. Instance selection applies to logs and
VM resource samples. Save a search expression in a rule to count matching
events independently of the interactive results limit. Log rate is matches
per second. Request and error deltas are combined before dividing. Ready is
the time average of summed deployment readiness. CPU and memory are means of
reported samples. Latency p99 uses the upper bound of the rank's histogram
bucket after differencing and merging bins. Overflow means above 10 seconds;
old Parquet without buckets cannot provide this signal.

Preview replays one or seven days of settled minutes, warming the window and
sustain timer before the range. It counts new firing transitions, excluding
repeats and already-open incidents. Evaluation trails wall time by the flush
interval, 15 seconds of slack and minute alignment. A 10-minute heartbeat
therefore measures 10 minutes of event time, not a 10-minute delivery SLA.
Missing collectors make previews fail and live results unknown. Unknown
interrupts sustain and holds firing incidents without repeating or resolving.
No logs is unknown for a count rule; logs with no matches is zero. Use a
heartbeat for absent matches and missing telemetry for absent samples.

The app-obs credential needs authenticated administrator access to app-lb's
`POST /fleet/monitor`. The namespace proxy fixes the tenant; only receiver IDs
from that namespace's alerting install are selectable. Leave the receiver
empty for dashboard-only alerts. Configure Slack and signed webhooks in the
alerting plugin. The collector lease schedules fleet scans. app-lb commits
the incident, evaluated minute and notification together. Each rule delivers
in order. A collector scan resumes pending sends after a restart or a two-minute
claim expiry. A changed or removed receiver cannot inherit queued notifications.
Each delivery uses the existing five-attempt retry policy. If a receiver accepts
a request before the sender records completion, a retry can reach it again.
Deduplicate by `X-Heyo-Delivery`; Slack incoming webhooks cannot guarantee
exactly-once delivery. Existing `/api/alerts` rules remain independent.

No operational rules are enabled by default:

| Scenario | Signal and prerequisite |
| --- | --- |
| Billing sweep stops | Ten-minute heartbeat on `message:"billing_sweep_succeeded heyo-cloud:billing-reaper"` across all Cloud replicas. Check the producer and cadence first. The separate VM sweep defaults to ten minutes and needs a longer window. |
| CI runner goes quiet | Five-minute heartbeat on `message:"ci_runner_online_heartbeat"` per configured `ci-runner` region. Exclude direct mode and retired hosts. |
| Collector stalls | Missing metrics on an expected, continuously polled service per region, plus the independent ingest probe above. A stopped evaluator cannot page about itself. |
| CI database clock drift | Count `message:"ci_database_clock_drift"` over two minutes with three minutes of sustain. [CI observations](../ci/OPERATIONAL_SIGNALS.md) distinguish unavailable samples from drift. |
| HTTP errors increase | Error percentage over request deltas. No requests gives an unknown percentage. |
| Replica loss | Healthy replicas below the required minimum. Unlike Ready, this excludes unhealthy and draining backends. Incomplete inventories and old files give no health sample. Exclude scale-to-zero workloads unless capacity is required. |

For static deployments, `no_healthy_replicas` counts configured backends as
wanted and checks for zero healthy, non-draining backends. `upstream_unhealthy`
checks each unhealthy upstream. A single failed static endpoint can therefore
trigger both. Verify its intended lifetime, health path and actual response
before treating either incident as spurious. Neither legacy rule is muted.

The JSON behind it:

| Endpoint | |
| --- | --- |
| `GET /api/fleet?window=` | One row per deployment, plus whole-host CPU and memory |
| `GET /api/platform-status` | Current app-lb topology, health/drain state, and staleness |
| `GET /api/deployments/<id>?window=` | Bucketed series and summary figures |
| `GET /api/deployments/<id>/logs?window=&from=&to=&level=&backend=&q=&limit=&before=` | Log lines, newest first |
| `GET/POST /api/alerts`, `DELETE /api/alerts/<id>` | Webhook alert rules |
| `GET/POST /api/monitor` | Service rules, receivers, previews and incidents. POST actions: `create`, `update`, `delete`, `preview`, `ack`, `silence`. |
| `GET /api/security/events?window=&from=&to=&severity=&rule=&deployment=&class=&client=&limit=&before=` | app-lb's security findings, each once at its newest snapshot |
| `GET /api/security/events?after=<cursor>&…` | Every finding snapshot since the cursor, in ingest order |
| `GET /api/security/summary?window=&…` | Findings counted by severity, rule and client |
| `GET /stats` | Ingest counters, and rows still buffered in memory |
| `GET /healthz` | Always open, never queued behind a query |

`window` is a preset (`15m`, `1h`, `6h`, `24h`, `7d`, `30d`) or any relative
duration — `1d`, `45m`, `2 weeks` — clamped to between a minute and ninety days,
with the label echoed back derived from the clamped span rather than the
spelling. Anything else falls back to `24h` rather than erroring, since these
arrive from bookmarked URLs. Bucket width is derived from the window, not
accepted from the caller. `q` is a
case-insensitive substring — `%` and `_` are literal, not wildcards. `before` is
an **inclusive** page boundary: log timestamps collide freely, and an exclusive
one would silently drop lines from a burst that straddles a page edge, so the
caller de-duplicates the boundary millisecond instead.

`from` and `to` are epoch milliseconds, and pin the log list to a fixed range
instead of a trailing window — an incident is bounded by two instants read off a
chart, and "the last six hours" means something different every time the page
refreshes. Either end alone is enough; `window` supplies the span for the other,
so `from` on its own runs up to now and `to` on its own starts a window-length
before it. Both ends are inclusive, both are optional, and neither is validated
into a `400`: a reversed pair is ordered, and an instant no timestamp can hold
falls back to the window's own edge, on the same reasoning that makes an unknown
`window` label show a day of data rather than an error. Partition pruning follows
the resolved range, not the label, so a five-minute range inside last Tuesday
opens one hour's directory.

The dashboard drives this from a `from`/`to` pair under the Logs heading, with a
button that fills both ends from the range already on screen — the usual move is
narrowing a window you are looking at, not naming an interval from memory. The
fields hold whole seconds, so pinning rounds the start down and the end up: the
pinned range covers at least what was on screen, because rounding both ends
inward would quietly drop whatever landed in the last fraction of a second.

There is no SQL passthrough. Every query is one the server built, so partition
pruning and a row cap always apply — neither is something a caller can forget.
Queries take a slot from a bounded pool and a deadline: a wide range that arrives
while the pool is full gets a `503` and the dashboard keeps its last good render,
because reading the data must never compete with collecting it.

`/stats` reports `buffered_rows` because a partition flushes on a timer — the
newest rows are legitimately not queryable yet, and the dashboard says so rather
than looking like it lost them.

## Security findings

app-lb ships every finding its security monitor raises (`source: "security"`
on `/ingest`, with the finding in `fields`), and ships it again as repeats fold
into it — the same `event_id` with a higher `seq` and `count`, at most every
30 seconds. Those snapshots land in their own `security` table; the first
snapshot of each finding is also written to the logs as it always was, so a
deployment's log view still shows who probed it. Findings bypass the install
gate: they are the operator's record of who attacked the fleet whether or not a
namespace installed the obs plugin. The namespace stamped on each still decides
which tenant may read it, and a finding app-lb could not attribute to a
deployment (an admin-plane brute force, say) is the operator's alone.

`/api/security/events` reads them two ways:

- **List** (the default) collapses each finding to its newest snapshot in the
  range, newest first, paged backward with `before`. A scan reads at most 20,000
  snapshots and says `truncated` if it stopped there.
- **Feed** (`after=`) returns every snapshot in the order app-obs received it,
  for an agent polling "anything new since I last looked". Start with `after=0`
  and pass back `next_after`; `more: true` means ask again now. The feed only
  returns snapshots received at least `settle_ms` (25 s) ago, because
  partitions flush independently and a cursor that ran ahead of a slow flush
  would skip rows for good. Delivery is at-least-once: key on
  `(event_id, seq)`.

`rule` is exact, or a prefix when it ends in `.` (`auth.`). `severity` is a
minimum. Security partitions flush within 10 s whatever `APP_OBS_FLUSH_SECS`
says. The `/ns/<ns>/` twins narrow every answer to that namespace, and a
`deployment=` outside it is a 404.

## Configuration

To run it as a managed, auto-restarting service, see the supervisord unit in
[`deploy/supervisor/`](deploy/supervisor/).

Configuration is environment-only:

| Variable | Default | Meaning |
| --- | --- | --- |
| `APP_OBS_DATA_DIR` | `/var/lib/app-obs/data` | Parquet root |
| `APP_OBS_INGEST_ADDR` | `0.0.0.0:9500` | HTTP ingest. Set it to the same address as `APP_OBS_API_ADDR` to serve `/ingest` on the managed service port. Shared-port mode requires separate, nonempty API and ingest tokens. |
| `APP_OBS_SYSLOG_ADDR` | `0.0.0.0:9514` | Syslog, UDP and TCP |
| `APP_OBS_API_ADDR` | `127.0.0.1:9600` | Query API and dashboard |
| `APP_OBS_API_TOKEN` | *(unset)* | Bearer token for dashboard/query routes; `/healthz` stays open |
| `APP_OBS_INGEST_TOKEN` | *(unset)* | Privileged fleet bearer for `/ingest`, distinct from API and deployment tokens. Anonymous writes are denied. |
| `APP_OBS_DEPLOYMENT_TOKENS_FILE` | *(unset)* | Protected JSON file of deployment credentials. With neither credential type configured, all HTTP writes are denied. |
| `APP_LB_URL` | `http://127.0.0.1:9090` | app-lb admin API to poll |
| `APP_LB_USER` | `admin` | Only used when a password is set |
| `APP_LB_PASSWORD` | *(unset)* | Set when app-lb has `APP_LB_ADMIN_AUTH=1` |
| `APP_OBS_SOURCE` | `app-lb` | Stable collector/edge name carried in status snapshots |
| `APP_OBS_REQUIRE_INSTALL` | `1` | Collect a tenant namespace only once app-lb's obs plugin is installed in it; `0` collects every namespace |
| `HEYVM_URL` | *(unset)* | Sandbox daemon whose native log streams to tail. Not needed when `APP_OBS_RELAY_LOGS=1` tails managed VMs through app-lb. |
| `HEYVM_TOKEN` | *(unset)* | Bearer token for the daemon, needed when it runs with `JWT_SECRET` |
| `APP_OBS_POLL_SECS` | `10` | Metrics poll interval |
| `APP_OBS_RETAIN_DAYS` | `30` | Partitions older than this are deleted |
| `APP_OBS_FLUSH_ROWS` | `10000` | Global checkpoint row threshold |
| `APP_OBS_FLUSH_SECS` | `60` | Checkpoint age threshold (10 s maximum for security) |
| `APP_OBS_COMPACT_SECS` | `600` | Merge each partition's small parquet files into one this often; `0` disables |
| `APP_OBS_QUEUE_CAPACITY` | `65536` | Ingest queue depth before records are dropped |
| `APP_OBS_QUEUE_BYTES` | `67108864` | Serialized payload budget, capped at WAL capacity minus a 12-byte frame header |
| `APP_OBS_WAL_BYTES` | `67108864` | Maximum journal generation size including frame headers |
| `APP_OBS_MIN_FREE_BYTES` | `268435456` | Free space to reserve when admitting journal writes |
| `APP_OBS_QUERY_CONCURRENCY` | `4` | Dashboard queries in flight before a `503` |
| `APP_OBS_QUERY_TIMEOUT_SECS` | `30` | Ceiling on one query |
| `APP_OBS_ALERTS_FILE` | `<APP_OBS_DATA_DIR>/alerts.json` | Where alert rules are persisted |

`APP_OBS_RETAIN_DAYS` counts back from and including today: `7` keeps seven
days, and the eighth-oldest day is removed. Future-dated partitions are never
deleted — a sender with a skewed clock shouldn't have its data destroyed before
anyone notices the skew.

## Per-namespace access

Tenants do not reach this service directly. app-lb's `obs` plugin is installed
per namespace (`heyctl plugins install obs -n <ns>`) and serves
`/namespaces/<ns>/plugins/obs/ui` by forwarding to this service's
`/ns/<ns>/…` routes with `APP_OBS_API_TOKEN`, after checking the caller may read
that namespace. Every stored row carries the namespace it was written under,
and a namespace that has not installed the plugin is not collected at all. See
[docs/app-obs.md](../docs/app-obs.md#per-namespace-plugin) for the gate and the
route table.

## Registering with app-lb

```sh
curl -XPOST localhost:9090/deployments \
  -H 'content-type: application/json' \
  -d @examples/app-obs.json
```

Edit the `host` route to a real DNS name first. With ACME configured on app-lb,
its certificate is then issued automatically like any other deployment.

Keep `APP_OBS_API_ADDR` on loopback so the only external path to it is through
app-lb, and note that the **ingest** listener is deliberately not fronted by
app-lb — guests reach it directly on the tap network.

For a direct orchestrator-managed API route, set `APP_OBS_API_TOKEN` and send it
as `Authorization: Bearer <token>`. The query API and dashboard document then
require the token while `/healthz` stays open for service readiness probes. A
normal browser navigation cannot attach that header, so keep using app-lb's auth
gate for an interactive dashboard.

### The dashboard is only as private as its `auth` block

Loopback is not the gate. app-lb proxies this whole hostname, and **a proxied
deployment route is public unless its spec carries an `auth` block** — without
one, `obs.<host>` hands every customer's logs to anyone who asks for them. So
`examples/app-obs.json` includes one, and it is not optional decoration:

```jsonc
"auth": {
  "client_id": "REPLACE.apps.googleusercontent.com",
  "client_secret": { "secret": "google", "key": "client_secret" },
  "allowed_domains": ["heyo.work"],
  "public_paths": ["/healthz"]        // app-lb's own health check
}
```

Fill in the client id, store the secret (`heyctl create secret google
--from-stdin client_secret`), and register the redirect URI Google needs —
`heyctl describe deployment app-obs` prints the exact string. See
[app-lb's Google sign-in](../app-lb/README.md#google-sign-in) for the full set of
options; `/healthz` stays public so the health probe still passes.

The app-lb gate remains the interactive authentication layer. app-obs's optional
bearer token is for direct machine-to-machine routes, such as Cloud's platform
status proxy, rather than a replacement browser login flow.

## Building

```sh
cargo build --release
cargo test
```

To try it locally — the crate has two binaries, so `--bin` is required:

```sh
APP_OBS_DATA_DIR=/tmp/obs APP_OBS_FLUSH_SECS=2 cargo run --bin app-obs
```

A short flush interval makes ingested lines queryable in seconds instead of a
minute, which is the difference between the dashboard looking broken and looking
live. Then open <http://127.0.0.1:9600/dashboard>. Metrics charts need app-lb
reachable at `APP_LB_URL` to have anything to plot; the poller logs a warning and
retries when it isn't, so the log side works on its own.

app-obs must never become a dependency of the data plane: if it is down, app-lb
keeps serving traffic, and guests shipping to a dead ingest port get a connection
error rather than blocking.
