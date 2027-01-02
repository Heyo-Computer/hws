# CI operational log signals

These signals use the existing `tracing` subscriber and normal CI log shipping.
They do not introduce a metrics endpoint, credentials, migrations or runner
probes. Configure rules on the CI service/environment/region; select an instance
when loss of one controller must not be hidden by another. Healthy samples
require INFO logging. Warning samples require WARN logging.

## Database clock

After migrations, each controller immediately starts a 60-second, skipped-tick
loop. Pool acquisition and the clock query each have a five-second timeout.
`clock_timestamp()` measures the database server's wall clock rather than a
transaction start time. Pool wait is excluded from round-trip timing.

| Message | Level | Meaning |
| --- | --- | --- |
| `ci_database_clock_observed` | INFO | Valid sample, conservative drift lower bound at most 5 seconds. |
| `ci_database_clock_drift` | WARN | Conservative absolute drift lower bound exceeds 5 seconds. |
| `ci_database_clock_unavailable` | WARN | Acquisition/query failed or timed out; no drift verdict. |
| `ci_database_clock_sample_discarded` | WARN | Local wall-clock movement disagreed with monotonic elapsed time by more than 100 ms; no drift verdict. |

Valid samples carry `offset_ms` (database minus controller midpoint),
`round_trip_ms`, and `drift_lower_bound_ms` (absolute offset minus half the
round trip, floored at zero). Network delay can hide small drift, but is not
itself classified as drift. This compares the database with this controller,
not either with a trusted NTP source. It cannot identify which clock is wrong,
and a common offset is invisible. Sub-100ms local clock corrections and
millisecond timestamp quantization remain measurement uncertainty.

## Heyvm runner heartbeats

On each reporting cycle, CI sends `ci_runner_online_heartbeat` to each configured
`ci-runner` observation target whose daemon was just discovered Online. This uses
the same authenticated ingestion path as assignments even when no job ran.
Use a five-minute heartbeat on `message:"ci_runner_online_heartbeat"` per expected
region. A gap can mean lost discovery, daemon heartbeat, or log delivery.
Direct mode has no independent discovery and sends no such heartbeat.

The existing runner refresh reads `/me/daemons` and served-network host
memberships. Daemon `Stale` is the producer's heartbeat classification (the
documented Online window is approximately three minutes). A report follows a
completed refresh, at most once per 60 seconds; a longer configured
`CI_RUNNER_REFRESH_SECS` or slow refresh makes reports less frequent.

| Message | Level | Meaning |
| --- | --- | --- |
| `ci_runner_heartbeat_observed` | INFO | Fresh discovery, no Stale served runners. Does not mean every runner is online. |
| `ci_runner_heartbeat_stale` | WARN | Fresh discovery found at least one Stale served runner. |
| `ci_runner_heartbeat_unavailable` | WARN | Discovery failed; the retained snapshot is not reported as fresh. |
| `ci_runner_heartbeat_not_applicable` | INFO | Direct/local mode fabricates an Online row and provides no cloud heartbeat evidence. |

Fresh discovery reports carry aggregate `online`, `stale`, `offline` and
`orphaned` counts, deduplicated by daemon ID across served networks. Names,
IDs, networks, addresses and tenant labels are not emitted by these signals.
Unserved networks and unjoined daemons are excluded. Offline/orphaned inventory
alone is not a heartbeat alarm: it can be intentional retired inventory. A
fresh empty pool is a valid discovery result, not proof of available capacity.
These observations do not prove tunnel health, authentication, free capacity
or job execution. Intentionally stopped runners that remain Stale still need
inventory cleanup or alert suppression. No automatic fleet-size expectation
is inferred.

## Native runner heartbeats

The same 60-second database loop inspects active native job leases. The actual
native agent polls every five seconds while idle, but stops polling during a
job and renews its 90-second lease every 30 seconds. Consequently,
`ci_native_runner.last_seen_at` is not a safe busy-runner heartbeat clock.

| Message | Level | Meaning |
| --- | --- | --- |
| `ci_native_runner_heartbeat_expired` | WARN | `expired_leases` active leases expired over 60 seconds ago, with a running job and nonterminal run. |
| `ci_native_runner_heartbeat_observed` | INFO | Query succeeded, no such expired active lease. Includes no active jobs. |
| `ci_native_runner_heartbeat_unavailable` | WARN | Database observation failed/timed out, including clock-loop pool acquisition failure. |

This detects lost active lease renewal without treating old idle registrations
as outages. It does not detect an absent idle runner or insufficient native
capacity, and does not mutate leases, quarantine runners or retry jobs. The
count is leases, not necessarily distinct hosts. Cancellation/terminal jobs and
runs are excluded. Database clock jumps can affect lease expiry itself.

## Suggested hMonitor rules

These are hMonitor Boolean log-search expressions, not PromQL. `message:`
matches the stable message token even when the current text subscriber adds
numeric fields. Use explicit `AND`/`OR` when combining terms. Set the rule's
service, environment and region selectors rather than embedding hostnames or
private labels in expressions.

For the following warning rules, use `metric=log_count`, `comparison=gt`,
`threshold=0`, `window_minutes=2`, `sustain_minutes=3`, and
`repeat_minutes=60` as starting settings:

* Clock drift: `message:"ci_database_clock_drift"`
* Clock observation failure:
  `message:"ci_database_clock_unavailable" OR message:"ci_database_clock_sample_discarded"`
* Served-runner stale heartbeats: `message:"ci_runner_heartbeat_stale"`
* Runner discovery failure: `message:"ci_runner_heartbeat_unavailable"`
* Native active lease renewal loss: `message:"ci_native_runner_heartbeat_expired"`
* Native observation failure: `message:"ci_native_runner_heartbeat_unavailable"`

For missing observations use `metric=heartbeat`, `window_minutes=5`,
`sustain_minutes=3`, `repeat_minutes=60`. Heartbeat rules fire on zero matches;
comparison/threshold are not used by that evaluator (supply `lt`/`1` if required
by the rule form). Expressions:

* Database valid samples:
  `message:"ci_database_clock_observed" OR message:"ci_database_clock_drift"`
* Cloud runner fresh observations (only enable in cloud mode):
  `message:"ci_runner_heartbeat_observed" OR message:"ci_runner_heartbeat_stale"`
* Native completed observations:
  `message:"ci_native_runner_heartbeat_observed" OR message:"ci_native_runner_heartbeat_expired"`

Increase windows above the configured runner refresh period plus normal
collection delay. hMonitor evaluates settled minutes, so detection includes
its settlement delay and the rule window/sustain, not just producer cadence.
Use per-instance rules for missing controller observations, deployment-wide
rules for fleet issues, and suppress planned maintenance. Missing samples can
mean collector/log delivery failure or a logging filter change, not necessarily
a database/runner outage. No rules or delivery receivers are installed here.

Remote Linux verification should cover both signs of clock skew, delayed and
failed queries, local wall-clock steps, fresh/stale/failed discovery, duplicate
memberships, direct mode, healthy busy native renewal, expired active leases,
terminal exclusions, and idle historical registrations. Local builds and tests
are intentionally not part of this change's execution.
