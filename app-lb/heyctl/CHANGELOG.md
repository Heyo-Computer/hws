# Changelog

All notable changes to the `hws` crate (the Heyo Web Services SDK and the
`heyctl` CLI). The crate follows [semantic versioning](https://semver.org/);
while it is `0.x`, a minor bump may break the API.

## 0.8.0 — 2026-12-30

### Added

- `DeploymentSpec::resource_tags` reads the tags a deployment copies to the
  resources it creates. Edits by older versions already preserved them.

### Compatibility

- Code constructing `DeploymentSpec` with a struct literal must set the new
  field or use `..Default::default()`. Older servers omit it, which reads as an
  empty list.

## 0.7.0 — 2026-12-21

### Added

- `PoolStatus::boot_failure_history` keeps the last 20 boot/create failures
  (`BootError`), oldest first; it survives recovery, spec edits and host
  restarts.
- `AutoscaleCounts::boot_errors` counts terminal errors reported before a VM
  became ready, and `AutoscaleCounts::last_scheduling_failure_at` gives the
  Unix time of the latest scheduling failure (zero until one occurs).

### Compatibility

- Code constructing `PoolStatus` or `AutoscaleCounts` with a struct literal
  must set the new fields or use `..Default::default()`. Deserialization is
  unchanged: older servers that omit them yield the defaults.

## 0.6.0 — 2026-12-18

### Added

- `Client::private_networks(namespace)` and its blocking counterpart support
  listing, creating, reading, updating, deleting and reconciling private networks.
  Updates and deletion require the current network revision.
- Private-network types describe subnets, security groups, ingress/egress rules,
  members and reconciliation results. `VmSpec::private_network` selects the
  network and security groups for a deployment.

### Compatibility

- Code constructing `VmSpec` with a struct literal must include the new optional
  `private_network` field, or use `..Default::default()` where appropriate.
  Omitting the field on the wire preserves existing deployment behavior.

## 0.5.0 — 2026-12-11

### Added

- **Scheduled and manual wakes.** `ScalingPolicy::schedules`
  (`ScheduleSpec`: `name`, `cron`, `timezone`, `awake_for_secs`,
  `lead_secs`); `DeploymentStatus`/`PoolStatus` gain `schedules`
  (`ScheduleStatus`) and `woken_until`; `Client::wake(id, secs)` calls
  `POST /deployments/:id/wake`, and `heyctl wake <deployment> --for 15m`
  wraps it.

- **Alerts, through the `alerting` plugin.** `Client::alerting(ns)` returns
  an `AlertingClient` — `status`, `alerts`, `ack`, `silences`, `silence`
  (`NewSilence`), `unsilence`, `checks`, `deliveries`, `test_receiver` — with
  blocking twins, and `heyctl alerts {list,ack,silence,unsilence,silences,
  checks,deliveries,test-receiver} -n <ns>` on the CLI.

- **Sandbox lifecycle.** `Client::stop`, `start` and `restart(id, fresh,
  wait)` (each returns a `LifecycleOutcome`), `rolling_restart`, and
  `heyctl stop/start`. `idle_action` takes `suspend` (RAM and disks) as
  well as `destroy` and `retain`.

- **Background operations, files and transfers.** `start_operation`,
  `operation` (paged output, `OutputPage`) and `cancel_operation`;
  `read_file` (`FileRead`); `create_transfer`/`transfer` for one-time upload
  and download URLs (`Transfer`).

- **Rollouts.** `DeploymentSpec::rollout` (`RolloutPolicy`, with `PreStop`);
  status carries `rollout` (`RolloutView`).

- **Fleet and capacity.** `Client::capacity()` (`Capacity`), `Client::usage()`
  (`UsageReport`, `UsageSeries`: requests and egress per deployment);
  `placement` (`Placement`) on the spec, and the fleet's merged status
  fields (`host`, `hosts`, `FleetStoreStatus`).

- **Boot and build diagnostics.** Pool status gains `last_boot_error`
  (`BootError`), `image_wait` and `pending_vms`; `start_build_with(id, ref,
  timeout_secs)` sets a limit for one build; `build.timeout_secs` and
  `build_key` on the spec.

- **Routes and sites.** `upstream_host` on a route; `site.spa_routes`,
  markdown alternates and discovery links on static sites.

- **Recovery.** `Client::recovery_checkpoints`, `recovery_destinations`,
  `recoveries`, `recovery_status` and `start_recovery`, and `heyctl
  recovery`, for operators recovering an externally fenced VM.

- **CLI.** `heyctl upgrade` installs the latest heyctl from the public
  release channel, with no server login needed. `heyctl token mint --tunnel
  [NAME]...` mints a token for tunnels (`for_tunnels()` on the request).

### Changed

- New public fields on existing response and spec structs. Code that builds
  those structs with struct literals must add the new fields (or use
  `..Default::default()`); deserialization is unaffected.

## 0.4.0 — 2026-10-12

### Added

- **Sign-in for a deployment, programmatically.** `Client::set_auth(id,
  &Gate::provider("heyo").public("/healthz"))` puts a deployment behind a
  namespace auth provider (`heyo` from the `auth-heyo` plugin, `google` from
  `auth-google`, or one declared by hand), keeping the gate's route-scoped
  settings it leaves unset; `Client::clear_auth(id)` removes the gate. It
  checks the provider exists first and names the plugin that declares it
  when not. Blocking twins included.

## 0.3.0 — 2026-10-12

### Added

- **Artifacts.** `Client::artifacts(namespace)` returns an `ArtifactsClient`
  for the `artifacts` plugin (the namespace's corner of the global artifact
  store): `info()`, `tags()`, `tag()`, `set_tag()`, `delete_tag()`,
  `manifest()`, `repo()` and `set_repo()` (visibility). Blocking twins on
  `blocking::Client::artifacts`. `transport::Request` gains `text` (a
  plain-text body) for `set_tag`; code that builds a `Request` with a struct
  literal must add it.
- **Postgres databases.** `Client::postgres(namespace)` returns a
  `PostgresClient` for the `postgres` plugin: `databases()`,
  `create_database(&NewDatabase::new("app"))` (the password comes back once and
  is also written to the namespace secret `pg-<name>` unless
  `.without_secret()`) and `delete_database(name)`. Blocking twins on
  `blocking::Client::postgres`, and `Raw::postgres_databases`.
  `CreatedPostgresDatabase`'s `Debug` leaves the password and URL out.
- **Tokens for every server.** `NewToken::on_all_servers()` (and
  `heyctl token mint … --all-servers`) mints at a control-plane app-lb a token
  that every server mirroring it accepts. `TokenSummary` gains `fleet` and
  `mirrored_from`; `heyctl token list` has a SERVERS column and `heyctl token
  describe` says where a token works and where to revoke it.
- **Artifacts through app-lb from the CLI.** `heyctl artifact` publishes and
  reads through app-lb's namespace gateway with the context's credential, and
  `artifact::RegistryClient::gateway` (feature `artifact`) does the same for a
  program.
- **Redirect routes.** `RouteRule::redirect` (`RouteRedirect { to, status,
  keep_path }`) and the matching `spec` helpers.
- **Plugin dashboards.** `PluginView::dashboard` and
  `NamespacePlugin::dashboard`; `heyctl plugins` shows them.
- **Image cache and boot backoff.** The image inventory reports `cache_bytes`,
  `cache_budget_bytes`, `cache_hits`, `cache_misses` and an image's
  `artifact_ref`; `PoolStatus` reports `boot_failures` and
  `boot_backoff_secs`.

### Changed

- `NewToken`, `TokenSummary`, `RouteRule` and `transport::Request` have new
  public fields, which breaks code that builds any of them with a struct
  literal. Use their constructors and builder methods (`NewToken::new(…)`,
  `Request::new(…)`) instead.

## 0.2.0 — 2026-10-06

The crate is now the SDK for creating and managing workloads on Heyo, including
reading their telemetry, with a namespace-scoped token.

### Added

- **Telemetry.** `Client::obs(namespace)` returns an `ObsClient` that reads the
  metrics and logs the `obs` plugin collects for a namespace: `fleet`,
  `deployment`, `logs` (with `LogQuery` filters and `before` paging) and alert
  rules (`alerts`, `create_alert`, `delete_alert`). Reads go through app-lb's
  `/namespaces/:ns/plugins/obs/…` routes, so a namespace token is enough and
  app-obs's address and credential are never needed.
- **Namespace plugins.** `namespace_plugins`, `install_plugin`,
  `uninstall_plugin` and (fleet scope) `plugin_installs`. `PluginView` gains
  `per_namespace` and `installed_in`.
- **Workload API gaps.** `whoami` (with `WhoAmI::sole_namespace`),
  `start_rollout` / `rollout` for replace-by-rollout with an idempotency key and
  revision check, and `discovery_status`.
- Unparsed variants of the new reads on `client.raw()`, and every new call on
  `blocking::Client`.
- CLI: `heyctl plugins install|uninstall ID [-n NS]`, `heyctl plugins list -n
  NS`, `heyctl plugins installs ID`, `heyctl logs DEPLOYMENT [-n NS] [--since
  --level --grep --backend --limit]`, and `heyctl top -n NS [--window]`. When
  `-n` is omitted, the namespace comes from the token (via `/whoami`) when the
  token is confined to exactly one.
- `examples/namespace_workload.rs`: create, observe, roll out and delete a
  workload with a namespace token.

### Changed

- Repository metadata points at `Heyo-Computer/hws`; docs.rs builds the library
  features.

## 0.1.1 — 2026-10-01

First release on crates.io under the name `hws`. Same code as `heyctl` 0.1.x
(formerly `serverctl`): the async and blocking app-lb clients, the artifact
store client, and the `heyctl` binary, which keeps its name. Library users
change `heyctl::` / `serverctl::` paths to `hws::`.
