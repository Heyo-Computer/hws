# Changelog

Versioned with the [`hws`](https://crates.io/crates/hws) crate; the two
releases share a wire contract and are checked against the same app-lb fixtures.

## 0.8.0 — 2026-12-30

### Added

- `DeploymentSpec.resource_tags` names the tags a deployment copies to the
  resources it creates. They could already be sent and read untyped.

### Changed

- The README examples use the shared admin address.

## 0.7.0 — 2026-12-21

### Added

- `PoolStatus.boot_failure_history` keeps the last 20 boot/create failures,
  oldest first; it survives recovery, spec edits and host restarts.
- `AutoscaleCounts.boot_errors` counts terminal errors reported before a VM
  became ready, and `AutoscaleCounts.last_scheduling_failure_at` gives the
  Unix time of the latest scheduling failure. Both are absent until non-zero.

## 0.6.0 — 2026-12-18

### Added

- `privateNetworks(namespace)` supports listing, creating, reading, updating,
  deleting and reconciling private networks. Updates and deletion require the
  network's current revision to prevent overwriting concurrent changes.
- Private-network types cover subnets, security groups, ingress/egress rules,
  members and reconciliation status. `VmSpec.private_network` selects a network
  and its security groups for a deployment.
- `HealthCheck.replace_after_secs` configures unhealthy-replica replacement.

### Fixed

- The wire-contract check now includes the existing `replace_after_secs` field.

## 0.5.0 — 2026-12-11

### Added

- Scheduled and manual wakes: `ScalingPolicy.schedules` (`ScheduleSpec`),
  `schedules` (`ScheduleStatus`) and `woken_until` on deployment and pool
  status, and `wake(id, awakeForSecs)` for `POST /deployments/:id/wake`.

- `alerting(namespace)`: an `AlertingClient` for the `alerting` plugin —
  `status`, `alerts`, `ack`, `silences`, `silence`, `unsilence`, `checks`,
  `deliveries`, `testReceiver` — and its response types.

- Sandbox lifecycle: `stop`, `start`, `restart({ fresh, waitSecs })`
  (`LifecycleOutcome`); `idle_action: "suspend"` keeps RAM as well as disks.

- Background operations and guest files: `startOperation`, `operation`
  (paged output), `cancelOperation`, `readFile` (`FileRead`), `writeFile`
  (`FileWritten`); `createTransfer`/`transfer` for one-time upload and
  download URLs (`Transfer`).

- Rollouts: `rollout` (`RolloutPolicy`, `PreStop`) on the spec and
  `RolloutView` on status.

- Fleet and capacity: `capacity()` (`Capacity`), `usage()` (`UsageReport`:
  requests and egress per deployment), `placement` on the spec, and the
  fleet's merged status fields.

- Boot and build diagnostics: `last_boot_error`, `image_wait` and
  `pending_vms` on status; `startBuildWith(id, { ref, timeoutSecs })`;
  `build.timeout_secs` and `build_key` on the spec.

- Routes and sites: `upstream_host` on a route; `site.spa_routes`, markdown
  alternates and discovery links.

## 0.4.0 — 2026-10-12

### Added

- `setAuth(id, { provider, publicPaths?, sessionTtlSecs?, basePath?,
  cookieName?, forwardIdentity? })` and `clearAuth(id)`: put a deployment
  behind a namespace auth provider (`heyo`, `google`, …) or take it out.
  `applyGate(spec, gate)` does the same to a spec in hand.

## 0.3.0 — 2026-10-12

### Added

- Artifacts through the `artifacts` plugin: `artifacts(ns)` returns an
  `ArtifactsClient` with `info`, `tags`, `tag`, `setTag`, `deleteTag`,
  `manifest`, `repo` and `setRepo` (visibility).
- Postgres databases through the `postgres` plugin: `postgres(ns)` returns a
  `PostgresClient` with `databases()`, `createDatabase({ name, secret? })` and
  `deleteDatabase(name)`. Mirrors the `hws` crate's `PostgresClient`.
- `PluginView` and `NamespacePlugin` declare `dashboard`, which app-lb already
  sent.
- Redirect routes: `RouteRule.redirect` (`{ to, status, keep_path }`).
- `PoolStatus` declares `boot_failures` and `boot_backoff_secs`.
- `request()` takes a plain-text `text` body.

## 0.2.0

First published release.

### Renamed

- The package is **`@heyocomputer/hws`**, the TypeScript twin of the `hws`
  crate. It was `heyctl` in-tree and never published under that name.
- `Hws` is the client class. `Heyctl` remains exported as the same class, and
  `HwsOptions` as an alias of `HeyctlOptions`, so only the import changes.
- Licensed Apache-2.0, like the rest of the repository.

### Added — parity with hws 0.2.0

- `whoami()` — the credential's tier, confinement and namespace.
- `startRollout(id, { operationId, expectedRevision, spec })` and
  `rollout(id, operationId)` — replace a spec by rolling a verified pool beside
  the old one.
- `discoveryStatus(id, { staged })`.
- `cordonUpstream` / `uncordonUpstream` for static upstreams.
- Namespace plugins: `namespacePlugins(ns)`, `installPlugin(ns, id, config?)`,
  `uninstallPlugin(ns, id)`, `pluginInstalls(id)`.
- Telemetry through the `obs` plugin: `obs(ns)` returns an `ObsClient` with
  `fleet`, `deployment`, `logs` (with the `before` page cursor), `alerts`,
  `createAlert` and `deleteAlert`.
- Namespaces: `namespaces()`, `createNamespace`, `deleteNamespace`.
- Workflows: `workflows`, `workflow`, `createWorkflow`, `replaceWorkflow`,
  `deleteWorkflow`.
- Auth providers: `authProviders(ns?)`, `authProvider`, `authProviderExists`,
  `createAuthProvider`, `deleteAuthProvider`.
- `startMountPull(id, force)`, `disks()`, `feedRss(ns)`, `probe(path)`.
- Errors carry app-lb's machine-readable `code` when it sends one, e.g.
  `plugin_not_installed` / `plugin_disabled` on a `ConflictError`.
- Types: `WhoAmI`, `RolloutOperation`, `DiscoveryStatus`, `NamespaceEntry`,
  `AuthProviderView`, `NamespacePlugin`, `PluginInstalls`, `NamespaceInstall`,
  `ObsFleet`, `ObsFleetRow`, `ObsDeployment`, `ObsLogs`, `ObsLogRow`,
  `ObsAlert`, `ObsMetricBucket`, `ObsLogBucket`, `ObsFreshness`, `LogQuery`,
  `NewAlert`; `PluginView` gains `per_namespace` and `installed_in`.

### Fixed

- The wire-contract test now covers every fixture app-lb writes, including the
  auth-provider and inherited-gate fixtures, a status's `site`, a gate's
  `provider_ref` and the JWT login fields — declarations the types already had
  but the test did not check.

## 0.1.0

The in-tree client: deployments, scaling, exec and shells, secrets, tokens,
feeds, jobs, metrics, certificates and fleet plugins.
