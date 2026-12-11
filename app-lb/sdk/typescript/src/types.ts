/**
 * The admin API's JSON, as types.
 *
 * Every field is optional in practice — app-lb omits what is absent and adds
 * fields over time — so these describe what you *may* find rather than what is
 * guaranteed. The runtime never validates them: an unknown field is carried
 * through untouched, which is what makes a client one version behind still work.
 *
 * `test/wire-contract.test.ts` reads `testdata/wire/*.json`, written by app-lb's
 * own response types, and asserts every key in them is declared here. A field
 * app-lb starts sending fails that test instead of silently going unread.
 */

export type DeploymentKind = "vm" | "static" | "site";

export interface RouteRule {
  host?: string;
  host_suffix?: string;
  path_prefix?: string;
  strip_prefix?: boolean;
  /** The `Host` the upstream receives instead of the client's. */
  upstream_host?: string;
  /** Answer matched requests with a redirect instead of serving them. */
  redirect?: RouteRedirect;
}

export interface RouteRedirect {
  /** Absolute http(s) URL. */
  to: string;
  /** 301 (default), 302, 303, 307 or 308. */
  status?: number;
  /** Append the request path and query to `to`. Defaults to true. */
  keep_path?: boolean;
}

export interface ScalingPolicy {
  min_replicas?: number;
  max_replicas?: number;
  warm_pool?: number;
  target_concurrency?: number;
  scale_to_zero_after_secs?: number;
  cold_start_timeout_secs?: number;
  drain_timeout_secs?: number;
  /** `destroy` deletes; `retain` keeps disks; `suspend` also saves RAM for same-host resume. */
  idle_action?: "destroy" | "retain" | "suspend";
  boot_timeout_secs?: number;
  /**
   * Scheduled wakes: at each cron time the pool is woken (a memory restore
   * under `idle_action: "suspend"`) and held awake for `awake_for_secs`.
   * Pinned or host-local VM deployments only.
   */
  schedules?: ScheduleSpec[];
}

/** One scheduled wake in `scaling.schedules`. */
export interface ScheduleSpec {
  /** 1-48 lowercase letters, digits or `-`; names the hold. */
  name: string;
  /** Five-field cron (`minute hour day-of-month month day-of-week`) or a nickname like `@hourly`. */
  cron: string;
  /** IANA zone the cron is read in, e.g. `America/Denver`. Defaults to UTC. */
  timezone?: string;
  /** How long the pool stays awake from each cron time, 60 to 86400. */
  awake_for_secs: number;
  /** Wake this many seconds before each cron time (0 to 3600) so a cold boot is done by then. */
  lead_secs?: number;
}

/** A schedule's live state, in `DeploymentStatus.schedules`. */
export interface ScheduleStatus {
  name: string;
  cron: string;
  timezone?: string;
  awake_for_secs: number;
  /** Seconds since the epoch: the next cron time less `lead_secs`. */
  next_wake_at?: number;
  /** When the hold in force on the answering host ends, if one is. */
  holding_until?: number;
}

/** What `wake()` answers. */
export interface WakeResponse {
  deployment: string;
  /** When the hold ends, seconds since the epoch. */
  woken_until: number;
  /** `nats`: any host took it and the one running the deployment holds it. `local`: held on the host that answered. */
  delivered: "nats" | "local";
}

/** A command run inside a replica before it is stopped. */
export interface PreStop {
  /** Run through `sh -c` in the guest; its exit status never blocks the stop. */
  command: string;
  /** Defaults to 30. */
  timeout_secs?: number;
}

/**
 * How a VM-template change (or a rolling restart) replaces running replicas.
 * Every field defaults; absent on the wire when it is the default.
 */
export interface RolloutPolicy {
  /** `rolling` (default): new replicas first; `recreate`: drain all, then boot. */
  strategy?: "rolling" | "recreate";
  /** Extra replicas above target while rolling. Default 1 (0 for single-writer state). */
  max_surge?: number;
  /** Replicas allowed below target while rolling. Default 0 (1 for single-writer state). */
  max_unavailable?: number;
  /** How long a new replica must be healthy before it counts as available. */
  min_ready_secs?: number;
  /** No progress for this long pauses the rollout. Default 600. */
  progress_deadline_secs?: number;
  /** How long a drained old replica may finish its work. Default `scaling.drain_timeout_secs`. */
  drain_timeout_secs?: number;
  pre_stop?: PreStop;
  /** SIGTERM grace the daemon gives the guest before killing it. Default 10, max 300. */
  stop_grace_secs?: number;
}

/** Where a deployment's rolling replacement stands. */
export interface RolloutView {
  /** The template revision new replicas boot from. */
  revision: string;
  strategy: "rolling" | "recreate";
  phase: "progressing" | "paused" | "complete";
  /** Why it paused, when it did. */
  reason?: string;
  /** Replicas on the current revision, serving. */
  updated: number;
  /** Old replicas still taking traffic, or booting. */
  stale: number;
  /** Old replicas drained, finishing their in-flight work. */
  draining: number;
  started_at: number;
  last_progress_at: number;
}

export interface ExpectedHeader {
  name: string;
  value: string;
}

export interface HealthCheck {
  /** Require 2xx and one exact response header; rollout requires x-heyo-revision. */
  expected_header?: ExpectedHeader;
  /** `null` means a bare TCP connect rather than an HTTP probe. */
  path?: string | null;
  port?: number;
  timeout_secs?: number;
}

export interface VmSpec {
  driver: "firecracker" | "kvm" | "libvirt";
  image?: string;
  port: number;
  start_command?: string;
  size_class?: "micro" | "mini" | "small" | "medium" | "large" | "xlarge";
  disk_size_gb?: number;
  working_directory?: string;
  env_vars?: Record<string, string>;
  setup_hooks?: string[];
  open_ports?: number[];
  /**
   * Directories every replica boots with, unpacked from tarballs in an artifact
   * store. Attached at boot, so editing this list recycles the pool.
   */
  mounts?: MountSpec[];
  /**
   * A writable directory owned by the deployment rather than by any one VM:
   * captured when a replica retires (rollout, restart, eviction, idle
   * suspend) and seeded into its replacement, with every snapshot pushed to
   * `store`. Requires `scaling.max_replicas: 1`, `warm_pool: 0` and the
   * firecracker driver.
   */
  workspace?: WorkspaceSpec;
  /**
   * Secret values exported to every replica as environment variables,
   * resolved when the VM is created. The spec carries the reference and the
   * store the value — the reason `env_vars` is the wrong place for a token.
   * Resolved in the deployment's own namespace.
   */
  env_from?: SecretEnv[];
  /**
   * A gzipped tarball every replica's `/workspace` is unpacked from at boot.
   * Name it by `archive_id` through the Heyo cloud API, which checks the
   * caller owns it and fills in `s3_key`; app-lb refuses the id alone.
   * Unlike `workspace` nothing is captured back, so it composes with a pool of
   * any size. Mutually exclusive with `workspace`.
   */
  workspace_archive?: WorkspaceArchive;
  /**
   * Where the daemon may fetch `image` from when it does not hold it — a
   * public-image catalog URL with the size and digest the download is
   * verified against. Filled in by cloud from its catalog; leave unset when
   * posting to app-lb directly against a daemon that already has the image.
   */
  image_download_url?: string;
  image_size_bytes?: number;
  image_sha256?: string;
  ttl_seconds?: number;
}

export interface WorkspaceArchive {
  /** The cloud archive id (`ar-…`). */
  archive_id?: string;
  /** The object key the daemon fetches; resolved by cloud, never guessed. */
  s3_key?: string;
  size_bytes?: number;
}

/** `GET /ingress` — where DNS should point a deployment's hostname. Empty until `APP_LB_PUBLIC_IPS` is set. */
export interface Ingress {
  ipv4: string[];
  ipv6: string[];
}

export interface WorkspaceSpec {
  /** Guest path. Defaults to `/workspace`, which `disk_size_gb` then sizes. */
  path?: string;
  /** `s3://bucket[/prefix]`, an `http(s)://` artifact store, or a local store root. */
  store: string;
  /** Tag the newest snapshot is published under (artifact stores). Defaults to `workspace-<id>`. */
  ref?: string;
  auth?: SecretRef;
}

export interface WorkspaceStatus {
  path: string;
  store: string;
  /** The snapshot the pool runs from; `null` is the empty workspace. */
  digest: string | null;
  captured_at: number | null;
  captured_from: string | null;
  files: number;
  bytes: number;
  /** The snapshot the store is known to hold. */
  pushed: string | null;
  pushed_at: number | null;
  push_pending: boolean;
  phase: "idle" | "restoring" | "capturing" | "pushing" | "blocked";
  /** Why no replica can be created right now, when none can. */
  blocked?: string;
  pending?: { sandbox_id: string; then: "kill" | "suspend"; queued_at: number; attempts: number }[];
  last_error?: string;
}

/**
 * One directory handed to every replica of a managed deployment, unpacked from a
 * tarball in an artifact store.
 *
 * The counterpart of `ArtifactSpec` for *data* rather than for the image: the
 * rootfs decides what the guests run, this decides what they hold. A mount whose
 * `digest` is absent has not been pulled on the target host, and a deployment
 * with one has no pool at all — app-lb refuses to boot a guest that would be
 * missing its data. `POST /deployments/:id/mounts/pull` is what fills it in, and
 * registering or editing the deployment starts one of those automatically.
 */
export interface MountSpec {
  /** Absolute path inside the guest. Unique within the deployment, and never
   *  nested inside another mount. */
  path: string;
  /** An `art serve` URL, or an absolute store root on the app-lb host. */
  store: string;
  /** A tag or a 64-hex digest naming a `tar`/`tar.gz` of the directory. */
  ref: string;
  auth?: SecretRef;
  /** Leading path components to drop while unpacking, as
   *  `tar --strip-components` does. */
  strip_components?: number;
  /**
   * Whether the guest mounts it read-only. Defaults to `true`, and is **refused
   * on the `kvm` driver** when false: that driver syncs a writable mount back
   * into the host tree every other replica boots from.
   */
  read_only?: boolean;
  /** What `ref` resolved to on the last pull — which bytes the guests hold. */
  digest?: string;
}

export interface SecretRef {
  secret: string;
  key?: string;
  username?: string;
  /**
   * The namespace the secret lives in. Stamped by app-lb from the
   * deployment's own namespace on register/edit; a value sent by a client is
   * overwritten, so a spec can only ever name secrets behind its own wall.
   */
  namespace?: string;
}

/**
 * Where a managed deployment's guest image is built from. Exactly one of `repo`
 * and `store` is set — both name the Dockerfile, and a build with two recipes
 * has no answer to which one produced the image.
 */
export interface BuildSpec {
  /** Git remote. Absent when the recipe comes from `store`. */
  repo?: string;
  /**
   * An artifact store holding a Dockerfile manifest (`heyvm.dockerfile.v1`):
   * an `art serve` URL, or an absolute store root on the app-lb host.
   */
  store?: string;
  /**
   * Which version of the source to build: a branch, tag or commit for `repo`
   * (absent follows the remote's default branch), or the tag or digest of a
   * Dockerfile manifest for `store`, where it is required.
   */
  ref?: string;
  /** Git source only — a Dockerfile manifest already names its own recipe. */
  dockerfile?: string;
  /** Git source only. */
  context?: string;
  image_name?: string;
  image_size_mb?: number;
  /** A git token for `repo`, or the store's API key for `store`. */
  auth?: SecretRef;
}

export interface ArtifactSpec {
  store: string;
  ref: string;
  auth?: SecretRef;
  grow_gb?: number;
  image_name?: string;
  /** Site bundles only: leading path components to drop while unpacking. */
  strip_components?: number;
}

export interface SiteSpec {
  root: string;
  index?: string;
  not_found?: string;
  spa?: boolean;
  /**
   * With `spa`, the paths the client-side router owns; any other unmatched
   * path is a 404. `*` or `:name` matches one segment, a final `**` the rest.
   * Empty keeps the fallback for every path.
   */
  spa_routes?: string[];
  cache_control?: string;
  /** Alternate file relative to root for HTML requests preferring text/markdown. */
  markdown?: string;
  /** Link response header on HTML pages and their markdown alternates. */
  link?: string;
}

export interface SecretEnv {
  secret: string;
  key?: string;
  as?: string;
  /** Stamped from the deployment's namespace, as on {@link SecretRef}. */
  namespace?: string;
}

export interface UpdateSpec {
  working_dir: string;
  commands: string[];
  env?: Record<string, string>;
  env_from?: SecretEnv[];
  auth?: SecretRef;
  timeout_secs?: number;
  verify_timeout_secs?: number;
}

/**
 * `provider` is a bare string for one and an array for several — they are
 * alternatives, so any one of them admits a request. A gate written before
 * app-tokens existed omits it entirely and means `"google"`.
 */
/** One entry in {@link AuthGate.public_paths}. */
export interface PublicPath {
  path: string;
  /**
   * `public` | `none` | `view` | `admin`. The lower three mirror an app-token's
   * `admin` scope; `public` is the only one that needs no credential.
   */
  scope: "public" | "none" | "view" | "admin";
}

export interface AuthGate {
  provider?: AuthProvider | AuthProvider[];
  /** Required for `google`, meaningless without it. */
  client_id?: string;
  client_secret?: SecretRef;
  allowed_domains?: string[];
  allowed_emails?: string[];
  /**
   * Path prefixes the *sign-in* gate does not sit in front of, and what app-lb
   * requires instead. `public` is the only scope that admits a request
   * presenting no credential; a bare string written by hand means `admin`.
   */
  public_paths?: PublicPath[];
  /**
   * When set, signing in at this gate mints an app-token with this scope and
   * app-lb presents it upstream for the life of the session — so an upstream
   * that authenticates for itself can accept a signed-in person without its
   * own authentication being turned off. Absent means no token is minted.
   */
  session_scope?: "none" | "view" | "admin";
  base_path?: string;
  session_ttl_secs?: number;
  cookie_name?: string;
  cookie_domain?: string;
  redirect_url?: string;
  forward_identity?: boolean;
  /** How to verify a JWT, when `jwt` is among the providers. */
  jwt?: JwtSpec;
  /**
   * Inherit the identity half of this gate — `provider`, the OAuth credentials
   * and allow-lists, `jwt`, `cookie_domain` — from a named provider declared on
   * the deployment's namespace, resolved live on every request. When set, this
   * gate carries only the route-scoped fields (`public_paths`, `session_scope`,
   * `base_path`, `cookie_name`, `redirect_url`, `forward_identity`,
   * `session_ttl_secs`); setting an identity field alongside it is refused.
   */
  provider_ref?: string;
}

export type AuthProvider = "google" | "app-token" | "jwt";

/**
 * How a gate verifies a JWT somebody else issued, and which ones it lets past.
 *
 * The `jwt` provider holds no state: there is no session cookie and no token
 * table, because the credential carries its own proof. Everything the gate needs
 * is therefore configuration — which key, which algorithm, which issuer, which
 * claim is the user, which claims must hold — which is also what makes one gate
 * front the Heyo auth API, an Auth0 tenant or a Keycloak realm.
 *
 * Exactly one of `secret`, `public_key` and `jwks_url` is set.
 */
export interface JwtSpec {
  /** HMAC shared secret (the `HS*` algorithms), as a secret-store reference. */
  secret?: SecretRef;
  /** An inline PEM public key or certificate, for `RS*`/`PS*`/`ES*`. */
  public_key?: string;
  /** The issuer's JWKS endpoint, for a provider that rotates keys. */
  jwks_url?: string;
  /**
   * The signature algorithms this gate accepts, e.g. `["HS256"]`.
   *
   * Required, with no default: the algorithm is named in the token's own header,
   * and a verifier that trusted that would accept an unsigned token.
   */
  algorithms: string[];
  /** The `iss` a token must carry, exactly. Required. */
  issuer: string;
  /** The `aud` a token must carry, if the issuer sets one. */
  audience?: string;
  /**
   * Claims a token must satisfy on top of verifying. A value or a list of them
   * per claim: a list is an OR within that claim, and the map is an AND across
   * claims. A claim that is itself a list — scopes, roles, groups — is satisfied
   * by containing one of the wanted values.
   */
  require?: Record<string, unknown>;
  /** Which claim is forwarded as `x-auth-request-user`. Defaults to `sub`. */
  subject_claim?: string;
  /** Which claim is forwarded as `x-auth-request-email`. Defaults to `email`. */
  email_claim?: string;
  /** Which claim is forwarded as `x-auth-request-name`. Defaults to `name`. */
  name_claim?: string;
  /** Clock skew allowed on `exp`/`nbf`, in seconds. Capped at 300. */
  leeway_secs?: number;
  /**
   * A cookie to read the token from when there is no `Authorization` header —
   * the only way a browser page navigation can carry one. The header wins when
   * both are present.
   */
  cookie?: string;
  /**
   * Heyo Auth `/api/auth/login` endpoint for browser email/password sign-in.
   * Requires `cookie`; app-lb stores neither passwords nor refresh tokens.
   */
  login_endpoint?: string;
  /**
   * Hosted sign-in: where to redirect a token-less *browser* (a request that
   * accepts HTML). The issuer signs the person in, sets the JWT in `cookie`, and
   * redirects back to the URL passed in `login_redirect_param`; app-lb keeps no
   * session of its own. A program still gets a 401. Requires `cookie`, and must
   * be `https://` (loopback `http://` aside).
   */
  login_url?: string;
  /** The query parameter the hosted sign-in reads the return URL from. Only with `login_url`; defaults to `redirect_uri`. */
  login_redirect_param?: string;
  /**
   * Scoped sign-in: the issuer's OAuth authorization endpoint. With
   * `token_url`, a token-less browser is sent through an authorization-code
   * flow (PKCE S256) asking for this deployment's namespace; the token that
   * comes back must name this host (`gateHost`) and namespace, and app-lb keeps
   * a host-only session. Cannot be combined with a `cookie_domain` realm.
   */
  authorize_url?: string;
  /** Scoped sign-in: the issuer's token endpoint, called server to server. */
  token_url?: string;
}

export interface DeploymentSpec {
  id: string;
  /**
   * The namespace this deployment belongs to. Absent means `"default"`.
   * Namespaces segregate use: a namespace-confined token reaches only the
   * deployments in it, and the event feed is kept per namespace.
   */
  namespace?: string;
  /**
   * The heyo account this deployment's VMs are metered to, and the user who
   * registered it. The managed service stamps both from the caller's
   * credential (the namespace's owning account) and ignores what the body
   * says; a self-hosted app-lb keeps what it was sent, usually nothing.
   */
  account_id?: string;
  user_id?: string;
  routes: RouteRule[];
  /** Return HTTP 503 for routed proxy traffic while admin management remains available. */
  maintenance?: boolean;
  vm?: VmSpec;
  scaling?: ScalingPolicy;
  health?: HealthCheck;
  upstreams?: string[];
  discovery?: DiscoverySpec;
  build?: BuildSpec;
  artifact?: ArtifactSpec;
  site?: SiteSpec;
  update?: UpdateSpec;
  auth?: AuthGate;
  feed?: FeedSpec;
  placement?: Placement;
  /** How a template change replaces running replicas; rolling by default. */
  rollout?: RolloutPolicy;
  /** Anything app-lb sent that this build has no name for. */
  [extra: string]: unknown;
}

export interface Placement {
  mode: "pinned" | "spread";
  home?: string;
  hosts?: string[];
}

/** Host image catalog and offload status from GET /images. */
export interface ImageInventory {
  generated_at: number;
  complete: boolean;
  error?: string;
  delete_supported: boolean | null;
  offload: boolean;
  disk_used_pct?: number;
  pressure_pct: number;
  cache_bytes: number | null;
  cache_budget_bytes?: number;
  cache_hits: number;
  cache_misses: number;
  local_bytes: number;
  images: ImageEntry[];
}

export interface ImageEntry {
  name: string;
  source: string;
  tier: string;
  digest?: string;
  store?: string;
  ref?: string;
  grow_gb?: number;
  bytes: number;
  first_seen: number;
  last_used: number;
  pinned: boolean;
  offloaded_to?: string;
  offloaded_at?: number;
  failures: number;
  next_attempt_at: number;
  last_error?: string;
  auth?: SecretRef;
  present: boolean;
  references: ImageReference[];
  kept_because?: string;
}

export interface ImageReference {
  kind: string;
  id?: string;
  deployment?: string;
  operation?: string;
  job?: string;
  ref?: string;
}

export interface ImageSweep {
  skipped?: string;
  pressure: boolean;
  offloaded: string[];
  failed: [string, string][];
}

/** Orchestrator-owned endpoint membership for a static deployment. */
export interface DiscoverySpec {
  service_id: string;
}

/**
 * A deployment's opt-in hooks into its namespace's event feed. Everything
 * defaults to off — a deployment publishes nothing its spec did not ask for.
 */
export interface FeedSpec {
  /** Publish lifecycle events (registered, updated, removed). */
  announce?: boolean;
  /** Publish operational issues (boot failures, cold-start timeouts, …). */
  issues?: boolean;
  /**
   * Serve the namespace's feed as RSS at this path on this deployment's own
   * routes — the only way a feed becomes reachable outside the admin listener.
   * Runs behind the deployment's `auth` gate, if it has one.
   */
  expose?: string;
}

export interface VmStatus {
  sandbox_id: string;
  addr: string;
  in_flight: number;
  healthy: boolean;
  draining: boolean;
  /** Fleet mode, a `spread` deployment's merged status: the host running this VM. */
  host?: string;
}

export interface DeploymentStatus {
  /** Opaque persisted token for conditional service rollout; absent on older servers. */
  rollout_revision?: string;
  spec: DeploymentSpec;
  kind: DeploymentKind;
  desired_replicas: number;
  ready: number;
  pending: number;
  total_in_flight: number;
  vms: VmStatus[];
  /** VMs created or resumed but not yet healthy; absent when there are none. */
  pending_vms?: PendingVmView[];
  /** Present when the spec declares `vm.workspace`. */
  workspace?: WorkspaceStatus;
  /** Present for a site: whether its root on the LB host can serve. */
  site?: SiteRootStatus;
  /** The rolling replacement in progress, or the last one; absent if it never rolled. */
  rollout?: RolloutView;
  /** `scaling.schedules` with each one's next wake; absent when there are none. */
  schedules?: ScheduleStatus[];
  /** When a manual wake holding the pool ends, while one is in force. */
  woken_until?: number;
  /** Fleet mode, merged answers: the host that answered for this deployment. */
  host?: string;
  /** Fleet mode, a `spread` deployment: every host whose VMs are in `vms`. */
  hosts?: string[];
}

/** A site's root as the LB host sees it. */
export interface SiteRootStatus {
  root: string;
  status: "ok" | "missing" | "not_a_directory" | "unreadable" | "empty";
  index_present?: boolean;
  /** Why it cannot serve, and how to fill it. */
  hint?: string;
}

export interface UpstreamTrafficStatus {
  deployment_id: string;
  upstream: string;
  state: "accepting" | "draining" | "drained";
  healthy: boolean;
  in_flight: number;
  reason: string | null;
  started_at: number | null;
}

// -- metrics ---------------------------------------------------------------

export interface StatusCounts {
  total: number;
  c2xx: number;
  c3xx: number;
  c4xx: number;
  c5xx: number;
  errors: number;
}

export interface Bucket {
  /** `null` is the `+Inf` bucket. */
  le: number | null;
  count: number;
}

export interface Histogram {
  count: number;
  sum: number;
  mean: number;
  p50: number;
  p90: number;
  p99: number;
  buckets: Bucket[];
}

export interface AutoscaleCounts {
  vms_created: number;
  vms_drained: number;
  vms_reaped: number;
  scale_up_events: number;
  scale_down_events: number;
  cold_start_waits: number;
  cold_start_hits: number;
  cold_start_timeouts: number;
  boot_timeouts: number;
  /** Creates the daemon refused or that failed client-side, since app-lb started. */
  create_failures: number;
  /** What the most recent failed create said; absent until one has failed. */
  last_create_error?: string;
  /** Rolling replacements that paused at their progress deadline; absent while zero. */
  rollout_stalls?: number;
}

export interface DeploymentMetrics {
  requests: StatusCounts;
  latency_ms: Histogram;
  cold_start_s: Histogram;
  autoscale: AutoscaleCounts;
}

/** What `POST /deployments/:id/{stop,start,restart}` answered. */
export interface LifecycleOutcome {
  /** `stopped`/`stopping` or `running`/`starting`; the `-ing` forms came back before the pool settled. */
  state: "stopped" | "stopping" | "running" | "starting";
  /** Whether a stopped VM keeps its disks (`retain` or `suspend`). */
  retained: boolean;
  /** Absent on older servers; `suspend` preserves RAM as well as disks. */
  idle_action?: "destroy" | "retain" | "suspend";
  /** The VM now serving, once one is. */
  sandbox_id?: string;
  warning?: string;
}

/**
 * `GET /usage`: cumulative billable traffic per (deployment, namespace,
 * account) series. app-lb counts; whoever bills prices it.
 */
export interface UsageReport {
  /** This app-lb process's run; every series id begins with it. */
  boot_id: string;
  /** Unix seconds. */
  generated_at: number;
  /** How long an idle series is kept before it is dropped. */
  retention_secs: number;
  series: UsageSeries[];
}

/** One series of {@link UsageReport}. Totals only grow; a restart starts a new series. */
export interface UsageSeries {
  series_id: string;
  deployment_id: string;
  namespace: string;
  /** `null`: counted, but metered to nobody. */
  account_id: string | null;
  requests: number;
  /** Response body bytes sent to clients. */
  egress_bytes: number;
  first_recorded_at: number;
  last_recorded_at: number;
}

/** `GET /capacity`: the host, and the caller's own pools. */
export interface Capacity {
  host: HostUsage;
  disk_free_bytes?: number;
  disk_total_bytes?: number;
  deployments: number;
  running_vms: number;
  booting_vms: number;
  /** Stopped or memory-suspended VMs: saved state on disk, no running guest. */
  stopped_vms: number;
}

export interface HostUsage {
  available: boolean;
  cpu_count: number;
  cpu_percent: number;
  memory_total_bytes: number;
  memory_used_bytes: number;
  sampled_at_ms: number;
}

export interface FleetPool {
  deployments: number;
  ready: number;
  draining: number;
  pending: number;
  total_in_flight: number;
}

export interface PoolStatus {
  desired_replicas: number;
  ready: number;
  draining: number;
  pending: number;
  total_in_flight: number;
  target_concurrency: number;
  min_replicas: number;
  max_replicas: number;
  warm_pool: number;
  /** `null` means no capacity to divide by — not zero load. */
  utilization: number | null;
  cpu_percent: number | null;
  memory_bytes: number | null;
  boot_timeout_secs: number;
  cold_start_timeout_secs: number;
  /** Failed boots in a row since the last VM that passed its health check. */
  boot_failures: number;
  /**
   * Seconds until the autoscaler may create a VM again while the boot-failure
   * backoff holds it off; `null` when it may create one now. Any spec write
   * clears it.
   */
  boot_backoff_secs: number | null;
  /**
   * The last failed boot's reason, in the daemon's words, until a VM passes
   * its health check. Absent while nothing is failing.
   */
  last_boot_error?: { at: number; error: string };
  /** What the pool waits on before it can create a VM: its image being pulled or built. */
  image_wait?: string;
  /** `scaling.schedules` with each one's next wake; absent when there are none. */
  schedules?: ScheduleStatus[];
  /** When a manual wake holding the pool ends, while one is in force. */
  woken_until?: number;
}

export interface VmView {
  sandbox_id: string;
  addr: string;
  in_flight: number;
  healthy: boolean;
  draining: boolean;
  uptime_secs: number;
  cpu_percent: number | null;
  memory_bytes: number | null;
}

export interface PendingVmView {
  sandbox_id: string;
  age_secs: number;
  status?: string;
}

export interface DeploymentView {
  id: string;
  /** Absent for the default namespace. */
  namespace?: string;
  /** The account this deployment's VMs are metered to, when app-lb knows it. */
  account_id?: string;
  kind: DeploymentKind;
  upstreams: string[];
  /** Whether at least one data-plane route points at this deployment. */
  routed: boolean;
  hosts: string[];
  urls?: string[];
  site_root?: string;
  site_spa?: boolean;
  job_kind?: "build" | "pull" | "update";
  pool: PoolStatus;
  vms: VmView[];
  pending_vms: PendingVmView[];
  metrics: DeploymentMetrics;
  /** See `DeploymentStatus.rollout`. */
  rollout?: RolloutView;
}

export interface ObsStats {
  queued: number;
  dropped: number;
  shipped: number;
  failed: number;
  healthy: boolean;
}

/**
 * Whether app-lb can reach the VM daemon. When it cannot, the autoscaler
 * abandons every tick, so nothing scales or boots and every other number in
 * the metrics response is frozen at whatever it was when the daemon went away.
 */
export interface DaemonSnapshot {
  reachable: boolean;
  /** What the last failed listing said; absent while it is reachable. */
  last_error?: string;
}

export interface MetricsResponse {
  generated_at: number;
  uptime_secs: number;
  host: HostUsage;
  fleet: FleetPool;
  global: DeploymentMetrics;
  obs?: ObsStats;
  /** Absent when `APP_LB_SIEM=0`. */
  security?: SecuritySummary;
  daemon: DaemonSnapshot;
  deployments: DeploymentView[];
  /** How many matched before `limit`/`offset`, so you can page. */
  matched: number;
  tracked_deployments: number;
  /**
   * Sandboxes on the host that no deployment owns — created through the heyvm
   * CLI, the cloud API or the desktop rather than by app-lb. They share the
   * host with every pool. Absent from an older app-lb, empty under
   * `summary=true`, and narrowed to the caller's own accounts for a namespace
   * caller.
   */
  host_sandboxes?: HostSandboxView[];
}

/** One sandbox on the host that app-lb reports but does not manage. */
export interface HostSandboxView {
  sandbox_id: string;
  name: string;
  /** The daemon's status string: `running`, `stopped`, `provisioning`, …. */
  status: string;
  image: string;
  size_class?: string;
  guest_ip?: string;
  uptime_secs: number;
  cpu_percent: number | null;
  memory_bytes: number | null;
  /** The heyo account the sandbox is billed to, when the daemon knows. */
  account_id?: string;
  /** RFC 3339, when the daemon reports it. */
  created_at?: string;
}

// -- host disks ------------------------------------------------------------

export type DiskState = "running" | "stopped" | "orphan" | "unknown";
export type DiskPartKind = "data" | "rootfs" | "mount" | "snapshot" | "other";
export type ArchiveStatus = "running" | "succeeded" | "failed";

export interface DiskPart {
  kind: DiskPartKind;
  path: string;
  bytes: number;
  apparent_bytes: number;
  modified_at: number;
}

export interface ArchiveRecord {
  uri: string;
  at: number;
  bytes: number;
}

export interface DiskInfo {
  sandbox_id: string;
  name?: string;
  deployment?: string;
  state: DiskState;
  claimed: boolean;
  retain: boolean;
  note?: string;
  bytes: number;
  apparent_bytes: number;
  modified_at: number;
  expires_at?: number;
  held_by?: string;
  archived?: ArchiveRecord;
  parts: DiskPart[];
  roots: string[];
}

export interface ArchiveView {
  id: string;
  sandbox_id: string;
  uri: string;
  started_at: number;
  finished_at?: number;
  status: ArchiveStatus;
  bytes: number;
  expected_bytes: number;
  error?: string;
  purged?: boolean;
}

export interface DiskTotals {
  disks: number;
  bytes: number;
  apparent_bytes: number;
  running: number;
  stopped: number;
  orphan: number;
  retained: number;
  expiring_now: number;
  reclaimable_bytes: number;
}

export interface DiskInventory {
  complete: boolean;
  incomplete_reason?: string;
  data_dir: string;
  tmp_dir: string;
  ttl_secs: number;
  sweep_secs: number;
  archive_enabled: boolean;
  archive_on_expire: boolean;
  archive_target?: string;
  free_bytes?: number;
  filesystem_bytes?: number;
  orphan_ttl_secs: number;
  totals: DiskTotals;
  disks: DiskInfo[];
  archives: ArchiveView[];
}

// -- security --------------------------------------------------------------

/** The alert counts carried on `/metrics`, for a status tile. */
export interface SecuritySummary {
  /** Alerts currently held in app-lb's in-memory ring. */
  open: number;
  /** How many of those are `high` or `critical`. */
  urgent: number;
  /**
   * Observations dropped because the analysis queue was full. Non-zero means
   * detection is sampling rather than complete — the figure to watch, since a
   * SIEM that has stopped looking is indistinguishable from a quiet network.
   */
  dropped: number;
  /** Whether the per-source table is full, which means the same for addresses. */
  clients_at_capacity: boolean;
  /** Guard rules currently in force. */
  rules: number;
  /** Requests those rules have refused since app-lb started. */
  blocked: number;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface SecurityAlert {
  /** This host's ring position; restarts with app-lb. Key on `event_id`. */
  id: number;
  /**
   * The finding's own name, the same on every host and every snapshot, and in
   * app-obs's durable record — what to quote when acting on it.
   */
  event_id: string;
  /** Rises as repeats fold in; the newest snapshot has the highest. */
  seq: number;
  /** Epoch millis of the first occurrence folded into this alert. */
  ts: number;
  last_ts: number;
  /** e.g. `auth.brute-force`, `web.sqli`, `traffic.scanner`, `bot.spoofed`. */
  rule: string;
  severity: Severity;
  title: string;
  client?: string;
  /** Absent for admin-plane and unrouted findings. */
  deployment?: string;
  /** Never carries a query string. */
  path?: string;
  /** MITRE ATT&CK technique id, e.g. `T1110`. */
  technique?: string;
  /**
   * Occurrences folded into this alert. A scanner produces one alert whose
   * count climbs, not ten thousand alerts.
   */
  count: number;
  /**
   * The triggering event in ECS field names (`source.ip`, `url.path`, …). A
   * free-form map: app-lb may add fields, and `url.query` is never among them.
   */
  ecs?: Record<string, unknown>;
  /** The automated client a `bot.*` finding is about. Catalog names only —
   * never the raw User-Agent. */
  bot?: BotTag;
  /** What to do about it. Derived server-side, so a client renders rather than
   * reasons. */
  response: AlertResponse;
}

/** The runbook half of an alert: what to check, and what can be applied. */
export interface AlertResponse {
  /** Ordered, short. What to check before refusing anyone's traffic. */
  investigate: string[];
  /** Rules that would mitigate this, ready to `POST /security/rules`. */
  actions: SuggestedAction[];
  /** Present where the obvious action does not do what it looks like it does —
   * notably that guard rules are never applied to app-lb's own admin API. */
  caveat?: string;
}

export interface SuggestedAction {
  /** `block-client`, `block-client-deployment`, `block-path`, `block-agent`,
   * `exempt-client`. */
  kind: string;
  label: string;
  /** What it stops and what it leaves alone. Show this next to the button. */
  effect: string;
  /** Post verbatim to `/security/rules`. */
  rule: RuleSpec;
}

// -- guard rules -----------------------------------------------------------

export type RuleAction = "block" | "allow";

/**
 * Conditions on a request. Every field present must match; absent fields are
 * not checked. All literal — app-lb runs no regular expressions on the request
 * path.
 */
export interface RuleMatch {
  /** An address or CIDR: `203.0.113.9`, `203.0.113.0/24`, `2001:db8::/32`. */
  client?: string;
  host?: string;
  deployment?: string;
  path_prefix?: string;
  path_contains?: string;
  method?: string;
  user_agent_contains?: string;
}

/** The body of `POST /security/rules`. */
export interface RuleSpec {
  action: RuleAction;
  /** At least one condition — an empty match is refused, since it would apply
   * to every request to the data plane. */
  match: RuleMatch;
  /** Seconds from now. Omitted means permanent. */
  expires_in_secs?: number;
  note?: string;
}

/** One rule in force. */
export interface RuleView {
  id: string;
  action: RuleAction;
  match: RuleMatch;
  /** The conditions as a phrase, so a client need not render them. */
  summary: string;
  note?: string;
  created_at: number;
  expires_at?: number;
  /** Cumulative since this rule was created. The number to trust. */
  hits: number;
  last_hit?: number;
  /** `false` under `APP_LB_GUARD_ENFORCE=0`: matched and counted, not refused. */
  enforcing: boolean;
  /**
   * Hits per bucket over the last window, oldest first — see
   * {@link GuardStats.hits_bucket_secs}. In-memory on the LB, so it is absent
   * from the persisted rule file and starts empty after a restart. All-zero
   * means "no hits", not "no data": a rule that has never fired is exactly what
   * this is for spotting.
   *
   * Approximate at bucket boundaries by design — the LB will not take a lock on
   * the request path to make a chart exact. Use `hits` for anything that has to
   * add up.
   */
  hits_recent?: number[];
}

export interface GuardStats {
  rules: number;
  blocked: number;
  /** Requests an `allow` rule exempted from a block. */
  exempted: number;
  enforcing: boolean;
  /** Requests refused per bucket over the last window, oldest first. */
  blocked_recent?: number[];
  /** The same for requests an `allow` rule exempted. */
  exempted_recent?: number[];
  /** Seconds each entry of the `*_recent` series covers. */
  hits_bucket_secs: number;
  /** Total seconds the `*_recent` series spans. */
  hits_window_secs: number;
}

export interface SeverityTotals {
  info: number;
  low: number;
  medium: number;
  high: number;
  critical: number;
}

export interface SiemStats {
  observed: number;
  dropped: number;
  analyzed: number;
  raised: number;
  suppressed: number;
  tracked_clients: number;
  clients_at_capacity: boolean;
}

/** `GET /security`. */
export interface SecurityResponse {
  generated_at: number;
  /** `false` with an empty list when `APP_LB_SIEM=0` — not a 404. */
  enabled: boolean;
  /** Seconds each rate-based rule counts over. */
  window_secs: number;
  /** Newest first. */
  alerts: SecurityAlert[];
  totals: SeverityTotals;
  /** The block rules in force. Served here so a console renders findings and
   * interventions from one fetch. Narrowed for a deployment-scoped token. */
  rules: RuleView[];
  guard: GuardStats;
  /** Withheld from a deployment-scoped token, for whom it would describe
   * traffic it cannot see. */
  stats?: SiemStats;
  /** Automated traffic per deployment. Absent when `APP_LB_BOTS=0`. */
  bots?: BotTrafficView;
}

/** What kind of automated client a request claimed to be. */
export type BotClass =
  | "ai-agent"
  | "ai-crawler"
  | "ai-search"
  | "search-crawler"
  | "seo"
  | "preview"
  | "monitor"
  | "scripted"
  | "scanner"
  | "other-bot";

/**
 * Whether the claim checked out against the operator's published ranges.
 * `claimed`: the ranges have not loaded (or the address is unknown) — never
 * evidence of spoofing. `unverifiable`: the operator publishes no ranges.
 */
export type BotVerification = "verified" | "claimed" | "spoofed" | "unverifiable";

export interface BotTag {
  /** The catalog name, e.g. `GPTBot`, `ChatGPT-User`, `Googlebot`. */
  agent: string;
  operator: string;
  class: BotClass;
  verification: BotVerification;
}

/** Requests from one agent to one deployment, at one verification state. */
export interface BotTrafficRow extends BotTag {
  /** Absent for traffic no deployment matched. */
  deployment?: string;
  /** Requests inside {@link BotTrafficView.window_secs}. */
  requests: number;
  /** Requests since the row appeared. */
  total: number;
  /** Approximate distinct sources (a 64-bit sketch, so it saturates). */
  sources: number;
  first_ts: number;
  last_ts: number;
  /** "Block this agent on this deployment", ready to post. Absent for a
   * spoofed row and for traffic no deployment matched. */
  action?: SuggestedAction;
}

/** One published range list. */
export interface RangeStatus {
  url: string;
  operator: string;
  agents: string[];
  loaded: boolean;
  prefixes: number;
  fetched_at?: number;
  /** The last fetch's failure. A previously loaded list stays in force. */
  error?: string;
}

export interface BotTrafficView {
  window_secs: number;
  /** Busiest first. */
  rows: BotTrafficRow[];
  ranges: RangeStatus[];
  /** `false` under `APP_LB_BOTS_RANGES=0`: nothing is fetched, nothing verified. */
  verifying: boolean;
  at_capacity: boolean;
}

// -- workflows, jobs, secrets, certs --------------------------------------

/** A repository workflow registered with app-lb. */
export interface WorkflowSpec {
  id: string;
  repo: string;
  ref: string;
  path: string;
  network: string;
  /** A stored credential reference, never the credential value. */
  auth?: SecretRef;
  secrets_prefix?: string;
  enabled: boolean;
}

export interface WorkflowList {
  workflows: WorkflowSpec[];
}

export type JobKind =
  | "image-build"
  | "artifact-pull"
  | "mount-pull"
  | "host-update";
export type JobStatus = "running" | "succeeded" | "failed";

export interface JobRecord {
  id: string;
  deployment: string;
  kind: JobKind;
  status: JobStatus;
  started_at: number;
  finished_at?: number | null;
  error?: string | null;
  log: string[];
  repo?: string;
  ref?: string;
  commit?: string;
  dockerfile?: string;
  image?: string;
  /** A build's inputs beyond its commit; the same image and key reuse an earlier build (`reused`). */
  build_key?: string;
  rolled_out?: boolean;
  store?: string;
  artifact?: string;
  digest?: string;
  bytes?: number;
  reused?: boolean;
  /** Site pulls only: the directory the bundle was unpacked into. */
  site_root?: string;
  /** Site pulls only: regular files unpacked. */
  files?: number;
  /**
   * Mount pulls only: one entry per guest mount, in spec order. A mount pull
   * covers every mount on the deployment, so the single `store`/`digest` fields
   * above stay empty on this kind.
   */
  mounts?: MountOutcome[];
  working_dir?: string;
  commands_total?: number;
  commands_run?: number;
  verified?: boolean;
}

/** What one guest mount's pull did. */
export interface MountOutcome {
  /** The guest path, which identifies the mount within the deployment. */
  path: string;
  store: string;
  ref: string;
  digest?: string;
  /** The tree on the app-lb host the guests mount. */
  tree?: string;
  /** Regular files unpacked. Absent on a reuse, where nothing was unpacked. */
  files?: number;
  /** Bytes transferred. `0` with `reused` means the tree was already there. */
  bytes?: number;
  /** Uncompressed size of the tree — what the mount costs the host's disk. */
  unpacked?: number;
  reused?: boolean;
  /** Whether this mount's digest changed, which is what recycles the pool. */
  changed?: boolean;
}

export interface SecretSummary {
  id: string;
  /** The namespace wall the secret sits behind; `default` when unset. */
  namespace: string;
  description: string | null;
  /** Key *names*. Values never leave app-lb. */
  keys: string[];
  updated_at: number;
  encrypted_at_rest: boolean;
}

export interface CertStatus {
  host: string;
  not_after: string;
  issuer: string;
  needs_renewal: boolean;
}

/** A large-file transfer, from `/deployments/:id/transfers`. */
export interface Transfer {
  id: string;
  deployment: string;
  direction: "in" | "out";
  path: string;
  extract: "none" | "tar" | "tar.gz" | "auto";
  strip_components?: number;
  state: "awaiting_upload" | "uploaded" | "applying" | "applied" | "collecting" | "ready" | "failed";
  created_at: number;
  expires_at: number;
  max_bytes: number;
  size?: number;
  sha256?: string;
  sandbox_id?: string;
  error?: string;
  /** In: where to `PUT` the bytes. Only in the create response. */
  upload_url?: string;
  /** Out: where to `GET` them, up to three times. Only in the create response. */
  download_url?: string;
}

/** A background command in a sandbox, from `/deployments/:id/operations`. */
export interface Operation {
  id: string;
  deployment: string;
  /** The VM it runs in; an operation never moves. */
  sandbox_id: string;
  boot_id: string;
  /** Its directory in the guest: `cmd`, `out`, `pid`, `exit`. */
  dir: string;
  /** The first 200 characters of the command. */
  command: string;
  cwd?: string;
  /** Names of the environment it was given; values are never recorded. */
  env_keys?: string[];
  created_at: number;
  finished_at?: number;
  max_runtime_secs: number;
  state: "running" | "cancelling" | "succeeded" | "failed" | "cancelled" | "timed_out" | "lost";
  exit_code?: number;
  output_bytes: number;
  error?: string;
  cancel_requested_at?: number;
  timed_out?: boolean;
  /** A page of output, on `GET …/operations/:op`. */
  output?: OutputPage;
  /** The guest could not be asked just now; this is the last known record. */
  stale?: boolean;
}

/** A page of an operation's output. */
export interface OutputPage {
  offset: number;
  bytes: number;
  next_offset: number;
  total_bytes: number;
  encoding: "utf-8" | "base64";
  data: string;
}

/** `GET /deployments/:id/files`: a byte range of a file in the guest. */
export interface FileRead {
  sandbox_id: string;
  path: string;
  size: number;
  offset: number;
  bytes: number;
  /** Where the next read starts; absent at the end of the file. */
  next_offset?: number;
  encoding: "utf-8" | "base64";
  content: string;
}

/** `PUT /deployments/:id/files`. */
export interface FileWritten {
  sandbox_id: string;
  path: string;
  wrote: number;
  size: number;
}

export interface ExecOutput {
  sandbox_id: string;
  exit_code: number;
  stdout: string;
  stderr: string;
  /** stdout and stderr interleaved as the guest wrote them. */
  output: string;
}

export interface EvictOutcome {
  sandbox_id: string;
  /** `killed` (immediate) or `draining` (still serving what it has). */
  outcome: "killed" | "draining";
}

// -- app-tokens ------------------------------------------------------------

/** What a token may do on the admin API. */
export type AdminScope = "none" | "view" | "admin";

export interface TokenSummary {
  id: string;
  name: string;
  admin: AdminScope;
  /**
   * The namespace this token is confined to, if any. Inside it, an empty
   * `deployments` list means every deployment there; outside it the token
   * reaches nothing.
   */
  namespace?: string;
  /** Deployment ids, or `["*"]` for all of them. */
  deployments: string[];
  created_at: number;
  expires_at?: number;
  /**
   * `undefined` also means "not used since the store was last written" — the
   * stamp is flushed opportunistically, not per request.
   */
  last_used_at?: number;
  /** Minted at a control plane and valid on every server that mirrors it. */
  fleet?: boolean;
  /**
   * Set when this server holds the token only as a mirror: the control plane
   * it came from, which is where it is changed or revoked.
   */
  mirrored_from?: string;
}

// -- the event feed --------------------------------------------------------

/** One namespace that has feed events, from `GET /feeds`. */
export interface FeedIndexEntry {
  namespace: string;
  events: number;
}

/**
 * One event from a namespace's feed (`GET /feeds/:ns?format=json`) — the same
 * entries the RSS document carries; `id` is the RSS `<guid>`.
 */
export interface FeedEvent {
  id: number;
  /** When the event first happened (unix seconds). */
  ts: number;
  /** When it last happened — repeats of the same issue fold into one entry. */
  last_ts: number;
  count: number;
  namespace: string;
  deployment: string;
  kind: "deployed" | "updated" | "removed" | "issue";
  title: string;
  detail: string;
}

/**
 * The reply to a mint. **`token` is the only time the secret is returned** —
 * app-lb stores only its hash and no endpoint reads it back.
 */
export interface MintedToken extends TokenSummary {
  token: string;
}

/** `GET /api/plugins` — a built-in plugin, its stored record and its live status. */
export interface PluginView {
  id: string;
  name: string;
  description: string;
  /** JSON Schema for `config`. Advisory; app-lb validates on write. */
  config_schema: unknown;
  enabled: boolean;
  /** Kept while disabled, so re-enabling does not lose it. */
  config: unknown;
  updated_at: number;
  /** Why the last apply failed. A plugin can be enabled *and* failing. */
  last_error?: string;
  /** Whatever the plugin reports about itself; the shape is per plugin. */
  status: unknown;
  /** Whether namespaces install this plugin themselves. */
  per_namespace?: boolean;
  /** The namespaces that have, for a per-namespace plugin. */
  installed_in?: string[];
  /**
   * Where its dashboard sits on a namespace's surface (`ui`), for a plugin that
   * has one; app-lb frames it at `/namespaces/<ns>/plugin-console/<id>`.
   */
  dashboard?: string | null;
}

// -- whoami ------------------------------------------------------------------

/**
 * `GET /whoami` — what the server makes of the credential presented. Needs no
 * tier, so it answers even for a token every other route refuses.
 */
export interface WhoAmI {
  /** `ungated`, `operator`, `app-token` or `federated`. */
  caller: string;
  /** `none`, `view`, `admin` — or `unchecked` on an ungated listener. */
  admin_scope: string;
  /** Whether this credential may use the fleet-wide routes. */
  fleet: boolean;
  /** Whether it is behind a namespace wall. */
  confined: boolean;
  may: { read_view_routes: boolean; use_admin_routes: boolean; [extra: string]: unknown };
  token?: { id: string; name: string; [extra: string]: unknown };
  /** An app-token's namespace, when it is confined to one. */
  namespace?: string;
  /** `["*"]` is every deployment; empty on a namespace token is all of it. */
  deployments?: string[];
  expires_at?: number;
  expires_in_secs?: number;
  /** A federated caller's identity, as the auth service reported it. */
  subject?: unknown;
  /** A federated caller's namespaces and its tier in each. */
  namespaces?: Record<string, string>;
  detail?: string;
  note?: string;
  [extra: string]: unknown;
}

// -- rollouts ----------------------------------------------------------------

/** `POST /deployments/:id/rollouts` and `GET …/rollouts/:operation`. */
export interface RolloutOperation {
  operation_id: string;
  deployment: string;
  /** The `rollout_revision` the operation was admitted against. */
  source_revision: string;
  target_spec_sha256: string;
  /** `running`, `succeeded`, `failed` or `reconciliation_required`. */
  status: string;
  phase: string;
  readiness_verified: boolean;
  previous_stopped: boolean;
  error?: string | null;
  preparation_stage?: string | null;
  /** Present once a failed rollout's candidates have been reclaimed. */
  failure_settlement?: unknown;
  [extra: string]: unknown;
}

// -- discovery ---------------------------------------------------------------

/** `GET /deployments/:id/discovery-status`. camelCase on the wire. */
export interface DiscoveryStatus {
  serviceId: string;
  sourceUrl?: string | null;
  version?: number | null;
  /** The regional discovery state; its shape belongs to the regional protocol. */
  regional?: unknown;
  upstreams: { peer: string; draining: boolean; inFlight: number; [extra: string]: unknown }[];
  [extra: string]: unknown;
}

// -- namespaces, auth providers ----------------------------------------------

/** `GET /namespaces` — one namespace the credential can see. */
export interface NamespaceEntry {
  namespace: string;
  /** How many of its deployments this credential may view. */
  deployments: number;
  /** Whether it was declared, rather than only named by a deployment. */
  declared: boolean;
  description?: string;
  created_at?: number;
  [extra: string]: unknown;
}

/** `GET /auth-providers` — a declared identity provider. */
export interface AuthProviderView {
  name: string;
  namespace: string;
  description?: string;
  created_at: number;
  provider: AuthProvider | AuthProvider[];
  client_id?: string;
  client_secret?: SecretRef;
  allowed_domains?: string[];
  allowed_emails?: string[];
  jwt?: JwtSpec;
  cookie_domain?: string;
  [extra: string]: unknown;
}

// -- namespace plugins -------------------------------------------------------

/**
 * `GET /namespaces/:ns/plugins` — a plugin as one namespace sees it. `enabled`
 * is the operator's fleet switch; `installed` is this namespace's. A plugin
 * does nothing for a namespace unless both are true.
 */
export interface NamespacePlugin {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  installed: boolean;
  installed_at?: number;
  /** `token:<id>` or `user:<id>`; absent for the operator. */
  installed_by?: string;
  config?: unknown;
  /** Where its dashboard sits on the namespace's surface, if it has one. */
  dashboard?: string | null;
  [extra: string]: unknown;
}

export interface NamespaceInstall {
  installed_at: number;
  installed_by?: string | null;
  config: unknown;
  [extra: string]: unknown;
}

/** `GET /api/plugins/:id/installs` — fleet scope only. */
export interface PluginInstalls {
  plugin: string;
  enabled: boolean;
  namespaces: string[];
  installs: Record<string, NamespaceInstall>;
  [extra: string]: unknown;
}

// -- telemetry (the obs plugin) ----------------------------------------------

/** Whether recently ingested telemetry is queryable yet. */
export interface ObsFreshness {
  buffered_rows: number;
  flush_secs: number;
  dropped: number;
  [extra: string]: unknown;
}

/** One time bucket. A `null` measure means nothing was sampled, not zero. */
export interface ObsMetricBucket {
  /** Bucket start, epoch milliseconds UTC. */
  t: number;
  requests_per_sec?: number | null;
  errors_per_sec?: number | null;
  mean_latency_ms?: number | null;
  p50_ms?: number | null;
  p90_ms?: number | null;
  p99_ms?: number | null;
  cpu_percent?: number | null;
  memory_bytes?: number | null;
  in_flight?: number | null;
  ready?: number | null;
  pending?: number | null;
  draining?: number | null;
  [extra: string]: unknown;
}

export interface ObsLogBucket {
  t: number;
  lines: number;
  errors: number;
  [extra: string]: unknown;
}

export interface ObsFleetRow {
  id: string;
  buckets: ObsMetricBucket[];
  log_buckets: ObsLogBucket[];
  latest: ObsMetricBucket;
  log_lines: number;
  error_logs: number;
  [extra: string]: unknown;
}

/** `…/plugins/obs/api/fleet` — a namespace's telemetry overview. */
export interface ObsFleet {
  generated_at_ms: number;
  from_ms: number;
  to_ms: number;
  step_secs: number;
  window: string;
  windows: string[];
  retain_days: number;
  freshness: ObsFreshness;
  /** Operator view only; absent in a namespace's. */
  host?: ObsMetricBucket[];
  deployments: ObsFleetRow[];
  /** Operator view only. */
  host_sandboxes?: unknown;
  [extra: string]: unknown;
}

/** `…/plugins/obs/api/deployments/:id`. */
export interface ObsDeployment {
  id: string;
  generated_at_ms: number;
  from_ms: number;
  to_ms: number;
  step_secs: number;
  window: string;
  windows: string[];
  retain_days: number;
  freshness: ObsFreshness;
  buckets: ObsMetricBucket[];
  log_buckets: ObsLogBucket[];
  latest: ObsMetricBucket;
  log_lines: number;
  error_logs: number;
  /** Backends that logged in the window. */
  backends: string[];
  [extra: string]: unknown;
}

/** One stored log line. */
export interface ObsLogRow {
  /** Epoch milliseconds UTC. */
  ts: number;
  level?: string | null;
  /** `stdout`, `stderr`, `console`, `access`, `security`, … */
  source: string;
  message: string;
  backend?: string | null;
  host?: string | null;
  /** The structured payload, still a JSON string. */
  fields?: string | null;
  [extra: string]: unknown;
}

/** `…/plugins/obs/api/deployments/:id/logs` — one page, newest first. */
export interface ObsLogs {
  id: string;
  from_ms: number;
  to_ms: number;
  rows: ObsLogRow[];
  /**
   * Pass back as `before` for the next page; `null` at the end. Inclusive, so
   * the next page may repeat lines from the same millisecond.
   */
  next_before_ms: number | null;
  limit: number;
  [extra: string]: unknown;
}

/** An alert rule, from `…/plugins/obs/api/alerts`. */
export interface ObsAlert {
  id: string;
  deployment: string;
  namespace?: string | null;
  /** `errors` — errors over the trailing minute. */
  metric: string;
  threshold: number;
  webhook_url: string;
  [extra: string]: unknown;
}

// -- databases (the postgres plugin) -----------------------------------------

/** One database in {@link PostgresDatabases}. */
export interface PostgresDatabase {
  /** The name the namespace asked for, e.g. `app`. */
  name: string;
  /** The physical database (and role) on pg-fc, e.g. `ns_team_a_app`. */
  database: string;
  user: string;
  created_by: string | null;
  created_at: number;
  /** The namespace secret holding its credentials (`pg-<name>`), while it exists. */
  secret: string | null;
  /** Whether pg-fc still has it; `null` when pg-fc could not be asked. */
  live: boolean | null;
  /** pg-fc's storage tier for it, e.g. `warm`. */
  tier: string | null;
  [extra: string]: unknown;
}

/** `…/plugins/postgres/api/databases` — a namespace's databases. Never carries a password. */
export interface PostgresDatabases {
  namespace: string;
  /** Where every database is reached: the region's pg-fc pooler. */
  host: string;
  port: number;
  sslmode: string;
  /** The most databases this host lets one namespace have. */
  limit: number;
  databases: PostgresDatabase[];
  /** Why pg-fc could not say which databases are live; the list is still complete. */
  error: string | null;
  [extra: string]: unknown;
}

/**
 * The reply to creating a database. **`password` (and `url`, which embeds it)
 * is the only time the credential is returned**; unless created without one, it
 * is also in the namespace secret named by `secret`.
 */
export interface CreatedPostgresDatabase {
  name: string;
  database: string;
  user: string;
  password: string;
  host: string;
  port: number;
  sslmode: string;
  /** `postgres://user:password@host:port/database?sslmode=…`. */
  url: string | null;
  /** The namespace secret the credentials were written to (`pg-<name>`). */
  secret: string | null;
  /** Why the secret could not be written, when it was asked for and was not. */
  secret_error: string | null;
  /** `provisioning`: the credential works now; the VM comes up in the background. */
  status: string;
  note: string;
  [extra: string]: unknown;
}

/** The reply to deleting a database: its credential is revoked; data and secret stay. */
export interface DeletedPostgresDatabase {
  deleted: string;
  database: string;
  /** The `pg-<name>` secret left behind, if any. */
  secret_kept: string | null;
  note: string;
  [extra: string]: unknown;
}

// -- alerts (the alerting plugin) -------------------------------------------

/** A receiver in {@link AlertingStatus}. Never carries the webhook's path. */
export interface AlertingReceiver {
  id: string;
  /** `generic`, `slack` or `agent`. */
  format: string;
  /** Scheme, host and port only. */
  endpoint: string;
  /** Whether requests carry `X-Heyo-Signature`. */
  signed: boolean;
  [extra: string]: unknown;
}

/** A rule in {@link AlertingStatus}. */
export interface AlertingRuleSummary {
  id: string;
  /** A deployment id, or `*`. */
  deployment: string;
  /** The condition's `type`, e.g. `no_healthy_replicas`. */
  condition: string;
  severity: string;
  receivers: string[];
  /** Agents first, then people; `null` when the rule has no policy. */
  escalation?: AlertingEscalation | null;
  [extra: string]: unknown;
}

/** Who hears about an incident, and when a person must. */
export interface AlertingEscalation {
  agent_receivers?: string[];
  ack_within_secs?: number;
  human_receivers?: string[];
  notify_humans_at?: "info" | "warning" | "critical";
  [extra: string]: unknown;
}

/** `…/plugins/alerting/api/status`. */
export interface AlertingStatus {
  namespace: string;
  receivers: AlertingReceiver[];
  rules: AlertingRuleSummary[];
  /** How many checks are configured. */
  checks: number;
  firing: number;
  pending: number;
  /** Incidents handed to people and not yet acknowledged by one. */
  escalated: number;
  /** The newest incident revision: `incidents?after=` resumes from here. */
  rev: string;
  silences: number;
  /** When rules were last evaluated (unix seconds). */
  last_tick: number | null;
  /** Why the plugin's state could not be read; acks and silences are refused meanwhile. */
  state_error: string | null;
  [extra: string]: unknown;
}

/** One alert: one rule on one deployment. */
export interface AlertingAlert {
  /** Stable for the `(namespace, rule, deployment)`. */
  fingerprint: string;
  rule: string;
  deployment: string;
  severity: string;
  condition: string;
  /** `pending`, `firing` or `resolved`. */
  status: string;
  summary: string;
  pending_since: number;
  started_at?: number;
  resolved_at?: number;
  /** Whether the firing webhook went out (it is held while silenced). */
  notified: boolean;
  last_notified_at?: number;
  acked_by?: string;
  acked_at?: number;
  ack_comment?: string;
  labels: Record<string, string>;
  /** Whether a silence matches it now. */
  silenced: boolean;
  /** `open`, `acknowledged`, `escalated` or `resolved`. */
  phase: string;
  /** Who is handling it. */
  owner?: AlertingActor;
  escalated_at?: number;
  escalation_reason?: string;
  /** What happened, oldest first. */
  timeline?: AlertingEntry[];
  proposals?: AlertingProposal[];
  /** The security findings behind a `security_events` incident. */
  evidence?: AlertingEvidence[];
  /** The namespace revision of the incident's last change. */
  rev: number;
  [extra: string]: unknown;
}

/** Who did something to an incident. */
export interface AlertingActor {
  /** `system`, `agent` or `human`. */
  kind: string;
  /** `user:<id>`, `token:<id>`, `operator` or `alerting`. */
  id: string;
  [extra: string]: unknown;
}

/** One entry of an incident's timeline. */
export interface AlertingEntry {
  ts: number;
  /** `fired`, `notified`, `acked`, `note`, `action`, `proposal`, `approved`, `rejected`, `escalated` or `resolved`. */
  kind: string;
  actor: AlertingActor;
  text?: string;
  [extra: string]: unknown;
}

/** An action an agent proposed for a person to approve. */
export interface AlertingProposal {
  id: string;
  /** `guard_rule`, `silence` or `security_group`. */
  kind: string;
  body: unknown;
  rationale: string;
  /** `pending`, `approved` or `rejected`. */
  status: string;
  proposed_by: AlertingActor;
  proposed_at: number;
  decided_by?: AlertingActor;
  decided_at?: number;
  outcome?: string;
  [extra: string]: unknown;
}

/** A security finding behind an incident, as app-obs reported it. */
export interface AlertingEvidence {
  event_id: string;
  rule: string;
  severity: string;
  title: string;
  /** Epoch milliseconds. */
  ts: number;
  count: number;
  client?: string;
  deployment?: string;
  [extra: string]: unknown;
}

/** `…/plugins/alerting/api/incidents?after=<rev>`: changes after the cursor, oldest first. */
export interface AlertingIncidents {
  namespace: string;
  incidents: AlertingAlert[];
  /** Pass back as `after`. */
  next_after: string;
  /** The namespace's newest revision. */
  rev: string;
  /** More changes are waiting; ask again. */
  more: boolean;
  [extra: string]: unknown;
}

/** `…/plugins/alerting/api/alerts`. */
export interface AlertingAlerts {
  namespace: string;
  /** Pending and firing. */
  active: AlertingAlert[];
  /** Recently resolved, newest first. */
  resolved: AlertingAlert[];
  [extra: string]: unknown;
}

/** What a silence matches. An unset matcher matches anything. */
export interface AlertingSilenceMatchers {
  rule?: string;
  deployment?: string;
  severity?: string;
  [extra: string]: unknown;
}

/** A silence: notifications for matching alerts are held until `until`. */
export interface AlertingSilence {
  id: string;
  matchers: AlertingSilenceMatchers;
  /** Unix seconds. */
  until: number;
  comment: string;
  created_by?: string;
  created_at: number;
  [extra: string]: unknown;
}

/** `…/plugins/alerting/api/silences`. */
export interface AlertingSilences {
  namespace: string;
  silences: AlertingSilence[];
  [extra: string]: unknown;
}

/** The reply to removing a silence. */
export interface DeletedAlertingSilence {
  deleted: string;
  [extra: string]: unknown;
}

/** The last run of an {@link AlertingCheck}. */
export interface AlertingCheckResult {
  id: string;
  deployment: string;
  path: string;
  ok: boolean;
  passing: number;
  total: number;
  last_error?: string;
  checked_at: number;
  [extra: string]: unknown;
}

/** One configured check and its last result. */
export interface AlertingCheck {
  id: string;
  deployment: string;
  path: string;
  interval_secs: number;
  expect_status?: number;
  min_passing: number;
  /** `null` until the check first runs. */
  result: AlertingCheckResult | null;
  [extra: string]: unknown;
}

/** `…/plugins/alerting/api/checks`. */
export interface AlertingChecks {
  namespace: string;
  checks: AlertingCheck[];
  [extra: string]: unknown;
}

/** One webhook. */
export interface AlertingDelivery {
  /** Also sent as `X-Heyo-Delivery`. */
  delivery_id: string;
  receiver: string;
  /** `alert.firing`, `alert.resolved` or `alert.test`. */
  event: string;
  fingerprint?: string;
  /** `queued`, `retrying`, `delivered`, `failed` or `dropped`. */
  status: string;
  attempts: number;
  response_status?: number;
  last_error?: string;
  created_at: number;
  updated_at: number;
  [extra: string]: unknown;
}

/** `…/plugins/alerting/api/deliveries`: the last webhooks, newest first. */
export interface AlertingDeliveries {
  namespace: string;
  deliveries: AlertingDelivery[];
  [extra: string]: unknown;
}

/** The reply to `POST …/alerting/api/receivers/:id/test`. */
export interface AlertingTestDelivery {
  delivery_id: string;
  receiver: string;
  /** `queued`: follow it in the delivery log. */
  status: string;
  [extra: string]: unknown;
}

// -- artifacts (the artifacts plugin) ----------------------------------------

/** `…/plugins/artifacts/api` — the namespace's view of the store. Never names it. */
export interface ArtifactStoreInfo {
  namespace: string;
  /** Whether this app-lb fronts a global store at all. */
  available: boolean;
  /** Whether it holds the store's key, so the namespace can publish. */
  writable: boolean;
  /** What every tag and repository of the namespace starts with: `<ns>/`. */
  prefix: string;
  [extra: string]: unknown;
}

/** A tag and the digest it points at. */
export interface ArtifactTag {
  /** `<ns>/<repo>:<tag>`. */
  tag: string;
  /** A 64-hex sha256 of a manifest (or a blob). */
  digest: string;
  [extra: string]: unknown;
}

/** One tag in an {@link ArtifactRepo}. */
export interface ArtifactRepoTag {
  tag: string;
  /** The part after `:`. */
  name: string;
  digest: string;
  [extra: string]: unknown;
}

/** A repository: the part of a tag before `:`, with what was said about it. */
export interface ArtifactRepo {
  /** `<ns>/<repo>`. */
  repo: string;
  /** Public repositories are on the hub and pull without a credential. */
  public: boolean;
  description: string | null;
  /** Unix seconds of the last metadata change. */
  updated: number;
  /** Absent in the answer to `setRepo`. */
  tags?: ArtifactRepoTag[];
  [extra: string]: unknown;
}
