# MCP server

`heyo-mcp` is a Model Context Protocol server that gives coding agents such as Claude Code tools for HWS sandboxes, app-lb deployments, app-obs logs and metrics, ci runs and the artifact store.

## What it is

The server lives in `mcp/` (TypeScript, Node 22). It exposes two kinds of tool:

- **Sandbox tools** boot a microVM, run commands in it (short ones, or long ones detached), and move files in and out. A sandbox is an app-lb deployment with no route, so these go to app-lb like everything else; the server never calls the Heyo cloud API.
- **Fleet tools** operate on [app-lb](app-lb.md), [app-obs](app-obs.md), [ci](ci.md) and the [artifact store](artifacts.md). Several diagnostic tools answer questions that span services. For example, `diagnose_empty_pool` combines app-lb's pool state, app-obs's logs and the metrics that explain why a pool won't fill.

It runs in two modes:

| Mode | When | How callers authenticate |
|---|---|---|
| stdio (default) | An agent launches it locally | Credentials come from the environment the agent host starts it in |
| HTTP | `HEYO_MCP_HTTP_PORT` is set. It runs as an app-lb deployment, shared by many callers. | app-lb's gate in front, plus the caller's own bearer token forwarded upstream |

Every service is optional. A service you don't configure still lists its tools, and calling one returns an error naming the variable to set. The sandbox tools need only app-lb.

## Install

```sh
cd mcp
npm install
npm run build        # compiles to mcp/dist/
npm test             # optional: node --test over dist/*.test.js
```

### Claude Code, hosted server

Heyo runs the server at `https://mcp.heyo.work/mcp` (streamable HTTP), next to the production app-lb in us5 (`admin.us5.heyo.work`). Point Claude Code at it with an app-lb token:

```sh
claude mcp add --transport http heyo https://mcp.heyo.work/mcp \
  --header "Authorization: Bearer applb_…"
```

A namespace user mints that token from the app-lb dashboard's "Get started" card (or **App-tokens → New token**). It is an `admin`-tier token confined to their namespace and expires within 90 days; see [app-lb auth](app-lb-auth.md#namespace-admins-mint-their-own-tokens). The `applb_*` and `sandbox_*` tools work with it. The app-obs and ci tools do not yet, because those gates live in the `default` namespace (see [Limits and known gaps](#limits-and-known-gaps)).

The `sandbox_*` tools work on the hosted server with the same app-lb token: a sandbox is an app-lb deployment with no route, and every sandbox tool goes to app-lb. Your token's namespace is used wherever you leave `namespace` out.

A namespace on us2 (`admin.us2.heyo.work`) uses that region's server, `https://mcp.us2.heyo.work/mcp`, the same way. [Onboarding](onboarding.md) lists each region's endpoint.

### Claude Code, local server

```sh
claude mcp add heyo \
  -e APPLB_URL=https://admin.us5.heyo.work -e APPLB_TOKEN=applb_… \
  -- node /path/to/hws/mcp/dist/index.js
```

Or in a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "heyo": {
      "command": "node",
      "args": ["/path/to/hws/mcp/dist/index.js"],
      "env": {
        "APPLB_URL": "http://127.0.0.1:9090",
        "APPLB_TOKEN": "applb_…"
      }
    }
  }
}
```

Other MCP hosts work the same way: run `node /path/to/hws/mcp/dist/index.js` over stdio with the variables below in its environment. The server writes logs to stderr only, because stdout carries the protocol. At startup it prints a ready line listing the configured services, plus a `CREDENTIAL FAULT` banner for configuration left over from the Heyo-cloud era (a `HEYO_API_KEY` without `APPLB_URL`, or an `APPLB_URL` at cloud's `/namespaces/<ns>/lb` door).

After connecting, call `heyo_status` first. It reports which services the server can reach and what each says about itself.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `APPLB_URL` | unset | app-lb's admin API, for example `https://admin.us5.heyo.work` or `http://127.0.0.1:9090`. Required by every app-lb and sandbox tool. |
| `APPLB_NAMESPACE` | the token's own | The namespace tools name when the caller does not. Without it, a namespace token's namespace comes from app-lb's `/whoami`. |
| `APPLB_TOKEN` | unset | Bearer token for app-lb: an `applb_…` app token. |
| `APPLB_BASIC` | unset | `user:pass`, or a complete `Basic …` header, for a password-gated app-lb. Sent byte for byte. |
| `APP_OBS_URL` | unset | app-obs base URL. |
| `APP_OBS_API_TOKEN` | unset | Bearer token for app-obs query routes. |
| `CI_URL` | unset | ci base URL. Use ci's own listener (see [ci behind a gate](#ci-behind-an-app-lb-gate)). |
| `CI_TOKEN` | unset | A repository submit token (`git config ci.token`), used by `ci_run_status` and `ci_run_logs`. |
| `ART_URL` | unset | Artifact store base URL. |
| `ART_API_KEY` | unset | The store's own key, sent as `x-api-key`. |
| `ART_GATE_TOKEN` | `APPLB_TOKEN` | App token for an app-lb gate in front of the store, sent as `Authorization`. |
| `HEYO_MCP_TIMEOUT_MS` | `30000` | Timeout per upstream request. |
| `HEYO_MCP_HTTP_PORT` | unset | Set this to serve HTTP instead of stdio. |
| `HEYO_MCP_HTTP_HOST` | `127.0.0.1` | HTTP bind address. |
| `HEYO_MCP_REQUIRE_IDENTITY` | on | HTTP mode: refuse requests without an app-lb forwarded identity. Set `0` to disable (see [Hosted mode](#hosted-mode)). |
| `HEYO_MCP_PUBLIC_URL` | unset | HTTP mode: the server's public origin, without a path, for example `https://mcp.heyo.work`. Used for [sign-in](#sign-in-oauth). |
| `HEYO_MCP_AUTH_SERVER` | unset | HTTP mode: the OAuth authorization server's issuer URL. Setting it together with `HEYO_MCP_PUBLIC_URL` turns [sign-in](#sign-in-oauth) on. |
| `HEYO_MCP_SCOPES` | unset | HTTP mode: scopes to advertise, separated by spaces. |
| `HEYO_MCP_REGIONS` | unset | HTTP mode: JSON mapping a region id to that region's `applb` and `remote` URLs, for signed-in callers. |

### Minimal configurations

A namespace on Heyo's app-lb. The token covers sandboxes and deployments, and its namespace comes from app-lb:

```sh
APPLB_URL=https://admin.us5.heyo.work
APPLB_TOKEN=applb_…
```

Self-hosted HWS fleet, run on the app-lb host:

```sh
APPLB_URL=http://127.0.0.1:9090
APPLB_TOKEN=applb_…
APP_OBS_URL=http://127.0.0.1:9600
APP_OBS_API_TOKEN=…
CI_URL=http://127.0.0.1:9555
CI_TOKEN=…
ART_URL=http://127.0.0.1:8090
ART_API_KEY=…
```

## Credentials

Three kinds of credential are involved. They are not interchangeable. (A Heyo cloud API key, `heyo_api_…`, is not one of them: nothing here calls the cloud.)

| Credential | Looks like | Accepted by |
|---|---|---|
| app-lb app token | `applb_…` | app-lb's admin API (deployments and sandboxes), and app-lb auth gates in front of deployments |
| Service tokens | anything | Only the service they belong to (`APP_OBS_API_TOKEN`, `CI_TOKEN`, `ART_API_KEY`) |
| JWT | `eyJ…` | app-lb `jwt` gates (see [app-lb auth](app-lb-auth.md)) |

### App token scopes

An app-lb app token has two independent scopes, checked in different places:

- **Admin tier** (`none`, `view`, `admin`) is checked by app-lb's admin API. `view` covers only `/metrics`, `/disks`, `/feeds`, `/security`, `/ingress` and `/storage`, which serve `applb_metrics`, `applb_disks`, `applb_security_events` and the feed tools. Everything else needs `admin`.
- **Deployment scope** (a `deployments` list and/or a `namespace`) is checked by each deployment's own gate.

There is no read-only tier for deployments. `GET /deployments` requires `admin`, because specs can hold secrets. So a token that can run `applb_get_deployment` can also run `applb_delete_deployment`. To narrow a token that needs deployment reads, restrict its `deployments` list or `namespace`.

When a call returns 401 or 403, run `heyo_whoami`. It reports the current credential's admin tier, namespace, deployment scope and expiry, which tells an authentication failure apart from a scope failure.

## Tools

80 tools in total. Every tool carries a `title` annotation, derived from its name. **Read-only** tools only issue `GET` requests, which is checked by a test. **Destructive** tools have descriptions starting with `DESTRUCTIVE`, and that prefix is what sets `destructiveHint`. The full generated list with descriptions is in [the component README](../mcp/README.md#tools) (`npm run catalogue` regenerates it).

### Diagnostics

| Tool | Notes |
|---|---|
| `heyo_status` | read-only. Which services are reachable and configured. Also resolves the managed namespace. |
| `heyo_whoami` | read-only. The current credential's scope and expiry. |
| `fleet_overview` | read-only. app-obs rows plus app-lb topology and ingest counters. |
| `diagnose_deployment` | read-only. Args `id`, `window`. app-lb record, pool, series, recent errors. |
| `deployment_logs` | read-only. Args `id`, `window` or `from`/`to`, `level`, `backend`, `q`, `before`. |
| `diagnose_empty_pool` | read-only. Why a VM pool is empty or won't fill. |
| `diagnose_ci_job` | read-only. Why a ci job isn't running. Needs ci's own listener. |

### Deploying

| Tool | Notes |
|---|---|
| `applb_deploy` | Entry point. Arg `spec`. Validates cross-field rules, creates or updates, starts the right job, waits, and reports TLS. |
| `applb_spec_schema` | read-only. Arg `block` (for example `VmSpec`, `AuthGate`, `JwtSpec`, `MountSpec`, `ScalingPolicy`, `BuildSpec`). Omit it for the index. |
| `applb_create_deployment` | `POST /deployments`: replaces the deployment and recycles its pool. |
| `applb_update_deployment` | `PUT`: keeps the pool when the `vm` block is unchanged. |
| `applb_delete_deployment` | destructive. |
| `applb_scale` | Args `id`, `scaling`. |
| `applb_build` | `vm` deployments with a `build` block. Arg `git_ref`. |
| `applb_pull` | `vm` or `site` deployments, from an artifact store. Arg `artifact_ref`. |
| `applb_pull_mounts` | Re-unpack a `vm` deployment's mounts. |
| `applb_host_update` | Static (`upstreams`) or `site` deployments only: runs their `update.commands`. |
| `applb_job`, `applb_deployment_jobs` | read-only. Job status. |

### Fleet and pools

| Tool | Notes |
|---|---|
| `applb_list_deployments`, `applb_get_deployment` | read-only (but need `admin` tier). |
| `applb_metrics`, `applb_disks`, `applb_certs`, `applb_security_events` | read-only. |
| `applb_feeds`, `applb_feed` | read-only. Per-namespace deployment event feed. |
| `applb_drain_upstream` | destructive. Take a static upstream out of rotation. |
| `applb_uncordon_upstream` | Put it back. |
| `applb_evict_vm` | destructive. Destroy one pool VM. |
| `applb_exec` | destructive. Run a command in a deployment's guest. Args `id`, `command`, `cwd`, `env`, `timeout_secs`, `wake`, `sandbox_id`, `max_chars` (output returned, default 12,000, max 100,000). |
| `applb_purge_disk`, `applb_purge_orphan_disks`, `applb_sweep_disks` | destructive. "Orphaned" is app-lb's inference, so review before purging. |

### Sandboxes

A sandbox is an app-lb deployment with no route: a Firecracker VM from a hub image, a `/workspace` disk that survives a stop, and `idle_action: retain`. These tools need only app-lb (`APPLB_URL` and an app-lb token).

| Tool | Notes |
|---|---|
| `sandbox_create` | Args `name`, `image` (hub image, default `heyo/debian:latest`), `size_class`, `disk_size_gb` (default 10), `start_command`, `working_directory`, `env_vars`, `idle_secs` (default 600), `namespace`, `wait_seconds` (default 120). Refuses an id that already exists. |
| `sandbox_list`, `sandbox_info` | read-only. Your route-less deployments, or one. |
| `sandbox_exec` | destructive. A short command (under about 30 s), `sh -c`, returns its output. |
| `sandbox_exec_start`, `sandbox_exec_status`, `sandbox_exec_cancel` | Long commands: start detached (several at once), page the output by `offset`, cancel the process group. |
| `sandbox_read_file`, `sandbox_write_file` | Small files over the console: reads of 256 KiB per call, writes of 1 MiB. |
| `sandbox_upload`, `sandbox_download`, `sandbox_transfer_status` | Large files through one-time URLs: `curl -T` to the `upload_url` (unpacked into `path` with `extract`), or `curl -o` from the `download_url` (a directory comes as a tar.gz). |
| `sandbox_stop`, `sandbox_start`, `sandbox_restart` | Pause and resume; `/workspace` is kept. `restart {fresh: true}` boots a new VM with an empty disk. |
| `sandbox_kill` | destructive. Deletes the sandbox and its disk. |
| `heyo_capacity` | read-only. Host CPU, memory and disk, and your sandboxes' VMs. |

### Postgres

Databases on the region's [pg-fc](pg-fc.md) pool, through app-lb's [`postgres` plugin](plugins.md#postgres) with the caller's own app-lb credential. The plugin is opt-in per namespace.

| Tool | Notes |
|---|---|
| `pg_list_databases` | read-only. Each database, its `pg-<name>` secret, whether it is live, and the pooler's host, port and sslmode. Never a password. |
| `pg_create_database` | Args `name`, `namespace`, `secret` (default true), `reveal` (default false), `install_plugin` (default false). Credentials go to the namespace secret `pg-<name>`; the password is in the result only with `reveal: true`. `secret: false` without `reveal: true` is refused, because the password would then exist nowhere. |
| `pg_delete_database` | destructive. Revokes the credential. The data and the secret stay. |

A deployment reads the connection string with `"env_from": [{"secret": "pg-<name>", "key": "url", "as": "DATABASE_URL"}]`.

### Artifact store

| Tool | Notes |
|---|---|
| `art_publish` | Args `tag`, `content_base64` or `path` (stdio only), `name`, `kind`, `annotations`. Uploads the blob, writes a manifest, and points the tag at the **manifest** digest. |
| `art_list_tags`, `art_get_tag`, `art_get_manifest`, `art_list_blobs`, `art_usage` | read-only. |

### ci

| Tool | Notes |
|---|---|
| `ci_run_status`, `ci_run_logs` | read-only. Use `CI_TOKEN`. Work through the public gated hostname. Check `run.finished`, not the status string. |
| `ci_cancel_run`, `ci_destroy_vm`, `ci_cleanup_failed_vms` | destructive. |

### Raw requests

`applb_request`, `obs_request`, `ci_request` and `art_request` send arbitrary HTTP to each service. Prefer a named tool: a raw call's intent, including a `DELETE`, is hidden in its arguments.

### Resources and prompts

| URI | Contents |
|---|---|
| `heyo://applb/deployment-spec` | Full deployment spec schema, generated from app-lb's Rust types, plus cross-field rules |
| `heyo://applb/deploy-guide` | The deploy sequence end to end |
| `heyo://applb/tls` | Why exact `host` routes get certificates and `host_suffix` routes need a wildcard |
| `heyo://applb/examples/{name}` | Each spec in [app-lb/examples](../app-lb/examples), for example `heyo://applb/examples/git-build.json` |

The server has one prompt, `deploy_a_service(kind, id, host?)`, where `kind` is `vm`, `site` or `static`. It returns the ordered plan for that backend type.

## Deploying with an agent

A typical request is "deploy this service". The agent should do the following:

1. Call `applb_spec_schema` (or read `heyo://applb/deployment-spec`) and pick the closest example.
2. Call `applb_deploy` with the full spec. In managed or namespace-scoped use, include `"namespace": "<ns>"`: a spec without one means `default`.
3. Watch the job it returns with `applb_job`.

A minimal `vm` deployment that builds from a Dockerfile:

```json
{
  "id": "hello",
  "namespace": "team-a",
  "routes": [{ "host": "hello.example.com" }],
  "vm": {
    "driver": "firecracker",
    "image": "hello",
    "port": 8080,
    "size_class": "micro",
    "start_command": "setsid nohup /usr/local/bin/hello </dev/null >/var/log/hello.log 2>&1 &"
  },
  "build": {
    "repo": "https://github.com/example/hello.git",
    "ref": "main",
    "dockerfile": "Dockerfile"
  },
  "scaling": { "min_replicas": 1, "max_replicas": 3 },
  "health": { "path": "/health", "timeout_secs": 2 }
}
```

This follows `heyo://applb/examples/git-build.json`, which also shows private-repo auth and the remaining scaling fields. [app-lb](app-lb.md) documents the spec in full.

Which job applies depends on the backend:

| Backend | Update with |
|---|---|
| `vm` with a `build` block | `applb_build` |
| `vm` or `site` with bytes in an artifact store | `art_publish`, then `applb_pull` |
| static `upstreams` | `applb_host_update` (runs the spec's `update.commands` on the app-lb host) |

Choosing the wrong job is refused, not ignored. `applb_host_update` never updates a managed `vm` deployment.

TLS: an exact `host` route gets a certificate automatically within seconds. A `host_suffix` route needs a fleet wildcard certificate, and without one it is served a fallback certificate that won't validate.

### Publishing a build

`art_publish` performs three requests in order: `PUT /blobs/{sha256}`, `PUT /manifests`, then `PUT /tags/{tag}` with the manifest's digest. The store accepts a tag that points at a blob digest, but nothing can resolve it, so publish with this tool rather than with raw requests. Re-publishing identical bytes only moves the tag.

When the store is behind an app-lb gate, one request carries two credentials: `Authorization: Bearer applb_…` for the gate (`ART_GATE_TOKEN`) and `x-api-key` for the store (`ART_API_KEY`). On the store's own listener, `ART_API_KEY` alone is enough.

## Hosted mode

Set `HEYO_MCP_HTTP_PORT` to serve MCP over streamable HTTP at `/mcp`, with an open `GET /healthz` that reports the tool count, configured services and credential faults. The transport is stateless (a new server per request), so it works behind a load-balanced pool. Paths other than `/mcp` and `/healthz` return 404.

### Credential forwarding

A hosted instance can act as each caller rather than as itself:

| Caller's `Authorization` | What the server uses upstream |
|---|---|
| `Bearer applb_…` | **Always** the caller's token for app-lb, even when `APPLB_TOKEN` is configured. Also used for app-obs, ci and the store when their configured credential is empty or is itself an `applb_` token, which means an app-lb gate fronts them. |
| another bearer (a JWT) | Used for app-lb only when no app-lb credential is configured. |
| anything else | The configured credentials |

This prevents a narrowly scoped app token from borrowing the server's broader credential. app-lb re-checks the caller's scope on every request.

For forwarding to app-lb, `APPLB_URL` must still be set (with no token), so the server knows where app-lb is.

### Sign-in (OAuth)

Claude's web, desktop and mobile apps connect to a remote server by signing the person in, not by taking a pasted token. With sign-in on, one URL serves every region: the person chooses a namespace and a region when they sign in, and the server routes each call there.

```sh
HEYO_MCP_PUBLIC_URL=https://mcp.heyo.work
HEYO_MCP_AUTH_SERVER=https://auth.heyo.computer     # the Heyo auth service, as issuer
HEYO_MCP_REGIONS='{"us5":{"applb":"https://admin.us5.heyo.work","remote":"https://git.us5.heyo.work"},
                   "us2":{"applb":"https://admin.us2.heyo.work","remote":"https://git.us2.heyo.work"}}'
```

Sign-in is on when the first two are set. The region ids must be the ones the auth service offers (`MCP_OAUTH_REGIONS` there). Without `HEYO_MCP_REGIONS`, every sign-in uses `APPLB_URL` and `REMOTE_URL`.

A signed-in caller is a customer holding one namespace, and is offered fewer tools than an operator. The raw request tools (`applb_request`, `obs_request`, `ci_request`) are withheld, and so are the tools app-lb refuses to a namespace-confined caller: `fleet_overview`, `applb_feeds`, `applb_certs`, `applb_security_events`, `applb_purge_disk`, `applb_purge_orphan_disks` and `applb_sweep_disks`. The ci tools are withheld too, because a signed-in caller never uses this server's own ci or app-obs credential. Over stdio, or over HTTP with an `applb_…` token, nothing changes.

What the server then does:

- **Discovery.** It serves [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource metadata at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`. Its `resource` is `<public url>/mcp`, which Claude requires to equal the URL the person entered. A `/mcp` request with no `Authorization` header gets `401` and `WWW-Authenticate: Bearer resource_metadata="…"`, which is what starts a client's sign-in.
- **Checking a token.** A bearer starting with `heyo_mcp_at_` came from a sign-in. The server posts it, with its own resource URL, to the auth service's `/oauth/mcp/introspect` and is told the namespace and region and given a short-lived namespace token. app-lb and the git remote receive that namespace token; the caller's own token is never sent upstream. A live answer is reused for up to a minute.
- **Refusing one.** A token that is expired, revoked or issued for another server gets `401` with `error="invalid_token"`, on which a client refreshes. If the auth service cannot be reached, or the sign-in names a region missing from `HEYO_MCP_REGIONS`, the answer is `503`, so an outage does not sign everyone out.

Any other bearer is forwarded as described under [Credential forwarding](#credential-forwarding), so a pasted `applb_…` token keeps working beside sign-in, against the region in `APPLB_URL`.

Deployment requirements:

| Requirement | Why |
|---|---|
| `/mcp` and both well-known paths are public at the deployment's gate | A client reads them before it has a credential |
| The server can reach the auth service and every region's app-lb and git remote | It calls them on each caller's behalf |
| Every region's app-lb and git remote resolve Heyo bearers through the same auth service (`APP_LB_AUTH_URL`) | The namespace token is minted by one auth service and must be accepted in whichever region the person chose |

app-lb's security feed labels an anonymous request for `/.well-known/oauth-protected-resource` as an `agent.mcp-probe` finding. On this deployment those requests are clients starting a sign-in.

The auth service is the authorization server: it registers clients (RFC 7591), signs people in or up, asks which namespace and region the connector may act in, and issues and rotates tokens. Its settings (`MCP_OAUTH_*`) are in its own `env.example`.

### Behind an app-lb gate

`HEYO_MCP_REQUIRE_IDENTITY` (on by default) makes the server refuse any `/mcp` request that lacks `x-auth-request-user` or `x-auth-request-email`, the headers app-lb sets after a `google` or `jwt` gate admits a caller. Each call is logged to stderr with that identity. The server does not re-verify the JWT.

| Gate on the deployment | `HEYO_MCP_REQUIRE_IDENTITY` | Notes |
|---|---|---|
| `jwt` or `google` | leave on | The gate forwards an identity. |
| `app-token` | `0` | app-lb forwards no identity for token callers. The gate does the authentication. |
| `/mcp` in `public_paths` | `0` | Safe only if the instance holds **no** credentials, so every call carries the caller's own token. |
| none | never `0` | That leaves an unauthenticated process that can delete deployments. |

In HTTP mode, `art_publish` accepts only `content_base64`: a `path` would name a file on the server, not the caller's machine.

### Deploying it

The repository ships two shapes:

- **Host process**: `mcp/deploy/supervisor/heyo-mcp.conf` runs `node …/mcp/dist/index.js` bound to loopback, and `mcp/deploy/heyo-mcp.json` registers it with app-lb as a static deployment behind a `jwt` gate. Make the deployment's `upstreams` port match `HEYO_MCP_HTTP_PORT` (the conf uses `9650`).
- **MicroVM**: `mcp/deploy/image/Dockerfile` builds a rootfs (`heyvm mvm build --local-only -f deploy/image/Dockerfile -c . -n heyo-mcp` from `mcp/`). Its `init.sh` firewalls the listener to the host gateway, and app-lb starts node with the deployment's `start_command` and env. `mcp/deploy/vm.md` describes the zero-credential, app-token-gated posture this shape is designed for.

A hosted instance holds no credential of its own: every caller acts with their own app-lb token, for sandboxes as for deployments.

## ci behind an app-lb gate

When ci is behind an app-lb gate, its `public_paths` are only `/healthz`, `/api/submit`, `/api/runs/`, `/api/stream/` and `/__ui/`. Its HTML pages (runs, jobs, runners, VMs, repos) admit browsers only. For that reason:

- `ci_run_status` and `ci_run_logs` work against the public hostname with `CI_TOKEN`. A token for another repository gets 404.
- `diagnose_ci_job` and the VM tools need ci's **own** listener. Run the server on the ci host, or tunnel to it:

```sh
ssh -N -L 8081:127.0.0.1:8081 ci-host    # then CI_URL=http://127.0.0.1:8081
```

Pointed at the gated host, those tools fail with this explanation rather than a bare 401.

## Limits and known gaps

| Limit | Details |
|---|---|
| Calls time out at `HEYO_MCP_TIMEOUT_MS` (30 s) | A command that runs longer keeps running in the guest after the call errors, and later commands on that VM wait behind it. Use `sandbox_exec_start` for anything longer. Commands on one VM's console run one at a time. |
| Files over the console | `sandbox_read_file`/`sandbox_write_file` move tens of KB/s. Use `sandbox_upload`/`sandbox_download` for archives; the guest needs `curl` or `wget`. |
| `workspace_archive` | Resolved by the Heyo cloud, which this server does not use, so specs carrying one are refused. Create the sandbox, then `sandbox_upload` the archive. |
| Namespace tokens and default-namespace gates | app-obs and ci gates normally live in `default`, so a token confined to another namespace gets 403 from them while app-lb tools still work. |
| Hosted calls time out at 30 s | `HEYO_MCP_TIMEOUT_MS` is the server's, not the caller's. A `sandbox_exec` that runs longer keeps running in the guest after the call returns an error, and later commands on that VM wait behind it. Start anything long with `sandbox_exec_start` and follow it with `sandbox_exec_status`. Commands on one VM run one at a time; background operations run side by side. |
| Guest `start_command` failures | Written to `/var/log/heyvm-start.log` in the guest, never to app-obs. Read the file with `applb_exec`. An empty log beside an empty pool points here. |
| Untyped fallbacks | The raw `*_request` tools bypass schema validation and read-only guarantees. |
| No JWT re-verification | In HTTP mode the server trusts app-lb's forwarded identity headers, so it must only be reachable through app-lb. |

## Troubleshooting

| Symptom | Fix |
|---|---|
| `<service> is not configured — set <VAR>` | Set that variable. `heyo_status` shows everything that's missing. |
| `CREDENTIAL FAULT: HEYO_API_KEY is set but no longer used` | Configuration from before sandboxes moved to app-lb. Set `APPLB_URL` and `APPLB_TOKEN`; drop `HEYO_API_KEY`. |
| 401 or 403 from an `applb_*` tool | Run `heyo_whoami`. The admin tier is usually too low (`view` can't read deployments) or the namespace is wrong. |
| 401 from ci tools against the public hostname | The expected gate behaviour. Point `CI_URL` at ci's own listener. |
| Art writes return 401 while reads work | `ART_API_KEY` is missing. |
| HTTP mode returns 401 "did not arrive through app-lb's gate" | Either a direct request to the port, or an `app-token` or public gate with `HEYO_MCP_REQUIRE_IDENTITY` still on. |
| A tool call times out after 30 s | The upstream accepted the connection and never answered. Raise `HEYO_MCP_TIMEOUT_MS` only if the service is really that slow. |

## See also

- [app-lb](app-lb.md) and [app-lb auth](app-lb-auth.md): the deployment spec, gates and app tokens
- [heyctl](heyctl.md): the CLI for the same APIs
- [Component README](../mcp/README.md)
