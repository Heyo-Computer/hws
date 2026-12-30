# Submission, staging and production promotion

The required flow is production CI validation and candidate publication,
automatic staging with verification, then explicit production promotion of
the same retained bundle with verification. Submission must not deploy to
production. A successful merge is not proof that staging succeeded.

## ci.us2 production: submit publishes, release promotes

ci.us2 (the US fleet's production controller) runs `us2-production.yml`. Each
top-level key there is installed as the CI environment variable of the same
name. Submitting and releasing are separate actions:

- **Submit** (`git submit`, either monorepo) validates with the repository's
  own workflows, fast-forwards `main`, and then publishes. Every service the
  submission built becomes a retained candidate in the artifact store. For
  app-lb, the candidate is also tagged `heyo/app-lb:<sha7>` on the hub, and
  `heyo/app-lb:latest` moves to it. Submitting never deploys.
- **Release** is a promotion to `production`, made by a person, from the app-lb
  release console (`/releases`) or `POST /release-promotions`:

  ```json
  {"environment": "production", "service": "cloud", "bundle_id": "…",  "request_id": "…"}
  {"environment": "production", "service": "cloud", "revision": "<40-hex sha>", "request_id": "…"}
  ```

  A `bundle_id` deploys that retained candidate. A `revision` deploys the
  candidate built from that `main` commit. If none is retained (for example,
  the submission that merged it did not touch the service), CI first builds
  one with the same workflow validation used, then admits the promotion when
  the build is ready. The request is answered with `status: building` and
  shown under the service until it is admitted, or until it fails with the
  build's or the admission's error. Repeating a `request_id` never starts a
  second build or deployment.

The us2 build catalog also retains **app-obs** and **ci** for standalone
production hosts. These do not have VM promotion entries. Follow the
[in-place host release runbook](../../ci/deploy/host-release.md) for enrollment,
artifact selection, runner settings, guarded drain, retry and rollback.

Every production job is followed by its verification suite. app-lb rolls us4,
then us5, then us1, and verifies each host before it touches the next one.
Auth and Cloud share a serialization group because they share the production
database. There is no staging prerequisite on ci.us2 yet (`requires` is empty).

This supersedes the release-marker flow (`.ci/release/promote` plus a marker
submission) and app-lb's deploy-then-merge chain.

## Reviewed operator inputs, not an activated deployment

`production-submission.yml` supplies `CI_RELEASE_POLICIES` for both monorepos.
It is the staged template for the us3/eu1 controllers; ci.us2's own
production input is `us2-production.yml` above. Do not create a second
deployment owner for the same targets.
Both entries publish candidates;
neither contains deployment or mutable `latest` publication steps. The public
app-lb deploy-before-merge chain is now a manual environment promotion.

The production submission template binds both repositories to the existing
`heyo-ci` namespace. A repository registered in `default`, another namespace,
or at fleet scope does not inherit those policies. Omitting `namespace` retains
the existing fleet-only behavior used by staging. Namespace policies permit
only `publish_candidates` and an operator-owned `ci/merge-release` step with
empty manifests. Repository workflows cannot add deployment or host actions.
The merge job keeps namespace secrets, network placement and non-reused VMs;
namespace submissions do not receive fleet credentials.

US5 can retain its tenant-only local-runner configuration. Enable candidate
publication and bind the release-build component selections there, without
copying staging's controller identity or enabling production auto-promotion.
The existing staging deployment owner imports the merged namespace artifacts
through its authenticated namespace export API. Its import selection must
cover each supported repository/component, and its post-deployment verification
configuration remains authoritative. Changing the repository registration or
submission policy alone does not complete that handoff. Verify the full path
before changing clients' submission endpoint.

`regional-environments.yml` preserves the existing regional deployment owner,
build selections, target identities, secret references and maintenance
placements from the December 5 operator configuration. It is not a second
deployment controller to install on a submission host. Install its top-level values as the
corresponding settings on the existing deployment owner, preserving unrelated
configuration. Keep `CI_RELEASE_SERVICE_ENVIRONMENTS_ENABLED=true`.

Stage defaults are automatic for app-lb, Auth, CI, Cloud, HeyoSecret,
Orchestrator, pg-fc, Retail and the combined heyvm/heyvmd chain. Standalone
heyvmd remains manual; preserve its persisted automation hold. The combined
chain remains US3 heyvm → US3 heyvmd → EU1 heyvm → EU1 heyvmd, with maintenance
coordinated from the opposite region.

Production Auth, Cloud and app-lb require explicit promotion and successful
staging of the exact same bundle. Auth and Cloud target the existing spread
fleet deployments through its admin API; app-lb visits US4 → US5 → US1.
These entries require the deployment owner to receive the existing canonical
production credentials and host target mappings before activation. No new
credentials or host mappings are embedded here. Other production services
remain unavailable until their managed targets are verified and configured;
this file does not claim full production coverage.

The historical `heyo-public.git` identity is retained because current catalogs
and registrations use it. GitHub redirects to `hws` do not make those two names
equal in CI's repository comparison. Migrate repository identities and retained
catalog provenance deliberately, not by replacing strings in this file.

## Production CI uses application discovery, not a host address

`ci/deploy/ci.json` is an ingress template for the managed `ci` service. Its
explicit Orchestrator discovery source supplies the serving instances, without
a host-local upstream, regional restriction or build/restart hook. Replace the
example route/authority and bind the discovery reader secret through managed
configuration. The platform owns instance registration and readiness; CI owns
executor registration and durable job state. The supervisor example requires
the public URL, shared database and queue endpoints from its environment rather
than choosing US2 or a private queue on every host.

The supervisor template also requires `CI_ARTIFACT_URL` and
`CI_ARTIFACT_TOKEN` for one shared retained artifact authority. It no longer
defaults to host-local disk. Bind the same authority on every executor and
verify cross-executor reads; a shared URL alone does not prove failover.

Set each instance's `CI_PUBLIC_URL` to the canonical production application URL;
the repository onboarding API then emits that URL for `git submit`. Do not
invent or publish a new hostname until its routing, machine authentication,
shared state and failover are verified. The example domains are not live routes.
The namespace CI plugin must likewise use the application endpoint rather than
assuming that every app-lb host runs CI on loopback.

The observed production US5 deployment still has a pinned loopback CI upstream.
Changing these templates does not migrate that installation or prove a shared
production CI authority. That remains an activation gate, not a completed step.

## Administrator access and promotion authority are separate gates

The ingress template accepts a production Heyo administrator JWT in addition
to the existing Google and app-token providers. It uses the canonical
`heyo-auth-prod/JWT_SECRET` reference, validates issuer, audience and admin role,
and forwards the verified `userId` and email. Bind the existing environment's
secret reference; do not copy a production key to staging. App-tokens remain
machine credentials, not human identities. Preserve the public machine paths;
their handlers still authenticate repository tokens or signed requests.

Supply a nonempty, reviewed `CI_ADMIN_EMAILS` on every executor. The supervisor
template now requires this operator input. CI seeds its own persistent admin
role from this list; an authenticated Heyo administrator can otherwise become
a CI viewer. Removing an email from the seed list does not revoke an existing
database role. Reconcile role changes explicitly against verified subjects.

For the app-lb release console, configure `APP_LB_RELEASE_CI_URL` on each
gateway to the authenticated CI application origin. This belongs to app-lb,
not CI's supervisor environment. The console forwards the Heyo credential; an
app-token-only CI gate cannot authenticate it. Direct CI API access can be
verified before enabling the optional console.

Successful login and HTTP 200 are insufficient for promotion readiness. Read
`/release-environments`, `/release-builds` and `/releases` from the actual
deployment owner. Require the intended manual production service, reviewed
targets, exact staged candidate, no conflicting active run, and a verified
retained rollback artifact. Empty lists are an unconfigured controller, not
permission to deploy. Do not rebuild an artifact or activate automation to
work around missing catalog provenance.

### December 6 production access repair, separate from activation

During #373 preparation, the live US5 CI gate accepted only app-tokens and
rejected a valid Heyo admin login. A scoped configuration repair added JWT
verification using the existing production Auth secret, restricted to
`gary@heyo.computer` with the admin role. The machine paths, existing app-token
provider, upstream, placement and update commands were preserved. CI had this
authenticated subject recorded as a viewer; an authorized, single-record role
repair granted CI admin without restarting it. Subsequent release API reads
returned 200; anonymous, invalid and staging tokens returned 401.

The live controller returned empty release environments, builds and releases;
its process had no `CI_RELEASE_ENVIRONMENTS` configured. The app-lb console
also returned 503 because `APP_LB_RELEASE_CI_URL` was unset. Neither setting
was activated by the access repair. The temporary maintenance deployment was
removed. These observations do not establish candidate handoff, rollback
retention, or a production promotion path. Neither #373 nor #735 was deployed
to production; #370 was not submitted or activated.

## Post-deployment verification

Every promotion job ends in a managed action that must verify its effect:

- Service rollouts require revision-aware HTTP readiness, matching rollout
  identity/configuration and retirement of the old generation.
- Host app-lb rollouts additionally require the public health endpoint to
  report the exact intended revision.
- Site rollouts check the retained artifact and deployment receipt.
- Pooler updates verify executable/configuration identity and SQL probes.
- Runtime maintenance and daemon updates retain their drain/replacement/
  reconnection checks. CI updates use the managed application rollout.

An accepted deployment request or a passing build is not verification. These
checks do not claim complete functional coverage of login, billing, VM
lifecycle or public ingress. Functional smoke checks must be exercised during
the acceptance run as well as the managed rollout checks.

`require_verification: true` is now the default in both environment templates.
Before admitting a promotion, CI requires a `verification` suite for every
deployment job. It inserts a separate `ci/verify-deployment` job after each
target and before the next target. This also works for runtime maintenance,
whose reconciler completes the whole deployment job. Suites and obligations
are frozen with the promotion, not read from the submitted repository.

The automatic gate checks the deployed revision and representative functionality.
Cloud/runtime suites create a disposable test VM through the deployed Cloud API,
run a command that writes and reads a unique marker, check its exact output and
exit status, then destroy the VM and confirm it is absent from the owner's list.
They also retain the quick cross-account exec denial check. This is a test of
the deployed service, not a CI build VM. The gate runs directly on CI without
checking out source or allocating a build runner.

Preparation and HTTP probes each have a 30-second budget. VM creation has a
30-second request deadline; readiness and exec share another 30 seconds. Cleanup
runs even after exec failure or timeout, with separate 15-second delete and
absence-check deadlines. There is no soak or observation period. A missing or
uncertain cleanup receipt fails verification; a requested TTL is not proof of
cleanup. Creation with an unknown outcome or a CI process crash still requires
inspection of the recorded fixture name/idempotency key.
Health-only, denial-only and functional-only suites cannot
pass admission. The action does not follow redirects or accept shell steps.
Stop/start persistence, failover and soak tests remain separate acceptance work.

Deferred CI replacement finishes its requesting job before the deployment.
The verification job stays pending until that dependency's durable deployment
receipt passes; a failed deployment skips the probes. Waiting does not occupy
a worker or prevent the old CI instance from draining.

Successful verification receipts bind the persisted step, run, source revision
and exact suite, and retain probe results without response bodies or credentials.
History cannot mark a required verification step successful without that receipt.
Failures retain the existing automation hold and block the verified staging
prerequisite. Historical staging successes without verification cannot satisfy
the new production gate. Manual production runs execute their own probes too.

**The templates are not activation-ready:** verification fixtures and endpoint
assertions must be configured per service. Missing suites refuse promotion
before deployment; they are not silently treated as passing. Do not install
these defaults expecting automatic staging until those bindings are supplied
and exercised. No customer account, image or daemon is chosen implicitly.

For example, an operator can add this shape under a service (the example
endpoint and expected response must be replaced with the service's contract):

```yaml
verification:
  us3: # must match a deployment job key; also configure eu1/fleet as applicable
    probes:
      - name: revision
        url: https://service.example/health
        status: 200
        revision_header: x-heyo-revision
      - name: functional
        url: https://service.example/api/self
        token_secret: CI_PROBE_TOKEN
        status: 200
        json:
          /account/id: dedicated-probe-account
```

For Cloud/runtime targets, add `runtime` beside `probes` in each target suite
to exercise a disposable test VM. Bind the environment's existing dedicated
probe accounts and explicitly select its shared pool or an owned test daemon;
these are not build-runner settings:

```yaml
runtime:
  url: https://cloud.example
  region: test-region
  image: retained-test-image
  daemon_id: owned-test-daemon
  owner_secret: CI_PROBE_OWNER
  other_account_secret: CI_PROBE_OTHER
```

Secret fields name canonical HeyoSecret entries; they contain no tokens.
For shared-pool placement, replace `daemon_id` with `shared_pool: true`.
Omitting both or specifying both is rejected; no pool fallback is implicit.
App-lb sanity checks cover its control API and application routing. CI's staging
suite is included in `regional-environments.yml`: it reads `/healthz` and
`/api/lifecycle` on US3 and EU1, checking the intended revision, application and
deployment identities, and reopened admissions. For these frozen operator
probes, `CI_APPLICATION_LIFECYCLE_TOKEN` uses CI's existing managed lifecycle
credential, delivered from `ci-application-lifecycle/token`. It is not copied
into repository build-secret scopes or exposed to build VMs. Other probe
credentials continue to use the job's canonical HeyoSecret scope.
These checks do not claim full billing coverage or uninterrupted availability.

### Prepared staging bindings and read-only handoff check

`staging-verification.yml` supplies prepared Auth, Cloud and app-lb suites for US3 and
EU1. Merge only each service's `verification` map when activation is approved;
the file is deliberately separate from the installed environment configuration.
The URLs and account assertions were checked with live GET requests. Auth uses
the regional `/__auth` route rather than the shared staging hostname.
App-lb checks its own revision, managed deployment reads and public Auth routing.
Cloud explicitly selects the regional shared pool and `base-6d9c1960`, which both
regional deploy-options APIs advertise. Both probe accounts authenticate but own
no daemons, so these checks do not require provisioning a dedicated daemon.

The December 8 live Cloud check created US3 fixture
`dep-bda9b407f41d27d5f133fd655a4e`, verified command output and cross-account denial,
then deleted it and confirmed absence in 8.06 seconds total. EU creation returned
503: `No available backend in region EU supports firecracker`. No EU fixture was
created. This was a direct Cloud API acceptance check, not execution of an
activated CI verification job. EU placement must work before its suite can pass;
the binding does not silently route that check to US capacity.

`CI_PROBE_OWNER` and `CI_PROBE_OTHER` are installed revocable API keys for the
existing dedicated staging accounts in canonical HeyoSecret scopes
`ci/heyo/default` and `ci/heyo-public/default`. Both regional secret APIs return
the same credentials. These keys have no configured expiry and can be revoked
through Auth; they replace the scratch JWTs that expire December 13.
Cloud accepts the keys directly. Auth identity probes use `token_exchange_url`
to exchange a key for a short-lived JWT before the GET. The exchange must use
the probe's HTTPS origin; tokens and response bodies are not logged.
Both accounts passed Cloud authentication and Auth identity checks through US3
and EU1. A US3 create/exec/delete check using the stored keys completed in 7.16
seconds and confirmed cleanup of `dep-65b10e20`. No production credential changed.
The app-lb control probes use the existing regional rollout secret references;
US3 reads `ci-us3`, and EU1 reads `app-lb-host-controller`, which is within its
existing token's deployment scope. Both direct control reads passed without
widening either credential. Resolution inside a managed verification job remains
to be exercised after deployment of the new verifier.

| Service | Confirmed regional binding | Still needed |
| --- | --- | --- |
| Auth | Regional health/revision and exact dedicated identity after API-key exchange; canonical keys installed | Execute the managed gate after deploying #370 |
| app-lb | Regional health/revision, managed deployment read and public Auth identity; canonical probe keys installed | Managed-job secret resolution |
| CI | Regional `/healthz` with `x-ci-revision`, plus `/api/lifecycle` with exact identities and open admissions; reuses CI's managed lifecycle credential | Exercise the managed check after tracked deployment |
| Cloud | Regional health/revision and explicit shared-pool create/exec/delete binding; US3 passed with canonical API keys | EU Firecracker placement and managed gate execution |
| Orchestrator | `https://orchestrator.<region>.heyo.work/health`, revision header | Dedicated functional fixture and reader credential |
| HeyoSecret | `https://heyosecret.<region>.heyo.work/health`, revision header | Dedicated metadata fixture and reader credential; never assert secret values |
| heyvm / heyvmd | Probe account authenticates through both regional Cloud APIs | Bind regional placement for create/exec/delete and runtime revision evidence; Cloud's revision does not identify the runtime |
| pg-fc / Retail | Registered regional routes found | SQL/application functional fixtures and revision evidence; controller liveness or homepage HTTP 200 alone is insufficient |

Read-only checks on December 8 matched the production `heyo-ci` namespace's
successful source receipts against retained staging manifests for Auth, Cloud,
Retail, heyvm and standalone heyvmd. Both staging controllers returned identical
manifests for those bundles. Repository, workflow, artifact digest, byte count,
source revision and the executed Git tree matched. The source namespace is
currently served through `https://admin.us5.heyo.work/namespaces/heyo-ci/plugins/ci/api`;
this is an observed existing path, not the proposed canonical CI discovery route.

This proves matching handoff records, not a fresh byte-level transfer. The
staging CI spec selects `https://art.us2.heyo.work` as its artifact authority and
the existing `artifacts/api-key` delivery reference. Anonymous blob reads are
denied (HTTP 401); the read-only deployment API exposes secret metadata, not the
credential. Authorized blob reads and digest checks from the deployment owner's
execution context remain required. No credentials were extracted from processes,
no import was triggered, and no artifact retention record was written.

The read-only handoff check found:

- Production CI's release-management APIs still return empty environment and
  release catalogs, despite successful namespace exports. Namespace import does
  not prove shared CI authority, canonical routing or failover.
- Cloud's live staging health reports revision `59b148a959e158253ddd5f5a2484a211d5a84a69`,
  while the staging catalog's current Cloud bundle reports
  `475cd1c98b1dfb0e01f661affa882d7f8410cd99`. The newer artifact was deployed
  directly through app-lb, outside CI's tracked promotion. This discrepancy is
  not a prerequisite for submitting or deploying a new staging candidate.
  Tracked rollouts read app-lb's live configuration, verify the new deployment,
  and record its result. Check actual deployment evidence when selecting a
  historical rollback; do not treat the stale catalog as proof of what serves.

The handoff inspection did not change live configuration. Probe preparation
subsequently installed the dedicated staging credentials described above; it
did not activate promotion policies or deploy services.

## Activation acceptance checklist

Do not point every checkout at another host-specific endpoint or replace
shared configuration with these files before completing these gates.

- [ ] Prove shared authoritative rollout state with a disposable application
  on US3/EU1: identical immutable revision, regional identity responses,
  continuous traffic, withdrawal, in-flight drain, upgrade, readiness,
  restoration and bake with no failed requests. Exercise unhealthy candidate,
  controller restart and rollback. Test infrastructure maintenance separately.
- [ ] Establish the production CI service's shared catalog, job ownership,
  artifact storage and failover through managed configuration. A fleet plugin
  pointing at `127.0.0.1:9555` is not proof of fleet-wide CI.
- [ ] Establish a canonical production submission route and repository-scoped
  authentication. Confirm machine submit/status routes work without Google
  login and reject invalid credentials. Do not migrate local endpoints yet.
- [ ] Verify the operator's Heyo login reaches CI with its real identity and
  has CI admin authorization. Confirm anonymous, invalid and wrong-environment
  tokens cannot read release management, while machine routes still work.
  Supply nonempty `CI_ADMIN_EMAILS` consistently and, when using the app-lb
  console, its `APP_LB_RELEASE_CI_URL`; test the console as well as direct APIs.
- [ ] Require nonempty, intended promotion configuration and retained catalog
  entries on the actual deployment owner. Verify both the tested candidate and
  rollback artifact before any production admission; do not infer them from
  a successful login, an empty 200 response or another controller's catalog.
- [ ] Connect production candidate publication to the existing deployment
  owner. Verify retained artifact digest, source revision and merge provenance
  across the handoff. Existing US5 preview imports do not prove US2 handoff.
- [ ] Reconcile loaded policy and persisted per-service overrides: stage
  automatic, production manual, exact-bundle stage prerequisite preserved,
  standalone heyvmd held. Review pending candidates before enabling automation.
- [ ] Exercise the `auth-cloud-db` serialization group configured on Auth and
  Cloud in both environments. Admission uses a database transaction lock and
  persisted active promotions; the group remains occupied through verification
  until reconciliation settles the run, including after a CI restart. A busy
  group defers automatic admission and rejects manual admission without starting
  a candidate. Different environments/groups remain independent. Finish old
  ordinary submissions and freeze group membership before activation: their
  frozen instructions do not acquire these promotion locks. This prevents
  overlapping candidates, not incompatible Auth/Cloud version combinations.
- [ ] Finish or resolve in-flight submissions admitted under old policies;
  changing YAML cannot change their frozen deployment instructions.
- [ ] Submit a disposable change through production CI. Observe automatic
  staging, exact-revision verification and unchanged production. A failing
  stage verification must prevent production promotion.
- [ ] With explicit approval, promote the verified bundle to production and
  observe verification. Prove another repository/service or an unstaged bundle
  cannot satisfy the prerequisite.
- [ ] Move marketing from direct preview updates into retained-artifact
  promotion. Register its stage/production sites and verification contract.
- [ ] Complete internal-stack customer-facing onboarding/deployment support;
  discovering `.heyo/workflows` alone does not establish deploy-action support.
- [ ] Register remaining standalone repositories or explicitly retire their
  standalone submission paths in favor of the monorepo. Do not invent endpoints.

This checklist is incomplete: no fleet cutover, policy activation, persisted
override update, repository endpoint migration or production rollout is claimed.

### Staging fixture check, December 6

Two dedicated staging probe accounts authenticate through the Cloud API at
`https://stage.heyo.computer/cloud`. Runtime verification now accepts that
path-prefixed API base; it still rejects HTTP, credentials, queries and fragments.

A disposable shared-pool smoke fixture was placed on US3. Creation, command
execution and cross-account denial passed. The initial root-file persistence
check was invalid: ordinary Firecracker stop/start discards the root filesystem.
A follow-up confirmed `/dev/vdb` mounted at `/var/lib/heyo-data`; a flushed
marker on that disk survived stop/start with an exact matching value. The
committed probe now checks this persistent disk rather than the root.

Deletion initially returned HTTP 502 with backend status 403. The separate
[Cloud fix #736](https://github.com/Heyo-Computer/heyo/pull/736) corrected shared
backend authentication. Its exact revision
`4dfb7a82c0ff6205b4c9966e271655c7776a6a58` passed the production CI namespace's
Cloud build and validation, was published through `git submit`, and automatically
promoted its retained artifact to staging without rebuilding. Both `cloud-us3`
and `cloud-eu1` report this revision, ready with no pending replicas. Promotion
`01a249fa994c-00000000-65d253586005403689b028b00ba27af9` succeeded with no
recovery required or automation hold. No production deployment was requested.

The old stuck fixture was deleted and confirmed absent. A fresh US fixture
passed creation, exec, cross-account exec/delete denial, stop/start data-disk
persistence and owner deletion with confirmed absence. The direct EU Cloud API
also rejected cross-account deletion and completed owner deletion of a US-hosted
fixture. All created VM fixtures were cleaned up. EU Firecracker placement
returned HTTP 503, `No available backend in region EU supports firecracker`;
no EU VM lifecycle success is claimed.

These scratch smoke tests did not execute a managed verification job and did
not use the dedicated daemon required by the committed runtime suite. Bind
that daemon and resolve EU placement before claiming full runtime acceptance.
The successful Cloud deployment used the existing release path; it did not
activate #370's verification gates or prove production-CI fleet failover.

## Verify runner reporting after a rollout

Record the rollout start time in UTC. On staging, select
`.ci/diagnostics/stage-runner-activity.yml` as an explicit diagnostic using
`CI_WORKFLOW_PATHS` and `--only`. Run it on the fleet CI instance, outside
any customer namespace. Its `observe-us3` and `observe-eu1` jobs require the
actual regional runners. A production smoke run must use its own runner IDs;
do not send production observations to the staging collectors.

After both jobs finish, pass their run ID and the recorded start time to
`.ci/diagnostics/verify-runner-observations.py`. Set `CI_READ_TOKEN` to a
credential that can read that run and `OBS_READ_TOKEN` to a Services reader.
Use `--admin` once for every dashboard ingress and `--region` once per runner
region. The verifier reads CI and Services without writing any records and
fails on partial coverage or a missing assignment. Run it within an hour of
the jobs. Example for staging:

```sh
python3 .ci/diagnostics/verify-runner-observations.py --environment staging --ci https://ci.us3.heyo.work --admin https://admin.us3.heyo.work --admin https://admin.eu1.heyo.work --region us3 --region eu1 --run "$RUN_ID" --since "$ROLLOUT_STARTED_AT"
```

## Offline checks

Run `python3 -B .ci/release-policies/test_release_policy.py -v` with PyYAML.
The `release-policy` submit workflow runs it. Native CI workflow tests check
submission policy admission; environment policy tests check promotion parsing.
These checks cannot replace the live acceptance checklist above.
