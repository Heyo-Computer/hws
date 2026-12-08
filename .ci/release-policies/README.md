# Submission, staging and production promotion

The required flow is production CI validation and candidate publication,
automatic staging with verification, then explicit production promotion of
the same retained bundle with verification. Submission must not deploy to
production. A successful merge is not proof that staging succeeded.

## Reviewed operator inputs, not an activated deployment

`production-submission.yml` supplies `CI_RELEASE_POLICIES` for both monorepos.
It replaces the old `us2-production.yml` operator input; update installation
references when activating, not by creating a second deployment owner.
Both entries publish candidates;
neither contains deployment or mutable `latest` publication steps. The public
app-lb deploy-before-merge chain is now a manual environment promotion.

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

The action requires a successful HTTPS response identifying the exact deployed
revision, plus functional JSON assertions or a typed Cloud runtime lifecycle
probe. Health-only, denial-only and functional-only suites cannot pass admission. It
does not follow redirects or accept arbitrary shell steps. Runtime probes
create a disposable Firecracker VM on an explicitly configured probe-owned
daemon, verify exec output, reject exec by a second authenticated account,
check data-disk persistence through stop/start, and require deletion confirmation.
Cleanup runs after assertion failures and the probe deadline; the fixture also
requests a ten-minute TTL. A process crash or ambiguous create response still
requires checking the idempotency key/fixture; this is not a durable cleanup
reconciler and a TTL is not proof of deletion.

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

A runtime suite keeps its revision probe and supplies
`runtime: {url, region, image, daemon_id, owner_secret, other_account_secret}`
instead of the functional GET probe. Secret fields name existing canonical
HeyoSecret entries; they contain no tokens. Both accounts must authenticate
successfully before the ownership check. Bind the probe daemon to the host
being verified and use a retained test image that mounts its persistent data
disk at `/var/lib/heyo-data`. The probe requires that mount and checks a flushed
file across stop/start; it does not require the disposable root to persist.
Configure runtime checks for
each heyvm/heyvmd job and Cloud as appropriate. App-lb suites must probe the
application ingress as well as its control endpoint. CI suites should exercise
its machine API. These checks do not claim full billing coverage or continuous
availability during replacement; those remain separate acceptance exercises.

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

## Offline checks

Run `python3 -B .ci/release-policies/test_release_policy.py -v` with PyYAML.
The `release-policy` submit workflow runs it. Native CI workflow tests check
submission policy admission; environment policy tests check promotion parsing.
These checks cannot replace the live acceptance checklist above.
