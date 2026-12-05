# US2 submission and staging promotion

US2 is a CI controller, not an environment. The endpoint can remain
`https://ci.us2.heyo.work` while its operator policy sends deployments to stage.
These files are reviewed operator inputs, **not automatically installed by
merging this repository or running `git submit`**.

## Scope and ordering

For `Heyo-Computer/heyo`, `us2-production.yml` changes submission from direct
production deployment to `publish_candidates`:

1. Validate the submitted revision using the applicable repository workflows.
2. Merge the validated source and retain the selected artifacts as candidates.
3. Automatically promote each candidate to stage, US3 followed by EU1.
4. Permit an explicit production Auth promotion only for that exact bundle
   after its successful staging deployment. Do not rebuild for promotion.

Merge still happens **before** staging deployment. A staging failure blocks
production, not the already completed merge. A successful submission alone is
not proof of successful staging; follow the separate environment promotion run.

`us2-heyo-environments.yml` covers Auth and the runtime (`heyvm` and `heyvmd`
from one `heyvm` artifact). It preserves the existing production Auth target.
It deliberately does not invent production runtime targets. Cloud, Retail and
other services are outside this migration and receive no new deployment policy.
Path-filtered workflows produce no new candidate for an unchanged service.
The **public `heyo-public` app-lb production policy is unchanged**; this is not
a fleet-wide migration of every repository.

## Activation gates — do not apply the submission policy alone

- Inspect the current live values and merge these entries into them; never
  replace unrelated repository or environment policies with this partial file.
  Install each companion top-level value as the correspondingly named setting.
- Confirm the controller supports candidate publication, retained service
  bundles, environment promotions and the actions used here. Use durable artifact
  storage accessible from the staging runners. Preserve existing artifact and
  catalog state; this change does not migrate databases or catalogs.
- Establish **one deployment owner** for these services/environments. US3
  already has staging policies. Do not enable a second independent controller
  against the same targets. Controllers may cooperate only when their durable
  rollout state and coordination are proven shared. Otherwise explicitly hand
  ownership over, drain existing promotions and hold the former owner's
  automation/manual admissions. Do not assume two NATS URLs share a catalog.
- Verify US2 can dispatch to the staging coordinator runners. Its network is
  `ci-runners`, not US3's `default`. The existing `us3` and `eu1` maintenance
  aliases must resolve to eligible runner IDs in that controller's network.
  Runtime maintenance runs from the **opposite** region. Merely changing the
  network string does not enroll runners or make these placements work.
- Through the canonical HeyoSecret configuration, provision the existing
  maintenance/bootstrap target maps, Orchestrator archive target mappings and
  workflow secrets under `ci/Heyo-Mono/default/`: `APP_LB_US3_TOKEN`,
  `APP_LB_EU1_TOKEN`, `ORCHESTRATOR_TOKEN`, `CLOUD_TOKEN`, plus the existing
  production and Git credentials. Reuse the canonical service identities; do
  not create new region-specific credentials. Check their scope and username.
- Verify the two-region platform's shared rollout state, disposable application
  failover, drain, health, rollback and controller-restart acceptance before
  enabling CI-driven host maintenance. These config checks do not prove them.
- Inspect persisted per-service mode overrides. They override YAML defaults:
  Auth and heyvm stage must be automatic; production Auth must be manual, with
  the `stage` prerequisite intact. Enabling automation may immediately deploy
  an older eligible candidate, so review/hold existing candidates first.
- Finish or explicitly resolve already-admitted direct-production submissions.
  They retain their old policy snapshot; applying this file cannot make an
  in-flight submission staging-only. Record their outcomes before activation.
- Once the above gates pass and activation is approved, install the companion
  values and the private-repository submission policy through managed service
  configuration. Verify a new submission's retained candidate, successful
  staging receipt and unchanged production revision. Verify production remains
  unchanged until explicit promotion, and rejects a bundle that failed stage.

The US2 status-route drift is separate: its live CI deployment must include
`/api/runs/` in `auth.public_paths`, as `ci/deploy/ci.json` already does. CI still
authenticates repository tokens. Preserve the dashboard login gate; verify
valid-token reads work and missing/invalid tokens fail. No Google session is
required for submission or machine status reads.

## Offline validation

Run `python3 -B .ci/release-policies/test_us2_policy.py -v` with PyYAML installed.
The `release-policy` submit workflow runs the same contract tests. The tests
assert candidate-only submission, artifact selections, sequential stage targets,
opposite-region maintenance placement and manual stage-gated production Auth.
They do not contact services, install policy, or establish rollout readiness.
