# Two-region acceptance probe

This disposable Python HTTP service tests regional deployment, readiness, routing,
drain and rollback. It is not an observability service. The `regional-acceptance`
CI workflow tests and packages it without merging or deploying anything.

The artifact retains `dist/regional-acceptance/app.py` and `revision.txt`. Start it
with `python3 /workspace/dist/regional-acceptance/app.py --port 8080`. `/health`
returns revision and a per-process instance identity; `--unhealthy` returns 503.
Every response also carries the exact revision in `X-Heyo-Revision`, as required
by authenticated regional gateway probes. For an ordinary deployment followed by
regional enrollment, pass `--archive-sha256` with the uploaded archive's digest in
the deployment start command. Ordinary discovery uses that digest as its revision;
embedding the digest inside the archive would change it. Subsequent V3 application
requests must name the same reported identity in `runtimeRevision`. Omitting the
flag retains the packaged `revision.txt` identity.
`/?hold_ms=10000` holds a request while `/events` records its admission and finish.
Use `X-Acceptance-Request` to correlate a held request across a drain operation.
`--region` supplies an explicit placement label; without it, region is unknown.
Corroborate placement with Cloud's exact runtime binding, not a hostname or a
client-supplied region label. The legacy fixture's placement labels are `US` and
`eu1`; `us3` is its US backend/gateway identity.

## Validation and live acceptance are separate

Run all builds and tests on Heyo CI Linux VMs. The probe tests and preflight
regression use disposable local processes/API responses inside the job VM; they
do not establish live two-region acceptance. The orchestrator PostgreSQL rollout
regression separately covers restart, drain, differing health contracts and
rollback with simulated Cloud neighbors.

Live acceptance requires separately approved service changes:

1. Deploy Cloud's binding capability to every serving replica before the
   exact-runtime orchestrator change. Verify retained immutable creation recipes;
   do not reconstruct missing provenance from mutable service state.
2. Register a tested immutable probe artifact through the supported orchestrator
   archive API. Use a fresh deployment identity. Preserve the old fixture until
   replacement and ownership checks permit its retirement.
3. Establish two healthy replicas, one in each placement region, and the matching
   discovery ingress in both regions. Readiness over the pinned Cloud transport
   does not prove that the advertised discovery URLs are reachable by gateways.
4. Run `.ci/diagnostics/regional-rollout-preflight.yml` with managed credentials.
   It must reject missing regional capacity, missing ingress and stale observer
   adoption. It is an explicit diagnostic, not a universal release gate.
5. Verify requests through each regional ingress, correlate revision/instance with
   the corresponding runtime, then exercise withdrawal with a held request,
   replacement, restoration, unhealthy candidate rejection and rollback. Verify
   restart recovery and retain evidence of uninterrupted unaffected-region traffic.

The September 26 fixture was only partially established: EU candidate readiness
timed out on its advertised host port. The exact-runtime health change removes
that readiness dependency, but it does not repair cross-host application routing.
Do not count a healthy control-plane response or old discovery snapshot as proof
that the two-region acceptance sequence passed.
