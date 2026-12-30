# Release app-obs and CI on existing production supervisor hosts

This path changes a service executable and its nonsecret runner map, not a VM, data directory, database, supervisor unit or release policy. It is for **enrolled, standalone Linux hosts**. Do not use it on managed deployments. Production CI retains the public `release/app-obs` and `release/ci` artifacts; no production promotion action has authority to log into arbitrary hosts. `.ci/install.sh --restart`, `ci/deploy-controller`, and `ci/rollout-host-app-lb` are not substitutes for enrollment.

### Before any host write

1. Select the approved retained bundle in production CI. Record repository, workflow, service, successful producer run, full source revision, archive SHA-256 and artifact store origin. Use the bundle's blob by digest, not `latest`, a rebuilt binary, a release from the laptop or a checksum computed from a download as the trust anchor. Keep the previous approved bundle/slot. Independently verify CI schema backward compatibility and backup/recovery readiness; switching binaries does not reverse migrations.
2. Bind exact runner IDs to the real production Services deployment IDs and HTTPS ingest URLs (JSON object as described in [CI's runner reporting guide](../README.md#show-runner-activity-in-services)). A mapping applies to **dispatchers**, not individual job VMs. Avoid fixture/staging IDs. Use `{}` explicitly for a disabled baseline. Bind `CI_RUNNER_OBS_TOKEN` from HeyoSecret in the existing CI environment; it must be accepted by each mapped collector. Don't put it in the JSON, policy, archive, command line or receipt. Preserve existing app-obs credentials, namespace mappings and data root. Test collector access using the application's normal authorized ingest/read surface.
3. The following checks are offline, without privileges. The output of `inspect` is a **slot ID**, derived from the archive, revision, executable digest and normalized runner map. Distribute the **same verified archive** to all intended hosts of that service.

```sh
python3 -B ci/deploy/test_host_release.py
python3 ci/deploy/host_release.py inspect app-obs "$ARCHIVE" "$ARCHIVE_SHA256" "$REVISION"
python3 ci/deploy/host_release.py inspect ci "$ARCHIVE" "$ARCHIVE_SHA256" "$REVISION" --targets "$RUNNER_MAP"
```

### Privileged enrollment (not performed by CI)

An operator with host authority must provision a root-owned tool outside the checkout (examples use `/usr/local/sbin/host_release.py`), Linux Python 3.9+ with pidfd signal support, `/proc` and `/usr/bin/supervisorctl`. Use root-owned, non-writable-by-others `/opt/heyo-host-release/<service>/`, traversable by the service user. Only the release operator may edit the tool, unit, wrapper, slot tree, config, token source or supervisor socket. Don't grant workflow jobs sudo or general host access. Exclude concurrent manual changes and automatic deployments; one writer per service. Stage and retain the known-good executable from its verified archive and record its slot ID.

Create `host.json` there: for app-obs `{"local_origin":"http://127.0.0.1:9600"}`; for CI also supply `admin_origin` (instance-specific HTTPS gate forwarding the authenticated admin identity) and `admin_token_file` (protected, managed credential file). Use the actual local service listener for each host, not a load-balanced route. Keep `/maintenance` private behind that gate. Never spoof `x-auth-request-*` on loopback.

Under a separately authorized maintenance window, enroll `current` as a **relative symlink** to the current slot ID and make the final exec in the existing supervisor launch chain `/usr/bin/python3 /usr/local/sbin/host_release.py exec <service>`. Preserve the production release-policy wrapper, service name/user, cwd, database/log/storage settings, and all secret injection. Set `autorestart=true` (not `unexpected`), allow graceful flush, and ensure the supervisor PID is the final service, not a shell. Confirm PID/exe, revision, existing data and public health **on the baseline** before rolling forward. This is not a command to replace the existing unit with the sample in the artifact.

CI must already expose authenticated `GET /maintenance` with `hostRetirementEnabled: true` on the correct boot. The enrolled launcher opts standalone CI into this with `CI_HOST_RELEASE_ENABLED=1`; managed/application controllers remain excluded. The old production binary may lack that capability. **Do not use this tool to bootstrap past a missing fence.** The operator must first arrange approved admission withdrawal, completed work/cleanup, traffic evacuation and an authorized maintenance window for that initial version/enrollment. Confirm previous and candidate CI support the fence before either is activated. No enrolled host inventory, credentials, production runner map, tested rollback compatibility or first-window approval is supplied by this repository.

### After enrollment and separate release authorization

Roll one host at a time; maintain an independently serving peer or schedule an explicit outage. Keep the host and its data in place. Deploy collectors first, verify their public revision and authenticated ingest (health alone doesn't prove ingest), then roll CI. `stage` installs only into a content-addressed directory. Record `readlink /opt/heyo-host-release/<service>/current` as `PREVIOUS`. Record the printed `DESIRED` slot, a fresh UUID `OPERATION`, and for CI the exact `bootId` from the authenticated regional `/maintenance` as `SOURCE_BOOT`.

```sh
sudo python3 /usr/local/sbin/host_release.py stage app-obs "$ARCHIVE" "$ARCHIVE_SHA256" "$REVISION"
sudo python3 /usr/local/sbin/host_release.py apply app-obs "$PREVIOUS" "$DESIRED" "$OPERATION"
sudo python3 /usr/local/sbin/host_release.py stage ci "$ARCHIVE" "$ARCHIVE_SHA256" "$REVISION" --targets "$RUNNER_MAP"
sudo python3 /usr/local/sbin/host_release.py apply ci "$PREVIOUS" "$DESIRED" "$OPERATION" --boot "$SOURCE_BOOT"
```

`transition pending` is **not success**. Rerun the identical `apply` after supervisor restarts the process. Only `healthy; no restart` verifies the new executable and revision; CI must also have a new boot with admission open. A 409 from quiesce means wait for existing assignments and durable cleanup; don't force-stop or change UUID. Retirement fences the exact boot's effects before the atomic pointer switch. If the response is lost, reusing the operation reads its status; a signal is addressed only to the previous executable's process via pidfd. A retry on the replacement verifies it instead of restarting it. A settings-only change gets its own slot even with identical binary bytes.

Verify the public endpoint and trigger a benign non-tenant CI job on each mapped runner; find the matching run, job, attempt, sandbox and deployment in the expected production collector. Do not continue to the next host on missing evidence. Archive receipts, previous slot, boot IDs and public probe evidence without credentials.

**Rollback:** With candidate still running, apply the previous slot as `desired`, the candidate as `previous`, a fresh operation UUID, and for CI its **current** boot ID. This uses the same drain, fence and health checks and restores the previous runner map. Retry this rollback operation until verified. Do not start an overlapping rollback while the prior PID is exiting. If startup failed and no process is running, the tool refuses to signal/start an unknown boot: inspect supervisor, DB migrations and work ownership, then use an authorized offline recovery window to restore the previous slot before starting the service. A retired boot cannot be resumed. A drain abandoned *before* retirement can be resumed via the existing boot-targeted maintenance API with its original operation ID; do not proceed on an ambiguous retirement response. There is no automatic force-restart, destructive cleanup, or database restore.
