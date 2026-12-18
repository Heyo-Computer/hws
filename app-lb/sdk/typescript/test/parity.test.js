// The 0.2.0 surface — parity with the hws crate. Each test pins the method,
// path and body the crate sends for the same call, so the two clients cannot
// drift on the wire.
import { test } from "node:test";
import assert from "node:assert/strict";
import { AlertingClient, ArtifactsClient, ConflictError, Hws, Heyctl, ObsClient, PostgresClient, logQueryString } from "../dist/index.js";

function stub(...replies) {
  const seen = [];
  const fetch = async (url, init) => {
    seen.push({
      url: url.replace("http://x:1", ""),
      method: init.method,
      body: init.body ? JSON.parse(init.body) : undefined,
    });
    const r = replies.shift() ?? { status: 200, body: {} };
    const status = r.status ?? 200;
    // A 204 must have no body at all, not an empty one.
    const body = status === 204 ? null : typeof r.body === "string" ? r.body : JSON.stringify(r.body ?? {});
    return new Response(body, { status });
  };
  return { fetch, seen };
}

const lb = (s) => new Hws({ server: "http://x:1", fetch: s.fetch });

/** Run `call` against a fresh stub and return the one request it made. */
async function one(call, reply) {
  const s = stub(reply);
  await call(lb(s));
  assert.equal(s.seen.length, 1);
  return s.seen[0];
}

test("Hws is the client under the package's name, and Heyctl still works", () => {
  assert.equal(Hws, Heyctl);
});

test("usage", async () => {
  assert.deepEqual(await one((c) => c.usage()), { url: "/usage", method: "GET", body: undefined });
});

test("private networks preserve namespace, group rules and optimistic revision", async () => {
  const spec = { id: "backend", subnet: "10.42.0.0/24", groups: [{ id: "app", rules: [] }] };
  const base = "/namespaces/team-a/private-networks";
  assert.deepEqual(await one(c => c.privateNetworks("team-a").create(spec)),
    { url: base, method: "POST", body: spec });
  assert.deepEqual(await one(c => c.privateNetworks("team-a").update("backend", 7, spec.groups)),
    { url: `${base}/backend`, method: "PUT", body: { revision: 7, groups: spec.groups } });
  assert.deepEqual(await one(c => c.privateNetworks("team-a").delete("backend", 8)),
    { url: `${base}/backend?revision=8`, method: "DELETE", body: undefined });
  assert.deepEqual(await one(c => c.privateNetworks("team-a").reconcile("backend")),
    { url: `${base}/backend/reconcile`, method: "POST", body: undefined });
});

test("whoami", async () => {
  assert.deepEqual(await one((c) => c.whoami()), { url: "/whoami", method: "GET", body: undefined });
});

test("rollouts send the crate's body and read the operation", async () => {
  const r = await one((c) =>
    c.startRollout("api/v1", { operationId: "op-1", expectedRevision: "rev-9", spec: { id: "api/v1" } }),
  );
  assert.deepEqual(r, {
    url: "/deployments/api%2Fv1/rollouts",
    method: "POST",
    body: { operation_id: "op-1", expected_revision: "rev-9", spec: { id: "api/v1" } },
  });
  const g = await one((c) => c.rollout("api", "op 1"));
  assert.equal(g.url, "/deployments/api/rollouts/op%201");
  assert.equal(g.method, "GET");
});

test("discovery status, live and staged", async () => {
  assert.equal((await one((c) => c.discoveryStatus("api"))).url, "/deployments/api/discovery-status");
  assert.equal(
    (await one((c) => c.discoveryStatus("api", { staged: true }))).url,
    "/deployments/api/discovery-status?staged=true",
  );
});

test("cordon and uncordon an upstream", async () => {
  const c1 = await one((c) => c.cordonUpstream("web", "10.0.0.1:80", { reason: "patching" }));
  assert.deepEqual(c1, {
    url: "/deployments/web/upstreams/10.0.0.1%3A80/drain",
    method: "PUT",
    body: { force: false, reason: "patching" },
  });
  const c2 = await one((c) => c.uncordonUpstream("web", "10.0.0.1:80"));
  assert.equal(c2.method, "DELETE");
  assert.equal(c2.url, "/deployments/web/upstreams/10.0.0.1%3A80/drain");
});

test("namespace plugins: list, install, uninstall, fleet installs", async () => {
  assert.deepEqual(await one((c) => c.namespacePlugins("team-a"), { body: [] }), {
    url: "/namespaces/team-a/plugins", method: "GET", body: undefined,
  });
  assert.deepEqual(await one((c) => c.installPlugin("team-a", "obs")), {
    url: "/namespaces/team-a/plugins/obs", method: "PUT", body: {},
  });
  assert.deepEqual((await one((c) => c.installPlugin("team-a", "obs", { retain: 7 }))).body, {
    config: { retain: 7 },
  });
  const u = await one((c) => c.uninstallPlugin("team-a", "obs"));
  assert.equal(u.method, "DELETE");
  assert.equal(u.url, "/namespaces/team-a/plugins/obs");
  assert.equal((await one((c) => c.pluginInstalls("obs"))).url, "/api/plugins/obs/installs");
});

test("a plugin 409 carries app-lb's code", async () => {
  const s = stub({
    status: 409,
    body: { error: 'the obs plugin is not installed in namespace "team-a"', code: "plugin_not_installed" },
  });
  await assert.rejects(
    () => lb(s).obs("team-a").fleet(),
    (e) => e instanceof ConflictError && e.code === "plugin_not_installed",
  );
  const s2 = stub({ status: 409, body: { error: "a build is already running" } });
  await assert.rejects(() => lb(s2).startBuild("d"), (e) => e instanceof ConflictError && e.code === undefined);
});

test("obs reads go through the namespace's plugin route", async () => {
  const s = stub(
    { body: { deployments: [] } },
    { body: {} },
    { body: { rows: [], next_before_ms: null } },
    { body: [] },
    { body: {} },
    { status: 204, body: "" },
  );
  const obs = lb(s).obs("team a");
  assert.ok(obs instanceof ObsClient);
  assert.equal(obs.namespace, "team a");
  await obs.fleet({ window: "1h" });
  await obs.deployment("web", { window: "15m" });
  await obs.logs("web", { level: "error", search: "boom x", before: 1760000000000, limit: 50 });
  await obs.alerts();
  await obs.createAlert({ deployment: "web", threshold: 5, webhook_url: "https://hooks.example/x" });
  await obs.deleteAlert("a1");
  const base = "/namespaces/team%20a/plugins/obs/api";
  assert.deepEqual(
    s.seen.map((r) => `${r.method} ${r.url}`),
    [
      `GET ${base}/fleet?window=1h`,
      `GET ${base}/deployments/web?window=15m`,
      `GET ${base}/deployments/web/logs?level=error&q=boom%20x&before=1760000000000&limit=50`,
      `GET ${base}/alerts`,
      `POST ${base}/alerts`,
      `DELETE ${base}/alerts/a1`,
    ],
  );
  assert.deepEqual(s.seen[4].body, { deployment: "web", threshold: 5, webhook_url: "https://hooks.example/x" });
});

test("postgres databases go through the namespace's plugin route", async () => {
  const s = stub(
    { status: 201, body: { name: "app", database: "ns_team_a_app", password: "x", secret: "pg-app" } },
    { status: 201, body: { name: "scratch", secret: null } },
    { body: { namespace: "team a", databases: [{ name: "app", live: true }] } },
    { body: { deleted: "app", secret_kept: "pg-app" } },
  );
  const pg = lb(s).postgres("team a");
  assert.ok(pg instanceof PostgresClient);
  assert.equal(pg.namespace, "team a");
  assert.equal((await pg.createDatabase({ name: "app" })).secret, "pg-app");
  await pg.createDatabase({ name: "scratch", secret: false });
  assert.equal((await pg.databases()).databases[0].name, "app");
  assert.equal((await pg.deleteDatabase("app")).secret_kept, "pg-app");
  const base = "/namespaces/team%20a/plugins/postgres/api";
  assert.deepEqual(
    s.seen.map((r) => `${r.method} ${r.url}`),
    [`POST ${base}/databases`, `POST ${base}/databases`, `GET ${base}/databases`, `DELETE ${base}/databases/app`],
  );
  assert.deepEqual(s.seen[0].body, { name: "app", secret: true });
  assert.deepEqual(s.seen[1].body, { name: "scratch", secret: false });
});

test("alerts go through the namespace's plugin route", async () => {
  const s = stub(
    { body: { namespace: "team a", active: [{ fingerprint: "f1", status: "firing" }], resolved: [] } },
    { body: { fingerprint: "f1", acked_by: "user:1" } },
    { status: 201, body: { id: "sil_1", matchers: { deployment: "web" }, until: 99 } },
    { body: { deleted: "sil_1" } },
    { status: 202, body: { delivery_id: "dlv_1", receiver: "ops", status: "queued" } },
    { body: { namespace: "team a", checks: [] } },
    { body: { namespace: "team a", deliveries: [] } },
  );
  const a = lb(s).alerting("team a");
  assert.ok(a instanceof AlertingClient);
  assert.equal((await a.alerts()).active[0].fingerprint, "f1");
  assert.equal((await a.ack("f1", "on it")).acked_by, "user:1");
  assert.equal((await a.silence({ deployment: "web", until: 99 })).id, "sil_1");
  assert.equal((await a.unsilence("sil_1")).deleted, "sil_1");
  assert.equal((await a.testReceiver("ops")).delivery_id, "dlv_1");
  await a.checks();
  await a.deliveries();
  const base = "/namespaces/team%20a/plugins/alerting/api";
  assert.deepEqual(
    s.seen.map((r) => `${r.method} ${r.url}`),
    [`GET ${base}/alerts`, `POST ${base}/alerts/f1/ack`, `POST ${base}/silences`, `DELETE ${base}/silences/sil_1`,
      `POST ${base}/receivers/ops/test`, `GET ${base}/checks`, `GET ${base}/deliveries`],
  );
  assert.deepEqual(s.seen[1].body, { comment: "on it" });
  assert.deepEqual(s.seen[2].body, { matchers: { deployment: "web" }, until: 99, comment: "" });
});

test("artifacts go through the namespace's plugin route, a tag's digest as text", async () => {
  const D = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const replies = [
    { body: { namespace: "team-a", available: true, writable: true, prefix: "team-a/" } },
    { body: [{ tag: "team-a/web:v2", digest: D }] },
    { body: { tag: "team-a/web:v2", digest: D } },
    { status: 204 },
    { status: 204 },
    { body: { kind: "heyvm.rootfs.v1" } },
    { body: { repo: "team-a/web", public: false, tags: [] } },
    { body: { repo: "team-a/web", public: true, description: null, updated: 5 } },
  ];
  const seen = [];
  const fetch = async (url, init) => {
    seen.push({ url, method: init.method, type: init.headers["content-type"], body: init.body });
    const r = replies.shift();
    return new Response(r.status === 204 ? null : JSON.stringify(r.body), { status: r.status ?? 200 });
  };
  const store = new Heyctl({ server: "http://x:1", fetch }).artifacts("team-a");
  assert.ok(store instanceof ArtifactsClient);
  assert.equal((await store.info()).prefix, "team-a/");
  assert.equal((await store.tags())[0].digest, D);
  const v2 = await store.tag("team-a/web:v2");
  await store.setTag("team-a/web:latest", v2.digest);
  await store.deleteTag("team-a/web:old");
  assert.equal((await store.manifest(D)).kind, "heyvm.rootfs.v1");
  await store.repo("team-a/web");
  assert.equal((await store.setRepo("team-a/web", { public: true })).public, true);
  const base = "http://x:1/namespaces/team-a/plugins/artifacts/api";
  assert.deepEqual(seen.map((r) => `${r.method} ${r.url}`), [
    `GET ${base}`,
    `GET ${base}/tags`,
    `GET ${base}/tags/team-a/web%3Av2`,
    `PUT ${base}/tags/team-a/web%3Alatest`,
    `DELETE ${base}/tags/team-a/web%3Aold`,
    `GET ${base}/manifests/${D}`,
    `GET ${base}/repos/team-a/web`,
    `PUT ${base}/repos/team-a/web`,
  ]);
  assert.deepEqual([seen[3].type, seen[3].body], ["text/plain", D]);
  assert.deepEqual(JSON.parse(seen[7].body), { public: true, description: null });
});

test("setAuth checks the provider, then replaces the spec with an inheriting gate", async () => {
  const spec = { id: "reports", namespace: "team-a", routes: [{ host: "r.example.com" }],
    auth: { provider: "google", client_id: "x", allowed_domains: ["example.com"], session_ttl_secs: 600 } };
  const s = stub(
    { body: { spec } },
    { body: { name: "heyo", namespace: "team-a" } },
    { body: { spec } },
  );
  await lb(s).setAuth("reports", { provider: "heyo", publicPaths: [{ path: "/healthz" }] });
  assert.deepEqual(s.seen.map((r) => `${r.method} ${r.url}`), [
    "GET /deployments/reports", "GET /auth-providers/team-a/heyo", "PUT /deployments/reports",
  ]);
  assert.deepEqual(s.seen[2].body.auth, {
    provider_ref: "heyo", session_ttl_secs: 600, public_paths: [{ path: "/healthz", scope: "public" }],
  });

  const missing = stub({ body: { spec } }, { status: 404, body: { error: "no such provider" } });
  await assert.rejects(() => lb(missing).setAuth("reports", { provider: "google" }), /auth-google/);
  assert.equal(missing.seen.length, 2, "nothing was written");

  const clear = stub({ body: { spec } }, { body: { spec } });
  await lb(clear).clearAuth("reports");
  assert.equal(clear.seen[1].body.auth, undefined);
});

test("the log query is written in the crate's order and skips what is unset", () => {
  assert.equal(logQueryString(), "");
  assert.equal(logQueryString({ level: "" }), "");
  assert.equal(
    logQueryString({ limit: 10, before: 5, to: 4, from: 3, search: "s", backend: "b", level: "l", window: "1h" }),
    "?window=1h&level=l&backend=b&q=s&from=3&to=4&before=5&limit=10",
  );
});

test("workflows", async () => {
  const s = stub({ body: { workflows: [{ id: "w" }] } });
  assert.deepEqual(await lb(s).workflows(), [{ id: "w" }]);
  assert.equal(s.seen[0].url, "/workflows");
  assert.equal((await one((c) => c.workflow("w"))).url, "/workflows/w");
  assert.deepEqual(await one((c) => c.createWorkflow({ id: "w", repo: "r", future: 1 })), {
    url: "/workflows", method: "POST", body: { id: "w", repo: "r", future: 1 },
  });
  assert.equal((await one((c) => c.replaceWorkflow("w", { id: "w" }))).method, "PUT");
  const d = await one((c) => c.deleteWorkflow("w"), { status: 204, body: "" });
  assert.deepEqual([d.method, d.url], ["DELETE", "/workflows/w"]);
});

test("auth providers", async () => {
  assert.equal((await one((c) => c.authProviders(), { body: [] })).url, "/auth-providers");
  assert.equal((await one((c) => c.authProviders("team-a"), { body: [] })).url, "/auth-providers?namespace=team-a");
  assert.equal((await one((c) => c.authProvider("team-a", "corp"))).url, "/auth-providers/team-a/corp");
  assert.deepEqual(await one((c) => c.createAuthProvider({ name: "corp", namespace: "team-a", preset: "heyo" })), {
    url: "/auth-providers", method: "POST", body: { name: "corp", namespace: "team-a", preset: "heyo" },
  });
  const d = await one((c) => c.deleteAuthProvider("team-a", "corp"), { status: 204, body: "" });
  assert.deepEqual([d.method, d.url], ["DELETE", "/auth-providers/team-a/corp"]);
  const s = stub({ status: 404, body: { error: 'no auth provider "corp"' } });
  assert.equal(await lb(s).authProviderExists("team-a", "corp"), false);
});

test("namespaces", async () => {
  assert.equal((await one((c) => c.namespaces(), { body: [] })).url, "/namespaces");
  assert.deepEqual(await one((c) => c.createNamespace({ name: "team-a", description: "A" })), {
    url: "/namespaces", method: "POST", body: { name: "team-a", description: "A" },
  });
  const d = await one((c) => c.deleteNamespace("team-a"), { status: 204, body: "" });
  assert.deepEqual([d.method, d.url], ["DELETE", "/namespaces/team-a"]);
});

test("mount pull, disks, feed RSS and probe", async () => {
  assert.deepEqual(await one((c) => c.startMountPull("web", true)), {
    url: "/deployments/web/mounts/pull", method: "POST", body: { force: true },
  });
  assert.equal((await one((c) => c.disks())).url, "/disks");

  const s = stub({ status: 200, body: "<rss/>" });
  assert.equal(await lb(s).feedRss("team-a"), "<rss/>");
  assert.equal(s.seen[0].url, "/feeds/team-a");

  const p = stub({ status: 403, body: { error: "authentication required", detail: "mint an admin token" } });
  assert.deepEqual(await lb(p).probe("/deployments"), {
    status: 403,
    detail: "authentication required — mint an admin token",
  });
  const p2 = stub({ status: 200, body: "ok" });
  assert.deepEqual(await lb(p2).probe("/healthz"), { status: 200, detail: undefined });
});

test("a job is waited on through its deployment when told which", async () => {
  const rec = (status) => [
    { id: "job-other", deployment: "web", kind: "artifact-pull", status: "succeeded", started_at: 1, log: [] },
    { id: "job-1", deployment: "web", kind: "artifact-pull", status, started_at: 1, log: ["pulling"] },
  ];
  const s = stub({ body: rec("running") }, { body: rec("succeeded") });
  const done = await lb(s).waitForJob("job-1", { deployment: "web", pollMs: 1 });
  assert.equal(done.status, "succeeded");
  assert.deepEqual(
    s.seen.map((r) => `${r.method} ${r.url}`),
    ["GET /deployments/web/jobs", "GET /deployments/web/jobs"],
  );
  await assert.rejects(lb(stub({ body: [] })).waitForJob("job-9", { deployment: "web" }), /no job/);
});
