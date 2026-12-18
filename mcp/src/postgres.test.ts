/**
 * The `pg_*` tools: where they go, and what never comes back.
 *
 * A tool result is a transcript. The one property worth a test of its own is
 * that a database's password is not in it unless the caller asked — and that
 * the one case where leaving it out would lose it for good is refused or
 * overridden, not silently honoured.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { loadConfig } from "./config.js";
import { buildTools } from "./server.js";

const ENV = { APPLB_URL: "http://127.0.0.1:9090", APPLB_TOKEN: "applb_x", APPLB_NAMESPACE: "team-a" };
const tool = (name: string) => buildTools(loadConfig(ENV)).find((t) => t.name === name)!;

interface Call {
  method: string;
  path: string;
  body: unknown;
}

function stub(answer: (c: Call) => { status?: number; body: unknown }) {
  const calls: Call[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const call = {
      method: init?.method ?? "GET",
      path: new URL(String(input)).pathname,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    };
    calls.push(call);
    const { status = 200, body } = answer(call);
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { calls, restore: () => void (globalThis.fetch = original) };
}

const CREATED = {
  name: "app",
  database: "ns_team_a_app",
  user: "ns_team_a_app",
  password: "s3cret-value",
  host: "pg.example",
  port: 6432,
  sslmode: "require",
  url: "postgres://ns_team_a_app:s3cret-value@pg.example:6432/ns_team_a_app?sslmode=require",
  secret: "pg-app",
  secret_error: null,
  status: "provisioning",
  note: "",
};

test("create goes to the namespace's postgres plugin and keeps the password out of the result", async () => {
  const s = stub(() => ({ body: CREATED }));
  try {
    const out = await tool("pg_create_database").handler({ name: "app" });
    assert.deepEqual(s.calls, [
      {
        method: "POST",
        path: "/namespaces/team-a/plugins/postgres/api/databases",
        body: { name: "app", secret: true },
      },
    ]);
    assert.doesNotMatch(out, /s3cret-value/, "the password reached the transcript unasked");
    assert.match(out, /pg-app/);
    assert.match(out, /DATABASE_URL/);
  } finally {
    s.restore();
  }
});

test("reveal returns the credential, once, because it was asked for", async () => {
  const s = stub(() => ({ body: CREATED }));
  try {
    assert.match(await tool("pg_create_database").handler({ name: "app", reveal: true }), /s3cret-value/);
  } finally {
    s.restore();
  }
});

test("a password that would be stored nowhere is never created", async () => {
  const s = stub(() => ({ body: CREATED }));
  try {
    await assert.rejects(() => tool("pg_create_database").handler({ name: "app", secret: false }), /reveal: true/);
    assert.equal(s.calls.length, 0, "the database was created before the refusal");
  } finally {
    s.restore();
  }
});

test("when app-lb could not write the secret, the only copy is shown regardless", async () => {
  const s = stub(() => ({ body: { ...CREATED, secret: null, secret_error: "store unavailable" } }));
  try {
    const out = await tool("pg_create_database").handler({ name: "app" });
    assert.match(out, /s3cret-value/);
    assert.match(out, /store unavailable/);
  } finally {
    s.restore();
  }
});

test("an uninstalled plugin is explained, and install_plugin installs it first", async () => {
  const refused = stub(() => ({
    status: 409,
    body: { error: "not installed", code: "plugin_not_installed" },
  }));
  try {
    await assert.rejects(() => tool("pg_list_databases").handler({}), /install_plugin: true/);
  } finally {
    refused.restore();
  }

  const s = stub(() => ({ body: CREATED }));
  try {
    await tool("pg_create_database").handler({ name: "app", install_plugin: true });
    assert.deepEqual(
      s.calls.map((c) => `${c.method} ${c.path}`),
      ["PUT /namespaces/team-a/plugins/postgres", "POST /namespaces/team-a/plugins/postgres/api/databases"],
    );
  } finally {
    s.restore();
  }
});

test("delete names the database in the path, escaped", async () => {
  const s = stub(() => ({ body: { name: "app", deleted: true } }));
  try {
    await tool("pg_delete_database").handler({ name: "a/b", namespace: "other" });
    assert.equal(s.calls[0]!.method, "DELETE");
    assert.equal(s.calls[0]!.path, "/namespaces/other/plugins/postgres/api/databases/a%2Fb");
  } finally {
    s.restore();
  }
});
