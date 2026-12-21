/**
 * OAuth discovery: what a hosted client is told before it has a credential.
 *
 * The properties here are the ones a client checks and reports badly. Claude
 * compares the metadata's `resource` with the URL the person typed, byte for
 * byte, and starts its sign-in only on a 401 — so a `resource` without the
 * `/mcp` path, or a challenge on a 200, both end as "couldn't connect" with
 * nothing on this side to explain it.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { loadConfig } from "./config.js";
import { challenge, oauthFrom, protectedResourceMetadata } from "./oauth.js";
import { serveHttp } from "./serve-http.js";

const ON = {
  HEYO_MCP_PUBLIC_URL: "https://mcp.example.com",
  HEYO_MCP_AUTH_SERVER: "https://auth.example.com/",
};

test("it is off unless both the public URL and an authorization server are set", () => {
  assert.equal(oauthFrom({}, "/mcp"), undefined);
  // us5 already sets the public URL; that alone must change nothing.
  assert.equal(oauthFrom({ HEYO_MCP_PUBLIC_URL: ON.HEYO_MCP_PUBLIC_URL }, "/mcp"), undefined);
  assert.equal(oauthFrom({ HEYO_MCP_AUTH_SERVER: ON.HEYO_MCP_AUTH_SERVER }, "/mcp"), undefined);
});

test("the resource is the MCP endpoint itself, path included", () => {
  const oauth = oauthFrom(ON, "/mcp")!;
  const doc = protectedResourceMetadata(oauth);
  assert.equal(doc.resource, "https://mcp.example.com/mcp");
  assert.deepEqual(doc.authorization_servers, ["https://auth.example.com"]);
  assert.equal(doc.scopes_supported, undefined, "no scopes configured, none advertised");
  assert.equal(
    challenge(oauth),
    'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"',
  );
});

test("configured scopes are advertised in both places a client reads them", () => {
  const oauth = oauthFrom({ ...ON, HEYO_MCP_SCOPES: "namespace offline_access" }, "/mcp")!;
  assert.deepEqual(protectedResourceMetadata(oauth).scopes_supported, ["namespace", "offline_access"]);
  assert.match(challenge(oauth), /, scope="namespace offline_access"$/);
});

test("an unusable value fails at start rather than inside a client's sign-in", () => {
  assert.throws(() => oauthFrom({ ...ON, HEYO_MCP_AUTH_SERVER: "http://auth.example.com" }, "/mcp"), /https/);
  assert.throws(() => oauthFrom({ ...ON, HEYO_MCP_PUBLIC_URL: "https://mcp.example.com/mcp" }, "/mcp"), /without a path/);
  assert.throws(() => oauthFrom({ ...ON, HEYO_MCP_AUTH_SERVER: "not a url" }, "/mcp"), /not a URL/);
});

const INIT = {
  method: "POST",
  headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } },
  }),
};

async function withServer(env: NodeJS.ProcessEnv, run: (base: string) => Promise<void>) {
  const prev = process.env.HEYO_MCP_REQUIRE_IDENTITY;
  process.env.HEYO_MCP_REQUIRE_IDENTITY = "0";
  const config = loadConfig({ APPLB_URL: "https://admin.example", HEYO_MCP_HTTP_PORT: "1" });
  const server = await serveHttp(config, 0, "127.0.0.1", env);
  try {
    await run(`http://127.0.0.1:${(server.address() as { port: number }).port}`);
  } finally {
    if (prev === undefined) delete process.env.HEYO_MCP_REQUIRE_IDENTITY;
    else process.env.HEYO_MCP_REQUIRE_IDENTITY = prev;
    server.close();
  }
}

test("with OAuth on, a request with no credential is challenged and one with a bearer is served", async () => {
  await withServer(ON, async (base) => {
    for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
      const res = await fetch(base + path);
      assert.equal(res.status, 200, path);
      assert.equal(((await res.json()) as { resource: string }).resource, "https://mcp.example.com/mcp");
    }

    const anonymous = await fetch(`${base}/mcp`, INIT);
    assert.equal(anonymous.status, 401);
    assert.match(anonymous.headers.get("www-authenticate") ?? "", /^Bearer resource_metadata="https:\/\/mcp\.example\.com\//);
    await anonymous.text();

    const signedIn = await fetch(`${base}/mcp`, {
      ...INIT,
      headers: { ...INIT.headers, authorization: "Bearer applb_abc" },
    });
    assert.equal(signedIn.status, 200);
    await signedIn.text();
  });
});

test("with OAuth off, nothing about an anonymous request changes", async () => {
  await withServer({ HEYO_MCP_PUBLIC_URL: ON.HEYO_MCP_PUBLIC_URL }, async (base) => {
    assert.equal((await fetch(`${base}/.well-known/oauth-protected-resource`)).status, 404);
    const res = await fetch(`${base}/mcp`, INIT);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("www-authenticate"), null);
    await res.text();
  });
});

// -- A signed-in caller --------------------------------------------------------

import { createServer, type IncomingMessage } from "node:http";
import { Introspector, oauthFrom as fromEnv } from "./oauth.js";

interface Seen {
  path: string;
  authorization?: string;
  body: string;
}

/** A local HTTP server that records what it was sent and answers from `reply`. */
async function listen(reply: (seen: Seen) => { status?: number; body: unknown }) {
  const seen: Seen[] = [];
  const read = (req: IncomingMessage) =>
    new Promise<string>((resolve) => {
      let data = "";
      req.on("data", (c) => (data += c));
      req.on("end", () => resolve(data));
    });
  const server = createServer(async (req, res) => {
    const entry = { path: req.url ?? "", authorization: req.headers.authorization, body: await read(req) };
    seen.push(entry);
    const { status = 200, body } = reply(entry);
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  return { url, seen, close: () => server.close() };
}

const LIVE = {
  active: true,
  email: "alice@example.com",
  namespace: "acme",
  region: "eu1",
  heyo_token: "namespace-jwt",
  heyo_token_expires_in: 3600,
};

const callWhoami = (base: string, bearer: string) =>
  fetch(`${base}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${bearer}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "heyo_whoami", arguments: {} } }),
  });

test("a signed-in caller reaches their region's app-lb with the namespace token, never their own", async () => {
  const auth = await listen(() => ({ body: LIVE }));
  const us5 = await listen(() => ({ body: { namespace: "wrong-region" } }));
  const eu1 = await listen(() => ({ body: { namespace: "acme", admin: "admin" } }));
  try {
    const env = {
      HEYO_MCP_PUBLIC_URL: "https://mcp.example.com",
      HEYO_MCP_AUTH_SERVER: auth.url,
      HEYO_MCP_REGIONS: JSON.stringify({ us5: { applb: us5.url }, eu1: { applb: eu1.url } }),
    };
    const prev = process.env.HEYO_MCP_REQUIRE_IDENTITY;
    // Left on: a signed-in caller is identified by the sign-in, not by a gate.
    delete process.env.HEYO_MCP_REQUIRE_IDENTITY;
    const config = loadConfig({ APPLB_URL: us5.url, HEYO_MCP_HTTP_PORT: "1" });
    const server = await serveHttp(config, 0, "127.0.0.1", env);
    try {
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      const res = await callWhoami(base, "heyo_mcp_at_abc");
      assert.equal(res.status, 200);
      await res.text();

      assert.deepEqual(JSON.parse(auth.seen[0]!.body), {
        token: "heyo_mcp_at_abc",
        resource: "https://mcp.example.com/mcp",
      });
      assert.equal(us5.seen.length, 0, "the configured region was called instead of the chosen one");
      assert.ok(eu1.seen.length > 0, "the chosen region's app-lb was never called");
      for (const call of eu1.seen) {
        assert.equal(call.authorization, "Bearer namespace-jwt");
      }

      // A second request inside the cache window asks the auth service nothing.
      await (await callWhoami(base, "heyo_mcp_at_abc")).text();
      assert.equal(auth.seen.length, 1);
    } finally {
      if (prev !== undefined) process.env.HEYO_MCP_REQUIRE_IDENTITY = prev;
      server.close();
    }
  } finally {
    auth.close();
    us5.close();
    eu1.close();
  }
});

test("a token that is not live is a 401 a client can refresh on; an unreachable auth service is not", async () => {
  let mode: "inactive" | "down" | "unknown-region" = "inactive";
  const auth = await listen(() =>
    mode === "inactive"
      ? { body: { active: false } }
      : mode === "down"
        ? { status: 500, body: {} }
        : { body: { ...LIVE, region: "mars" } },
  );
  const applb = await listen(() => ({ body: {} }));
  try {
    const env = {
      HEYO_MCP_PUBLIC_URL: "https://mcp.example.com",
      HEYO_MCP_AUTH_SERVER: auth.url,
      HEYO_MCP_REGIONS: JSON.stringify({ us5: { applb: applb.url } }),
    };
    const server = await serveHttp(loadConfig({ APPLB_URL: applb.url, HEYO_MCP_HTTP_PORT: "1" }), 0, "127.0.0.1", env);
    try {
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      const expired = await callWhoami(base, "heyo_mcp_at_expired");
      assert.equal(expired.status, 401);
      assert.match(expired.headers.get("www-authenticate") ?? "", /error="invalid_token"/);
      await expired.text();

      // Telling a client its token is bad when the auth service is merely down
      // would sign everybody out during an outage.
      mode = "down";
      const down = await callWhoami(base, "heyo_mcp_at_other");
      assert.equal(down.status, 503);
      await down.text();

      mode = "unknown-region";
      const lost = await callWhoami(base, "heyo_mcp_at_third");
      assert.equal(lost.status, 503);
      assert.match(((await lost.json()) as { error: string }).error, /mars/);
      assert.equal(applb.seen.length, 0, "a refused sign-in still reached app-lb");
    } finally {
      server.close();
    }
  } finally {
    auth.close();
    applb.close();
  }
});

test("a verdict is reused for at most a minute, and never past the upstream token", async () => {
  let asked = 0;
  let expiresIn = 3600;
  const auth = await listen(() => {
    asked += 1;
    return { body: { ...LIVE, heyo_token_expires_in: expiresIn } };
  });
  try {
    let clock = 1_000_000;
    const oauth = fromEnv({ HEYO_MCP_PUBLIC_URL: "https://mcp.example.com", HEYO_MCP_AUTH_SERVER: auth.url }, "/mcp")!;
    const introspector = new Introspector(oauth, 5_000, () => clock);
    await introspector.resolve("heyo_mcp_at_a");
    clock += 59_000;
    await introspector.resolve("heyo_mcp_at_a");
    assert.equal(asked, 1);
    clock += 2_000;
    await introspector.resolve("heyo_mcp_at_a");
    assert.equal(asked, 2, "a verdict outlived a minute");

    // Twenty seconds left on the upstream token: not worth keeping at all.
    expiresIn = 20;
    await introspector.resolve("heyo_mcp_at_b");
    await introspector.resolve("heyo_mcp_at_b");
    assert.equal(asked, 4, "a nearly-expired upstream token was cached");
  } finally {
    auth.close();
  }
});

test("a pasted app-lb token still takes the forwarding path with sign-in on", async () => {
  const auth = await listen(() => ({ body: { active: false } }));
  const applb = await listen(() => ({ body: { namespace: "acme" } }));
  const prev = process.env.HEYO_MCP_REQUIRE_IDENTITY;
  process.env.HEYO_MCP_REQUIRE_IDENTITY = "0";
  try {
    const env = { HEYO_MCP_PUBLIC_URL: "https://mcp.example.com", HEYO_MCP_AUTH_SERVER: auth.url };
    const server = await serveHttp(loadConfig({ APPLB_URL: applb.url, HEYO_MCP_HTTP_PORT: "1" }), 0, "127.0.0.1", env);
    try {
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      const res = await callWhoami(base, "applb_pasted");
      assert.equal(res.status, 200);
      await res.text();
      assert.equal(auth.seen.length, 0, "an app-lb token was sent to the auth service");
      assert.equal(applb.seen[0]!.authorization, "Bearer applb_pasted");
    } finally {
      server.close();
    }
  } finally {
    if (prev === undefined) delete process.env.HEYO_MCP_REQUIRE_IDENTITY;
    else process.env.HEYO_MCP_REQUIRE_IDENTITY = prev;
    auth.close();
    applb.close();
  }
});
