/**
 * What a signed-in connector caller is offered.
 *
 * A directory reviewer signs in as a customer holding one namespace and runs
 * every listed tool. So the listing must hold nothing that takes an HTTP method
 * as an argument, nothing app-lb refuses to a namespace-confined caller, and no
 * description pointing at a tool that is not there.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import type { Config } from "./config.js";
import { configForSignIn, type OAuthResource, type SignIn } from "./oauth.js";
import { buildTools, CONNECTOR_HIDDEN, toolListing } from "./server.js";

const OPERATOR: Config = {
  http: true,
  applb: { baseUrl: "https://admin.example.com", auth: "Bearer applb_operator" },
  remote: { baseUrl: "https://git.example.com", auth: "Bearer applb_operator" },
  obs: { baseUrl: "https://obs.example.com", auth: "Bearer obs_operator" },
  ci: { baseUrl: "https://ci.example.com", auth: "Bearer ci_operator" },
  timeoutMs: 1000,
};

const OAUTH = { regions: {} } as unknown as OAuthResource;
const SIGN_IN = { who: "user@example.com", namespace: "acme", region: "us5", upstreamToken: "jwt" } as unknown as SignIn;

const connector = () => configForSignIn(OPERATOR, OAUTH, SIGN_IN);

test("a signed-in caller never borrows this process's app-obs or ci credential", () => {
  const config = connector();
  assert.equal(config.obs, undefined);
  assert.equal(config.ci, undefined);
  assert.equal(config.applb?.auth, "Bearer jwt");
});

test("no tool offered to a signed-in caller takes an HTTP method", () => {
  for (const tool of toolListing(buildTools(connector()))) {
    const properties = (tool.inputSchema as { properties?: Record<string, unknown> }).properties ?? {};
    assert.ok(!("method" in properties), `${tool.name} takes a method`);
  }
});

test("the fleet-only tools are withheld from a signed-in caller and kept for an operator", () => {
  const offered = new Set(buildTools(connector()).map((t) => t.name));
  const operator = new Set(buildTools(OPERATOR).map((t) => t.name));
  for (const name of CONNECTOR_HIDDEN) {
    assert.ok(!offered.has(name), `${name} is offered to a signed-in caller`);
    assert.ok(operator.has(name), `${name} is missing for an operator, so the name is stale`);
  }
  // The work a customer came for is all still there.
  for (const name of ["sandbox_create", "repo_deploy", "pg_create_database", "applb_deploy", "namespace_telemetry", "deployment_logs"]) {
    assert.ok(offered.has(name), `${name} is missing`);
  }
});

test("no description offered to a signed-in caller names a withheld tool", () => {
  for (const tool of buildTools(connector())) {
    for (const hidden of CONNECTOR_HIDDEN) {
      assert.ok(!tool.description.includes(hidden), `${tool.name} names ${hidden}`);
    }
  }
});
