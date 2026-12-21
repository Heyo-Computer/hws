/**
 * The resource-server half of MCP authorization: telling a client where to
 * sign in.
 *
 * A hosted connector (Claude's web, desktop and mobile apps) cannot be handed a
 * pasted `applb_…` token the way `claude mcp add --header` can. It discovers an
 * authorization server from this server, sends the person there to sign in (or
 * sign up), and comes back with a bearer. Discovery is two things, both here:
 *
 * - RFC 9728 protected resource metadata, at
 *   `/.well-known/oauth-protected-resource` and the path-suffixed form
 *   `/.well-known/oauth-protected-resource/mcp`, naming the authorization
 *   server; and
 * - a `401` with `WWW-Authenticate: Bearer resource_metadata="…"` for a request
 *   that carries no credential at all. Claude starts its flow only on a 401; a
 *   200 with the header is ignored.
 *
 * **This is not the authorization server.** Accounts, sign-up, consent and
 * token issuance belong to Heyo's auth service; this names it, and asks it what
 * each token it issued is for.
 *
 * ## A signed-in caller's token never goes upstream
 *
 * The bearer a sign-in produces (`heyo_mcp_at_…`) is opaque and addressed to
 * this server alone. Each request presents it to the auth service's
 * introspection endpoint together with this server's own resource URL, and is
 * told whether it is live, which namespace and region the person chose, and
 * given a short-lived namespace token. *That* is what app-lb and the git remote
 * receive. So a token issued for this server is useless against app-lb
 * directly, and one issued for some other server is refused here, which is the
 * audience rule the MCP authorization spec requires.
 *
 * A pasted `applb_…` token is a different thing and takes the old path
 * untouched: it is forwarded as itself (`withForwardedAuth`) and app-lb judges
 * it.
 *
 * ## One URL, several regions
 *
 * An app-lb token works only in the region that minted it, which is why a
 * pasted token needs that region's server. A sign-in carries the region the
 * person chose instead, and `HEYO_MCP_REGIONS` maps it to that region's app-lb
 * and git remote, so one connector URL serves every region.
 *
 * **Off unless both variables are set.** `HEYO_MCP_PUBLIC_URL` alone changes
 * nothing, so a deployment that already sets it keeps answering an anonymous
 * `initialize` as it did. Turning this on changes one behaviour: a request with
 * no `Authorization` header gets the 401 instead of a tool listing whose every
 * call would fail for want of a credential.
 */

import { createHash } from "node:crypto";

import type { Config } from "./config.js";

export interface OAuthResource {
  /**
   * The MCP endpoint's public URL, e.g. `https://mcp.heyo.work/mcp`. Claude
   * requires the metadata's `resource` to equal the URL the person entered,
   * path included, so it is built once and used for both.
   */
  readonly resource: string;
  /** Issuer URLs. Claude uses the first and never falls back to the rest. */
  readonly authorizationServers: readonly string[];
  readonly scopes: readonly string[];
  /** Where {@link protectedResourceMetadata} is served. */
  readonly metadataUrl: string;
  /** The first authorization server's RFC 7662 endpoint. */
  readonly introspectionUrl: string;
  /** Region id to that region's services. Empty: every sign-in uses the configured ones. */
  readonly regions: Readonly<Record<string, RegionServices>>;
}

/** Where one region's services are. */
export interface RegionServices {
  readonly applb?: string;
  readonly remote?: string;
}

/** The prefix of an access token Heyo's auth service issues for an MCP server. */
export const OAUTH_TOKEN_PREFIX = "heyo_mcp_at_";

/**
 * `HEYO_MCP_REGIONS`: a JSON object, region id to `{applb, remote}` URLs.
 * Malformed is fatal, for the reason a malformed issuer is.
 */
function regionsFrom(raw: string | undefined): Record<string, RegionServices> {
  if (!raw?.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("HEYO_MCP_REGIONS is not JSON; expected {\"<region>\": {\"applb\": \"https://…\", \"remote\": \"https://…\"}}");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("HEYO_MCP_REGIONS must be an object keyed by region id");
  }
  const out: Record<string, RegionServices> = {};
  for (const [id, value] of Object.entries(parsed as Record<string, unknown>)) {
    const v = (value ?? {}) as Record<string, unknown>;
    const url = (key: string): string | undefined =>
      typeof v[key] === "string" && v[key]
        ? httpsUrl(v[key] as string, `HEYO_MCP_REGIONS.${id}.${key}`).href.replace(/\/$/, "")
        : undefined;
    out[id] = { applb: url("applb"), remote: url("remote") };
    if (!out[id]!.applb) throw new Error(`HEYO_MCP_REGIONS.${id} names no applb URL`);
  }
  return out;
}

const WELL_KNOWN = "/.well-known/oauth-protected-resource";

function httpsUrl(raw: string, name: string): URL {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error(`${name} is not a URL: ${raw}`);
  }
  const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new Error(`${name} must be https (http only for localhost): ${raw}`);
  }
  if (url.hash || url.search) throw new Error(`${name} must not carry a query or fragment: ${raw}`);
  return url;
}

/**
 * The OAuth configuration, or undefined when it is off.
 *
 * Throws on a value that is set and unusable: a malformed issuer would
 * otherwise surface as a sign-in that fails inside the client with nothing on
 * this side saying why.
 */
export function oauthFrom(env: NodeJS.ProcessEnv, mcpPath: string): OAuthResource | undefined {
  const publicUrl = env.HEYO_MCP_PUBLIC_URL?.trim();
  const servers = (env.HEYO_MCP_AUTH_SERVER ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (!publicUrl || servers.length === 0) return undefined;

  const origin = httpsUrl(publicUrl, "HEYO_MCP_PUBLIC_URL");
  if (origin.pathname !== "/" && origin.pathname !== "") {
    throw new Error(`HEYO_MCP_PUBLIC_URL is the server's origin, without a path: ${publicUrl}`);
  }
  // An issuer is compared as a string by the client, so only a trailing
  // slash is normalised away; the path, if any, is the issuer's own.
  const authorizationServers = servers.map((s) =>
    httpsUrl(s, "HEYO_MCP_AUTH_SERVER").href.replace(/\/$/, ""),
  );
  return {
    resource: `${origin.origin}${mcpPath}`,
    authorizationServers,
    introspectionUrl: `${authorizationServers[0]}/oauth/mcp/introspect`,
    regions: regionsFrom(env.HEYO_MCP_REGIONS),
    scopes: (env.HEYO_MCP_SCOPES ?? "").split(/[\s,]+/).filter(Boolean),
    metadataUrl: `${origin.origin}${WELL_KNOWN}${mcpPath}`,
  };
}

/** Whether `pathname` is one of the two places the metadata is served. */
export function isMetadataPath(pathname: string, mcpPath: string): boolean {
  return pathname === WELL_KNOWN || pathname === `${WELL_KNOWN}${mcpPath}`;
}

/** The RFC 9728 document. */
export function protectedResourceMetadata(oauth: OAuthResource): Record<string, unknown> {
  return {
    resource: oauth.resource,
    authorization_servers: oauth.authorizationServers,
    bearer_methods_supported: ["header"],
    ...(oauth.scopes.length ? { scopes_supported: oauth.scopes } : {}),
    resource_name: "Heyo",
  };
}

/** The `WWW-Authenticate` value for a request with no credential. */
export function challenge(oauth: OAuthResource): string {
  const scope = oauth.scopes.length ? `, scope="${oauth.scopes.join(" ")}"` : "";
  return `Bearer resource_metadata="${oauth.metadataUrl}"${scope}`;
}

/** The `WWW-Authenticate` value for a token that is no longer good: refresh, or sign in again. */
export function invalidTokenChallenge(oauth: OAuthResource): string {
  return (
    `Bearer error="invalid_token", error_description="The access token is expired, revoked ` +
    `or was not issued for this server", resource_metadata="${oauth.metadataUrl}"`
  );
}

/** What the auth service says a live access token is for. */
export interface SignIn {
  /** The person, for the log line. */
  readonly who: string;
  readonly namespace: string;
  readonly region: string;
  /** The namespace token to call app-lb and the git remote with. */
  readonly upstreamToken: string;
}

/** The auth service could not be asked. Not the caller's fault, and not a 401. */
export class IntrospectionUnavailable extends Error {
  constructor(detail: string) {
    super(`Heyo's sign-in service could not be reached to check this token (${detail}). Try again shortly.`);
    this.name = "IntrospectionUnavailable";
  }
}

/** How long a verdict is reused at most. Bounds how long a revocation takes to land here. */
const MAX_CACHE_MS = 60_000;
/** Stop using an upstream token this long before it expires, so a call in flight does not outlive it. */
const EXPIRY_MARGIN_MS = 30_000;
const MAX_CACHE_ENTRIES = 5_000;

/**
 * Asks the auth service about access tokens, and remembers the answer briefly.
 *
 * One MCP session is many HTTP requests, and this server builds a fresh config
 * for each, so without a cache every tool call would cost a round trip to the
 * auth service first. A minute is the trade: it is the longest a revoked token
 * keeps working here, against one introspection per caller per minute. Only
 * live verdicts are kept; a refusal is cheap to ask again and must not outlast
 * the refresh that fixes it. Keyed by the token's hash so the cache holds no
 * credential a heap dump could use.
 */
export class Introspector {
  private readonly cache = new Map<string, { signIn: SignIn; until: number }>();

  constructor(
    private readonly oauth: OAuthResource,
    private readonly timeoutMs: number,
    private readonly now: () => number = Date.now,
  ) {}

  /** The sign-in a bearer token stands for, or `null` when it is not live. */
  async resolve(token: string): Promise<SignIn | null> {
    const key = createHash("sha256").update(token).digest("hex");
    const hit = this.cache.get(key);
    if (hit && hit.until > this.now()) return hit.signIn;
    this.cache.delete(key);

    let res: Response;
    try {
      res = await fetch(this.oauth.introspectionUrl, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ token, resource: this.oauth.resource }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (e) {
      throw new IntrospectionUnavailable(e instanceof Error ? e.message : String(e));
    }
    if (!res.ok) throw new IntrospectionUnavailable(`HTTP ${res.status}`);
    const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || body.active !== true) return null;

    const text = (k: string): string | undefined =>
      typeof body[k] === "string" && body[k] ? (body[k] as string) : undefined;
    const namespace = text("namespace");
    const upstreamToken = text("heyo_token");
    const region = text("region");
    // An "active" answer without these is a contract break, not a live token.
    if (!namespace || !upstreamToken || !region) {
      throw new IntrospectionUnavailable("its answer named no namespace, region or token");
    }
    const signIn: SignIn = {
      who: text("email") ?? text("sub") ?? "signed-in user",
      namespace,
      region,
      upstreamToken,
    };
    const lifetimeMs = Number(body.heyo_token_expires_in ?? 0) * 1000 - EXPIRY_MARGIN_MS;
    const ttl = Math.min(MAX_CACHE_MS, lifetimeMs);
    if (ttl > 0) {
      if (this.cache.size >= MAX_CACHE_ENTRIES) this.cache.clear();
      this.cache.set(key, { signIn, until: this.now() + ttl });
    }
    return signIn;
  }
}

/** A sign-in names a region this server has no address for. An operator's fault. */
export class UnknownRegion extends Error {
  constructor(region: string, known: string[]) {
    super(
      `This sign-in is for region "${region}", which this server is not configured to reach ` +
        `(HEYO_MCP_REGIONS lists ${known.join(", ") || "none"}). Reconnect and choose another region.`,
    );
    this.name = "UnknownRegion";
  }
}

/**
 * The config to serve a signed-in caller's request with: their region's app-lb
 * and git remote, their namespace, and the namespace token as the credential.
 *
 * app-obs and ci are dropped. Whatever this process is configured with for
 * them is an operator's credential, not the caller's. A namespace reads its
 * telemetry through app-lb's obs plugin, with the credential set here.
 */
export function configForSignIn(config: Config, oauth: OAuthResource, signIn: SignIn): Config {
  const known = Object.keys(oauth.regions);
  const region = oauth.regions[signIn.region];
  if (known.length > 0 && !region) throw new UnknownRegion(signIn.region, known);
  const auth = `Bearer ${signIn.upstreamToken}`;
  const applbUrl = region?.applb ?? config.applb?.baseUrl;
  const remoteUrl = region?.remote ?? config.remote?.baseUrl;
  return {
    ...config,
    applb: applbUrl ? { baseUrl: applbUrl, auth, namespace: signIn.namespace } : undefined,
    remote: remoteUrl ? { baseUrl: remoteUrl, auth } : undefined,
    remoteNamespace: signIn.namespace,
    // Never this process's own app-obs or ci credential: it is not the
    // caller's, and nothing checks the caller's namespace against it.
    obs: undefined,
    ci: undefined,
    connector: true,
  };
}
