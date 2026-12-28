/**
 * A namespace's Postgres databases, through app-lb's `postgres` plugin.
 *
 * Each database is a dedicated one on the region's pg-fc pool with its own
 * role. app-lb returns the password exactly once, on create, and also writes
 * the credentials to the namespace secret `pg-<name>` (`url`, `host`, `port`,
 * `database`, `user`, `password`).
 *
 * **The secret is the way a deployment gets the credential; the tool result is
 * not.** A tool result is a transcript: it is kept by the host, shown in an
 * approval dialog, and often summarised into later context. So `pg_create_database`
 * leaves the password out unless `reveal` asks for it, and points at the
 * `env_from` block that reads the secret instead. The one combination that
 * would lose the credential for good, `secret: false` without `reveal`, is
 * refused before anything is created.
 *
 * The plugin is opt-in per namespace. An uninstalled plugin answers `409` with
 * `plugin_not_installed`; `install_plugin: true` on create installs it first,
 * which needs the same admin tier that creating a database does.
 */

import { z } from "zod";
import { bool } from "./schema.js";
import { DESTRUCTIVE_PREFIX } from "./schema.js";
import type { Clients } from "../clients/index.js";
import { ServiceError } from "../http.js";
import { json, report } from "../format.js";
import type { Tool } from "./diagnose.js";

export const POSTGRES_PLUGIN = "postgres";

const seg = encodeURIComponent;

/** The plugin's API for one namespace, on app-lb's admin API. */
export function postgresPath(ns: string, rest: string): string {
  return `/namespaces/${seg(ns)}/plugins/${POSTGRES_PLUGIN}/api/${rest}`;
}

/** What app-lb's `409` means, said as the next step rather than as a code. */
function explain(e: unknown, ns: string): never {
  if (e instanceof ServiceError && e.status === 409) {
    if (e.body.includes("plugin_not_installed")) {
      throw new ServiceError(
        e.service,
        e.status,
        e.path,
        e.body,
        `Namespace ${ns} has not installed the postgres plugin. Call pg_create_database ` +
          "with install_plugin: true (needs the admin tier over the whole namespace).",
      );
    }
    if (e.body.includes("plugin_disabled")) {
      throw new ServiceError(
        e.service,
        e.status,
        e.path,
        e.body,
        "This app-lb's operator has not enabled the postgres plugin, so there are no " +
          "databases to create in this region. It is not something a namespace can turn on.",
      );
    }
  }
  throw e;
}

/** The fields of a create reply that are, or embed, the credential. */
const CREDENTIAL_FIELDS = ["password", "url"] as const;

export function postgresTools(clients: Clients): Tool[] {
  async function namespaceOf(given: unknown): Promise<string> {
    if (typeof given === "string" && given.trim()) return given.trim();
    const ns = await clients.callerNamespace();
    if (ns) return ns;
    throw new Error(
      "Databases are per namespace and this credential names none — pass `namespace`. " +
        "heyo_whoami shows which namespaces the credential reaches.",
    );
  }

  const namespace = z.string().optional().describe("defaults to your credential's namespace");

  return [
    {
      name: "pg_list_databases",
      description:
        "Your namespace's Postgres databases: each one's name, physical database and " +
        "role, the secret holding its credentials (pg-<name>), whether it is live, and " +
        "the pooler host, port and sslmode they are all reached at. Never returns a password.",
      schema: { namespace },
      handler: async (a) => {
        const ns = await namespaceOf(a.namespace);
        try {
          return json(await clients.applb({ path: postgresPath(ns, "databases") }));
        } catch (e) {
          explain(e, ns);
        }
      },
    },

    {
      name: "pg_create_database",
      description:
        "Create a Postgres database with its own role and password. The credentials are " +
        "written to the namespace secret pg-<name> (keys url, host, port, database, user, " +
        "password), which a deployment reads with " +
        '`"env_from": [{"secret": "pg-<name>", "key": "url", "as": "DATABASE_URL"}]` — so ' +
        "the password is not returned unless `reveal` is true. It can never be read back " +
        "later. Usable at once; a namespace has a limit (pg_list_databases shows it).",
      schema: {
        name: z
          .string()
          .regex(/^[a-z][a-z0-9_]{0,30}$/, "1-31 lowercase letters, digits or _, starting with a letter")
          .describe("e.g. app; the physical database is ns_<namespace>_<name>"),
        namespace,
        secret: bool().optional().describe("write credentials to secret pg-<name>; default true"),
        reveal: bool()
          .optional()
          .describe("include the password and connection URL in this result; default false"),
        install_plugin: bool()
          .optional()
          .describe("install the postgres plugin in the namespace first if it is not; default false"),
      },
      handler: async (a) => {
        const ns = await namespaceOf(a.namespace);
        const secret = a.secret !== false;
        const reveal = a.reveal === true;
        if (!secret && !reveal) {
          throw new Error(
            "secret: false without reveal: true would create a database whose password " +
              "is stored nowhere and returned to nobody. Keep the secret (the default), or " +
              "pass reveal: true and store the password yourself.",
          );
        }
        if (a.install_plugin === true) {
          await clients.applb({
            method: "PUT",
            path: `/namespaces/${seg(ns)}/plugins/${POSTGRES_PLUGIN}`,
            body: {},
          });
        }
        let created: Record<string, unknown>;
        try {
          created = ((await clients.applb({
            method: "POST",
            path: postgresPath(ns, "databases"),
            body: { name: a.name, secret },
          })) ?? {}) as Record<string, unknown>;
        } catch (e) {
          explain(e, ns);
        }
        const shown = { ...created };
        if (!reveal) for (const k of CREDENTIAL_FIELDS) delete shown[k];
        const stored = typeof created.secret === "string" ? created.secret : undefined;
        // Asked for and not written: the reply is then the only copy there
        // will ever be, so it is shown whatever `reveal` said.
        const lost = secret && !stored;
        return report(`${ns}: database ${String(created.name ?? a.name)} created`, [
          { title: "Database", body: lost ? created : shown },
          ...(lost
            ? [
                {
                  title: "The secret was not written",
                  body:
                    `app-lb could not store the credentials (${String(created.secret_error ?? "no reason given")}), ` +
                    "so the password above is the only copy. Store it now.",
                },
              ]
            : []),
          ...(stored
            ? [
                {
                  title: "Use it from a deployment",
                  body: {
                    env_from: [{ secret: stored, key: "url", as: "DATABASE_URL" }],
                  },
                },
              ]
            : []),
        ]);
      },
    },

    {
      name: "pg_delete_database",
      description:
        DESTRUCTIVE_PREFIX +
        "Revokes a database's credential and removes it from the namespace: everything " +
        "connecting with it stops working at once. The data stays on the pool until an " +
        "operator purges it, and the secret pg-<name> is left in place for you to delete.",
      schema: {
        name: z.string().describe("the name it was created with, e.g. app"),
        namespace,
      },
      handler: async (a) => {
        const ns = await namespaceOf(a.namespace);
        try {
          return json(
            await clients.applb({
              method: "DELETE",
              path: postgresPath(ns, `databases/${seg(String(a.name))}`),
            }),
          );
        } catch (e) {
          explain(e, ns);
        }
      },
    },
  ];
}
