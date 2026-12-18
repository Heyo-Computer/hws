---
name: postgres
description: Create, list, connect to or delete Postgres databases on Heyo, and wire a database into a Heyo deployment. Use when the user needs a database for an app deployed on Heyo or asks about their Heyo Postgres databases.
---

# Postgres on Heyo

Each database is a dedicated Postgres database with its own role, reached
through the region's connection pooler. Use the `heyo` connector's `pg_*` tools.

## Create one

`pg_create_database {name}`. Names are 1-31 lowercase letters, digits or `_`,
starting with a letter.

If it answers that the postgres plugin is not installed, call it again with
`install_plugin: true`. If it answers that the plugin is disabled, the region
does not offer Postgres; tell the user rather than retrying.

The credentials are written to the namespace secret `pg-<name>` with the keys
`url`, `host`, `port`, `database`, `user` and `password`. The password is
returned only if you pass `reveal: true`, and can never be read back later.
**Leave `reveal` off unless the user needs to connect from outside Heyo**, so
the password stays out of the conversation.

## Give it to a deployment

Add this to the deployment's `vm` block and redeploy:

```json
"env_from": [{ "secret": "pg-<name>", "key": "url", "as": "DATABASE_URL" }]
```

The app reads `DATABASE_URL`. Connections go through the region's pooler; the
URL already carries the pooler's host, port and `sslmode`.

## List and delete

- `pg_list_databases` shows each database, its secret, whether it is live, the
  pooler host and port, and the namespace's limit.
- `pg_delete_database {name}` revokes the credential at once: everything using
  it stops working. The data is kept until an operator purges it, and the
  secret is left for you to remove. Confirm with the user, by name, first.

## Migrations and ad hoc SQL

There is no SQL tool. Run migrations from the app's own start command, or from
a sandbox that has the database URL in its environment.
