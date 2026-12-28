---
name: deploy
description: Deploy an app or a static site to Heyo and get it a public HTTPS URL, or update, debug or remove one that is already deployed. Use when the user asks to deploy, host, publish, ship or put something online on Heyo, or asks why a Heyo deployment is not serving.
---

# Deploying to Heyo

Use the `heyo` connector's tools. If they are missing or answer 401, the
connector is not signed in: ask the user to connect Heyo (`/mcp` in Claude Code,
or the plugin's Connectors section elsewhere) and stop until they have.

Start with `heyo_whoami` to learn the namespace you are working in. Everything
you create lives in it, and artifact tags must start with `<namespace>/`.

For anything not covered here, call `heyo_guide` with the goal or the error
text. It returns a step-by-step plan and is cheaper than guessing.

## Pick the shape

| What you have | Deploy as | Tools |
| --- | --- | --- |
| Built HTML/CSS/JS (a `dist/` or `build/` directory) | `site` | `repo_create`, `repo_write_files`, `repo_deploy` with `kind: "site"` |
| A server with a Dockerfile | `vm` | `repo_create`, `repo_write_files`, `repo_deploy` with `kind: "vm"`, `port`, `start_command` |
| A spec you already wrote | either | `applb_deploy` |

A site serves files and runs nothing. Build locally first and commit the built
output; the source alone will deploy as an empty page.

## A server (`kind: "vm"`)

1. `repo_create {name}`. It returns a write token and the exact `git push`
   command. Pushing with git is fine; `repo_write_files` commits without git.
2. Make sure the repo has a `Dockerfile` that produces the runnable app.
3. `repo_deploy {repo, host, kind: "vm", port, start_command}`.
4. Follow the job it returns with `applb_job` until it finishes. Builds take
   minutes. A job that is still running has not failed.

Two rules cause most failed first deploys:

- **`start_command` must put the app in the background and return**, for
  example `setsid nohup /usr/local/bin/app </dev/null >/var/log/app.log 2>&1 &`.
  A foreground command never returns, and the VM never becomes ready.
- **The app must listen on `0.0.0.0:<port>`**, not `127.0.0.1`.

Never set `site.root` or an `update` block in a spec. Never put a secret value
in a spec or an `env_vars` entry: store it as a namespace secret and read it
with `env_from`.

## The hostname

An exact `host` gets a certificate automatically within seconds. Ask the user
which hostname to use if they have not said; do not invent one. A `host_suffix`
route needs a wildcard certificate the fleet may not have.

## Updating

Commit the change (`repo_write_files` or `git push`), then `repo_deploy` again
with the same arguments. For a deployment that runs a published artifact, use
`art_publish` and then `applb_pull`.

## When it does not serve

1. `diagnose_deployment {id}`: the record, the VM pool, recent errors.
2. `deployment_logs {id, level: "error"}`.
3. Ready count stuck at 0 with boot timeouts: `diagnose_vm_boot {id}`. The
   cause is almost always one of the two rules above.

Report what the tools said. Do not delete and recreate a deployment to clear an
error you have not read.

## Removing

`applb_delete_deployment` removes a deployment and its VMs. Confirm with the
user first, naming the deployment and its hostname.
