# Heyo plugin for Claude

Deploy to [Heyo](https://heyo.computer) from your agent. The plugin bundles the
Heyo connector (a remote MCP server) and three skills that teach Claude the
platform's workflows:

| Skill | For |
| --- | --- |
| `/heyo:deploy` | Deploying, updating and debugging apps and static sites |
| `/heyo:sandbox` | Running code in an isolated microVM with a persistent `/workspace` |
| `/heyo:postgres` | Creating Postgres databases and wiring them into a deployment |

The connector's tools cover sandboxes, deployments, Postgres databases, git
repos, artifacts, logs and metrics. [docs/mcp.md](../../docs/mcp.md) lists them.

## Install

In Claude Code:

```
/plugin marketplace add Heyo-Computer/heyo-public
/plugin install heyo@heyo
```

In Claude (web or desktop): **Customize > Plugins > Add > Add marketplace**,
and enter `Heyo-Computer/heyo-public`.

## Connect

Sign in from `/mcp` in Claude Code, or from the plugin's Connectors section in
Claude. You choose the namespace and region the connector acts in when you
sign in; reconnect to change either. New to Heyo? The sign-in page links to
account creation.

To use an app-lb token instead of signing in, add the server yourself as
[docs/mcp.md](../../docs/mcp.md#install) describes. `HEYO_MCP_URL` overrides the
server the plugin connects to.

## License

See [LICENSE](../../LICENSE).
