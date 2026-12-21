# Proposal-Only MCP Client Configuration

These examples connect `Claude Code` and `Codex CLI` to `boled` over its TLS `/v2/*` API using the restricted Agent token (`BOLE_TOKEN`).

## Trust Boundary

`bole mcp` exposes 10 read/propose tools. The `AgentToken` cannot invoke `collapse`, `dispatch`, or ring enrollment, and MCP clients never receive host credentials or `Ring` private keys.

Approvals always occur on an independent Edge Ring via `bole-ring`, `aion-sandbox ring`, or `aion-guard ring`. The MCP client can observe state, evolve branches, race branches, compose patches, hand off tasks, discard branches, verify branches, and stage or observe Gate drafts, but it cannot seal a diff or advance `Base`.

## Files

- `claude-code.mcp.json` — `Claude Code` MCP server entry using `BOLE_TOKEN` with an explicit placeholder token.
- `codex-config.toml` — `Codex CLI` `[mcp_servers.bole]` entry forwarding `BOLE_TOKEN` from the shell environment.

Replace `/path/to/bin/bole`, the certificate path, and the token placeholder before use.
