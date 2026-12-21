# Privacy Policy

Last updated: 21 December 2026

**agent-airlock** (the `airlock` CLI, the Python package `agent-airlock-cli`, and the `airlock mcp` / `airlock wrap` MCP modes) is a local-first developer tool published by Joseph Shenouda at https://github.com/joe-shenouda/agent-airlock. It runs on your machine and does not collect, transmit, or sell personal data.

## What agent-airlock does not do

- No telemetry, analytics, crash reporting, or usage tracking.
- No outbound network connections, remote API calls, or cloud storage.
- No user accounts, sign-in, authentication tokens, or third-party service integrations.
- It does not upload workspace files, prompts, command text, audit logs, or snapshots anywhere.
- The source tree is checked in CI by a zero-network gate over `src/airlock/`.

## Data stored on your machine

agent-airlock only writes local files that you control:

| Path | Purpose |
| :--- | :--- |
| `.airlock.toml` | Project firewall, snapshot, MCP, and audit settings (created by `airlock init` when missing). |
| `.airlock/audit.jsonl` and `.airlock/audit.jsonl.head` | Local SHA-256 hash-chained audit ledger and its head anchor (decisions, redactions, hook-triggered snapshots). |
| `refs/airlock/snapshots/*` | Hidden Git refs holding shadow snapshots of the workspace (tracked and untracked files; `.airlock/` excluded; untracked files above `max_untracked_file_mb` skipped). |
| `.claude/settings.json`, `.codex/hooks.json` | Hook entries added by `airlock init` (removed by `airlock uninstall`). |
| `.gitignore` | `.airlock/` is added when a `.gitignore` already exists. |

These files never leave your machine through agent-airlock.

## MCP modes

- **`airlock mcp --root .`** runs a read-only stdio MCP server. It evaluates proposed shell commands, file operations, and MCP tool calls against the local policy, lists rules and local snapshots, and verifies the local audit ledger. It does not execute commands, modify files, create snapshots, or write audit events.
- **`airlock wrap -- <server-cmd>`** launches the local stdio MCP server you specify as a child process, evaluates its `tools/call` and `resources/read` traffic against your policy, and redacts high-confidence secrets from responses before they are returned to the client. The child server's own privacy practices are outside agent-airlock's control.

Both modes speak JSON-RPC 2.0 over stdin/stdout. agent-airlock does not open a network listener, so there is no hosted endpoint, account, API key, authentication layer, or server-side rate limit.

## CLI commands

`airlock check`, `rules`, `snapshots`, `diff`, `log`, `verify-log`, and `doctor` read local configuration, Git refs, and audit files to answer your request. `airlock snap` and `undo` write local Git shadow refs; `init` and `uninstall` update local hook files.

## Data retention and deletion

You control all local data:

- Delete `.airlock/` to remove local audit logs and their anchor.
- Run `airlock prune --keep 0`, or delete individual refs with `git update-ref -d <ref>`, to remove shadow snapshots.
- Run `airlock uninstall` to remove Airlock hook entries from `.claude/settings.json` and `.codex/hooks.json`.
- Delete `.airlock.toml` to remove the project policy.

There is no server-side copy to request or delete.

## Contact

Questions about this policy: Joseph Shenouda, info@shenouda.nl, or open an issue at https://github.com/joe-shenouda/agent-airlock/issues.
