---
name: agent-airlock
description: Local-first firewall, secret exfiltration guard, stdio MCP proxy, and hidden-Git shadow time-machine for AI coding agents. Use to audit shell commands or file paths against AL001-AL015 before execution, wrap stdio MCP servers, manage instant shadow snapshots, or verify the SHA-256 audit ledger.
---

# agent-airlock

Local-first runtime guardrail and instant undo layer for Claude Code, OpenAI Codex CLI, Gemini CLI, and Cursor. Zero runtime dependencies, zero network calls.

## Quick Commands

- **Initialize hooks & policy:** `airlock init` (or `airlock init --agent claude --agent codex --agent gemini --agent cursor`)
- **Dry-run a shell command:** `airlock check "cat .env" --format json`
- **Dry-run a file operation:** `airlock check --path .env --operation Read --format json`
- **Capture / list / restore hidden Git shadow snapshots:**
  - `airlock snap --label pre-refactor`
  - `airlock snapshots`
  - `airlock diff`
  - `airlock undo`
- **Wrap a local stdio MCP server:** `airlock wrap -- <mcp-server-command> [args...]`
- **Preview MCP proxy decisions offline:** `airlock wrap --dry-run --json < frames.jsonl`
- **Inspect rules & audit integrity:** `airlock rules --format json`, `airlock verify-log`, `airlock doctor --json`

## Read-Only MCP Inspection Server

Start `airlock mcp` to expose six read-only inspection tools (`airlock_check_command`, `airlock_check_path`, `airlock_inspect_mcp_call`, `airlock_list_rules`, `airlock_list_snapshots`, `airlock_verify_audit`).
