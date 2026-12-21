# Security Policy & Threat Model

## Design Guarantees
1. 100% Local Execution: agent-airlock makes zero outbound network calls, emits zero telemetry, and requires zero cloud API keys. CI enforces a zero-network import gate across src/airlock/.
2. Fail-Closed Hook Enforcement: When firewall.fail_closed = true (default), malformed PreToolUse payloads block with exit code 2 rather than failing open.
3. Anti-Tampering Self-Defense (AL006): Agents are blocked from editing .claude/settings*.json, .codex/hooks.json, .codex/config.toml, and .airlock.toml.
4. Tamper-Evident Audit Ledger: Every firewall decision and secret redaction, plus hook-triggered shadow snapshots, is recorded in .airlock/audit.jsonl with a SHA-256 hash chain and a companion .airlock/audit.jsonl.head anchor (entry count + latest hash) verifiable via airlock verify-log. Edits, reordering, mid-chain deletions, and tail truncation of the log are detected.

## Scope & Honest Limitations
- agent-airlock operates at the user-space hook and stdio MCP proxy layer. It does not replace OS kernel sandboxes for executing untrusted compiled binaries outside hooked tool interfaces.
- The audit chain and head anchor are unkeyed hashes. A local process with write access to both files can recompute the chain or delete both files, so the ledger is tamper-evident against partial or casual tampering, not tamper-proof against a fully privileged attacker.

## Deployment Model & Trust Posture
- Local CLI and stdio MCP process only: there is no network listener, hosted endpoint, account system, or remote API, so authentication and server-side rate limiting do not apply.
- Two subprocess use sites: `airlock wrap` launches the local stdio MCP server configured by the operator, and the snapshot engine invokes the local `git` CLI for shadow refs. No other child processes are started.
- Read-only MCP server mode (`airlock mcp`) evaluates proposed commands, paths, and MCP calls against the local policy and lists rules, snapshots, and audit status without executing commands, creating snapshots, or writing audit events.
- Privacy: agent-airlock emits no telemetry and collects no personal data. See [PRIVACY.md](PRIVACY.md) for the data stored locally and how to delete it.
