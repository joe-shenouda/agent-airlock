# Security Policy & Threat Model

## Design Guarantees
1. 100% Local Execution: agent-airlock makes zero outbound network calls, emits zero telemetry, and requires zero cloud API keys. CI enforces a zero-network import gate across src/airlock/.
2. Fail-Closed Hook Enforcement: When firewall.fail_closed = true (default), malformed PreToolUse payloads block with exit code 2 rather than failing open.
3. Anti-Tampering Self-Defense (AL006): Agents are blocked from editing .claude/settings*.json, .codex/hooks.json, .codex/config.toml, and .airlock.toml.
4. Tamper-Evident Audit Ledger: Every firewall decision and secret redaction, plus hook-triggered shadow snapshots, is recorded in .airlock/audit.jsonl with a SHA-256 hash chain and a companion .airlock/audit.jsonl.head anchor (entry count + latest hash) verifiable via airlock verify-log. Edits, reordering, mid-chain deletions, and tail truncation of the log are detected.

## Scope & Honest Limitations
- agent-airlock operates at the user-space hook and stdio MCP proxy layer. It does not replace OS kernel sandboxes for executing untrusted compiled binaries outside hooked tool interfaces.
- The audit chain and head anchor are unkeyed hashes. A local process with write access to both files can recompute the chain or delete both files, so the ledger is tamper-evident against partial or casual tampering, not tamper-proof against a fully privileged attacker.
