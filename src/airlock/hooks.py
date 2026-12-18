"""Claude Code & OpenAI Codex CLI hook handler (PreToolUse, Stop)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from airlock.audit import append_event
from airlock.config import AirlockConfig, load_config
from airlock.policy import (
    PolicyDecision,
    evaluate_file_operation,
    evaluate_mcp_tool_call,
    evaluate_shell_command,
)
from airlock.snapshot import SnapshotError, create_snapshot

MUTATING_TOOLS = {
    "bash",
    "shell",
    "sh",
    "write",
    "edit",
    "multiedit",
    "notebookedit",
    "patch",
    "apply_patch",
    "delete",
}

FILE_TOOLS = {
    "read",
    "write",
    "edit",
    "multiedit",
    "notebookedit",
    "glob",
    "grep",
    "delete",
}

def _extract_path(tool_input: dict[str, Any]) -> str | None:
    for key in ("file_path", "path", "notebook_path", "target_file", "filename"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None

def _extract_command(tool_input: dict[str, Any]) -> str | None:
    for key in ("command", "cmd", "script"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None

def evaluate_hook_payload(
    payload: dict[str, Any],
    config: AirlockConfig,
) -> PolicyDecision:
    """Dispatch a PreToolUse JSON payload to the right deterministic evaluator."""
    tool_name = str(payload.get("tool_name", "")).strip()
    tool_lower = tool_name.lower()
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}

    if tool_lower in ("bash", "shell", "sh", "execute_command", "run_command"):
        cmd = _extract_command(tool_input) or ""
        return evaluate_shell_command(cmd, config)

    if tool_lower in FILE_TOOLS:
        path = _extract_path(tool_input)
        if path:
            return evaluate_file_operation(path, tool_name, config)
        return PolicyDecision(allowed=True, action="allow", findings=(), subject=tool_name)

    return evaluate_mcp_tool_call(tool_name or "unknown", tool_input, config)

def format_block_reason(decision: PolicyDecision) -> str:
    lines = ["[AIRLOCK BLOCKED] Security policy prevented this tool call:"]
    for f in decision.findings:
        lines.append(f"  - [{f.severity}] {f.rule_id} ({f.category}): {f.message}")
        lines.append(f"    Remediation: {f.remediation}")
    return "\n".join(lines)

def handle_pre_tool_use(
    *,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
    workspace_root: Path | None = None,
    json_output: bool = False,
    enable_snapshot: bool = True,
) -> int:
    """Process a PreToolUse hook event (exit 0 = allow, exit 2 = deterministic block)."""
    raw_text = stdin.read().strip()
    if not raw_text:
        return 0

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        cfg = load_config(workspace_root)
        if cfg.firewall.fail_closed:
            stderr.write(f"[AIRLOCK BLOCKED] Malformed PreToolUse JSON payload: {exc}\n")
            return 2
        return 0

    cwd_str = payload.get("cwd")
    resolved_root = workspace_root or (Path(cwd_str) if isinstance(cwd_str, str) and cwd_str else Path.cwd())
    config = load_config(resolved_root)
    log_file = config.workspace_root / config.audit.log_path

    decision = evaluate_hook_payload(payload, config)
    tool_name = str(payload.get("tool_name", "unknown"))

    if config.audit.enabled:
        append_event(
            log_file,
            source="hook:PreToolUse",
            event_type=tool_name,
            action=decision.action,
            subject=decision.subject,
            details={"findings": [f.to_dict() for f in decision.findings]},
        )

    if not decision.allowed:
        reason = format_block_reason(decision)
        if json_output:
            response = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                },
                "decision": "block",
                "reason": reason,
            }
            stdout.write(json.dumps(response) + "\n")
            return 0
        stderr.write(reason + "\n")
        return 2

    if (
        enable_snapshot
        and config.snapshots.enabled
        and (tool_name.lower() in MUTATING_TOOLS or tool_name.lower().startswith("mcp__"))
    ):
        try:
            snap = create_snapshot(
                config.workspace_root,
                label=f"pre:{tool_name}",
                deduplicate=config.snapshots.deduplicate,
                max_snapshots=config.snapshots.max_snapshots,
                max_untracked_file_mb=config.snapshots.max_untracked_file_mb,
            )
            if snap and config.audit.enabled:
                append_event(
                    log_file,
                    source="snapshot",
                    event_type="pre_tool_snapshot",
                    action="captured",
                    subject=snap.snap_id,
                    details={"tool": tool_name, "tree_oid": snap.tree_oid},
                )
        except SnapshotError:
            pass

    return 0

def handle_stop_hook(
    *,
    stdin: TextIO = sys.stdin,
    workspace_root: Path | None = None,
) -> int:
    """Record turn completion in audit log; guard against Stop-hook infinite loops."""
    raw_text = stdin.read().strip()
    if not raw_text:
        return 0
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError:
        return 0

    if payload.get("stop_hook_active") is True:
        return 0

    cwd_str = payload.get("cwd")
    resolved_root = workspace_root or (Path(cwd_str) if isinstance(cwd_str, str) and cwd_str else Path.cwd())
    config = load_config(resolved_root)
    if config.audit.enabled:
        log_file = config.workspace_root / config.audit.log_path
        append_event(
            log_file,
            source="hook:Stop",
            event_type="turn_complete",
            action="recorded",
            subject=str(payload.get("session_id", "session")),
            details={},
        )
    return 0
