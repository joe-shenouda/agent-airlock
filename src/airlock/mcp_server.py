"""Zero-dependency read-only JSON-RPC 2.0 stdio MCP server for agent-airlock.

Exposes policy inspection tools only. It never runs a shell command, never creates
snapshots, never writes audit events, and never modifies the workspace.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, TextIO

from airlock import __version__
from airlock.audit import verify_chain
from airlock.config import AirlockConfig, load_config
from airlock.policy import (
    evaluate_file_operation,
    evaluate_mcp_tool_call,
    evaluate_shell_command,
)
from airlock.rules import RULE_CATALOG
from airlock.snapshot import SnapshotError, list_snapshots

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "agent-airlock"
MAX_SNAPSHOT_LIMIT = 100


def _read_only_annotations(title: str) -> dict[str, Any]:
    """Return MCP annotations for strictly read-only, offline, deterministic tools."""
    return {
        "title": title,
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }


TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "airlock_check_command",
        "description": (
            "Evaluate a shell command against the agent-airlock firewall rules "
            "(AL001-AL015) without executing it. Returns allow/block, action and findings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command text to evaluate against the policy",
                }
            },
            "required": ["command"],
            "additionalProperties": False,
        },
        "annotations": _read_only_annotations("Check a shell command against the firewall"),
    },
    {
        "name": "airlock_check_path",
        "description": (
            "Evaluate a file operation (Read, Write, Edit, MultiEdit, Delete, Patch) "
            "against the agent-airlock protected-path and workspace-boundary rules "
            "without touching the file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "File path to evaluate, relative to the workspace root or absolute",
                },
                "operation": {
                    "type": "string",
                    "description": "File operation name (default: Read)",
                    "default": "Read",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": _read_only_annotations("Check a file operation against the firewall"),
    },
    {
        "name": "airlock_inspect_mcp_call",
        "description": (
            "Evaluate a proposed MCP tools/call tool name and arguments against the "
            "agent-airlock firewall rules without invoking any MCP server."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {
                    "type": "string",
                    "description": "MCP tool name that would be called",
                },
                "arguments": {
                    "type": "object",
                    "description": "MCP tool arguments object to inspect (default: {})",
                    "default": {},
                },
            },
            "required": ["tool_name"],
            "additionalProperties": False,
        },
        "annotations": _read_only_annotations("Inspect a proposed MCP tool call"),
    },
    {
        "name": "airlock_list_rules",
        "description": "List all 15 deterministic agent-airlock firewall rules (AL001-AL015) with severity, category, title and remediation.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": _read_only_annotations("List firewall rules"),
    },
    {
        "name": "airlock_list_snapshots",
        "description": (
            "List local hidden-Git shadow snapshots under refs/airlock/snapshots/* "
            "newest-first. Read-only; reports available=false outside a Git repository."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum snapshots to return (1-100, default 10)",
                    "minimum": 1,
                    "maximum": MAX_SNAPSHOT_LIMIT,
                    "default": 10,
                }
            },
            "additionalProperties": False,
        },
        "annotations": _read_only_annotations("List shadow snapshots"),
    },
    {
        "name": "airlock_verify_audit",
        "description": (
            "Verify the local SHA-256 hash chain and head anchor of "
            ".airlock/audit.jsonl without modifying it. Reports ok, entries_checked and error."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": _read_only_annotations("Verify the local audit ledger"),
    },
]


def _text_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    result: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload if isinstance(payload, dict) else {"value": payload},
    }
    if is_error:
        result["isError"] = True
    return result


def _require_string(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"'{key}' must be a non-empty string")
    return value


def _limit_arg(args: dict[str, Any]) -> int:
    raw = args.get("limit", 10)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise ValueError("'limit' must be a positive integer")
    return min(raw, MAX_SNAPSHOT_LIMIT)


def _dispatch_tool(config: AirlockConfig, name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "airlock_check_command":
        command = _require_string(args, "command")
        return _text_result(evaluate_shell_command(command, config).to_dict())

    if name == "airlock_check_path":
        path = _require_string(args, "path")
        operation = args.get("operation", "Read")
        if not isinstance(operation, str) or not operation.strip():
            raise ValueError("'operation' must be a non-empty string")
        return _text_result(evaluate_file_operation(path, operation, config).to_dict())

    if name == "airlock_inspect_mcp_call":
        tool_name = _require_string(args, "tool_name")
        raw_arguments = args.get("arguments", {})
        if raw_arguments is None:
            raw_arguments = {}
        if not isinstance(raw_arguments, dict):
            raise ValueError("'arguments' must be an object")
        return _text_result(evaluate_mcp_tool_call(tool_name, raw_arguments, config).to_dict())

    if name == "airlock_list_rules":
        rules = [
            {
                "rule_id": spec.rule_id,
                "severity": spec.severity,
                "category": spec.category,
                "title": spec.title,
                "remediation": spec.remediation,
            }
            for spec in RULE_CATALOG.values()
        ]
        return _text_result({"count": len(rules), "rules": rules})

    if name == "airlock_list_snapshots":
        limit = _limit_arg(args)
        try:
            snapshots = list_snapshots(config.workspace_root)
        except SnapshotError as exc:
            return _text_result(
                {
                    "available": False,
                    "count": 0,
                    "total": 0,
                    "limit": limit,
                    "snapshots": [],
                    "reason": str(exc),
                }
            )
        selected = [asdict(snap) for snap in snapshots[:limit]]
        return _text_result(
            {
                "available": True,
                "count": len(selected),
                "total": len(snapshots),
                "limit": limit,
                "snapshots": selected,
            }
        )

    if name == "airlock_verify_audit":
        log_file = config.workspace_root / config.audit.log_path
        verification = verify_chain(log_file)
        return _text_result(
            {
                "ok": verification.ok,
                "entries_checked": verification.entries_checked,
                "error": verification.error,
                "log_path": config.audit.log_path,
            }
        )

    raise ValueError(f"Unknown tool: {name}")


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_rpc_message(config: AirlockConfig, msg: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one JSON-RPC message. Notifications (no id) return None."""
    req_id = msg.get("id")
    if req_id is None:
        return None

    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": (
                    "Read-only local policy inspection for agent-airlock. "
                    "Use airlock_check_command, airlock_check_path, or airlock_inspect_mcp_call "
                    "to preview firewall decisions without executing anything. "
                    "Use airlock_list_rules, airlock_list_snapshots, and airlock_verify_audit "
                    "to inspect the rule catalog, local shadow snapshots, and audit ledger."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

    if method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str) or not name.strip():
            return _error_response(req_id, -32602, "'name' must be a non-empty string")
        raw_args = params.get("arguments", {})
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, dict):
            return _error_response(req_id, -32602, "'arguments' must be an object")
        try:
            result = _dispatch_tool(config, name.strip(), raw_args)
        except Exception as exc:
            return _error_response(req_id, -32602, str(exc))
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    return _error_response(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    config: AirlockConfig,
    *,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
) -> int:
    """Serve newline-delimited JSON-RPC 2.0 frames on stdio. stdout is protocol-only."""
    for raw_line in stdin:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            stderr.write("[agent-airlock-mcp] Ignored malformed JSON-RPC frame\n")
            stderr.flush()
            continue
        if not isinstance(msg, dict):
            stderr.write("[agent-airlock-mcp] Ignored non-object JSON-RPC frame\n")
            stderr.flush()
            continue
        response = handle_rpc_message(config, msg)
        if response is not None:
            stdout.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
            stdout.flush()
    return 0


def run_mcp_server(workspace_root: Path | None = None) -> int:
    config = load_config(workspace_root)
    return serve_stdio(config)
