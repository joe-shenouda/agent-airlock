"""Zero-dependency local stdio MCP Firewall Proxy (JSON-RPC 2.0)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Iterable, Iterator, TextIO

from airlock.audit import append_event
from airlock.config import AirlockConfig, load_config
from airlock.policy import PolicyDecision, evaluate_file_operation, evaluate_mcp_tool_call
from airlock.rules import redact_secrets
from airlock.snapshot import SnapshotError, create_snapshot

JSONRPC_BLOCKED_CODE = -32001

INSPECTED_METHODS = ("tools/call", "resources/read")

MUTATING_TOOL_VERBS = (
    "write",
    "edit",
    "delete",
    "remove",
    "create",
    "update",
    "exec",
    "run",
    "shell",
    "bash",
    "patch",
    "move",
    "rename",
    "drop",
    "apply",
)

def _is_mutating_mcp_tool(tool_name: str) -> bool:
    low = tool_name.lower()
    return any(verb in low for verb in MUTATING_TOOL_VERBS)

def _redact_json_value(value: Any, hits_out: list[str]) -> Any:
    if isinstance(value, str):
        redacted, hits = redact_secrets(value)
        hits_out.extend(hits)
        return redacted
    if isinstance(value, list):
        return [_redact_json_value(item, hits_out) for item in value]
    if isinstance(value, dict):
        return {k: _redact_json_value(v, hits_out) for k, v in value.items()}
    return value

def _frame_params(msg: dict[str, Any]) -> dict[str, Any]:
    params = msg.get("params")
    return params if isinstance(params, dict) else {}

def evaluate_client_frame(
    msg: dict[str, Any],
    config: AirlockConfig,
) -> tuple[str, PolicyDecision] | None:
    """Evaluate a client JSON-RPC frame against the firewall with no side effects.

    Returns ``(audit_subject, decision)`` for inspected frames, or None when the proxy
    forwards the frame without inspection.
    """
    method = msg.get("method")
    params = _frame_params(msg)

    if method == "tools/call":
        tool_name = str(params.get("name", "unknown"))
        args = params.get("arguments")
        if not isinstance(args, dict):
            args = {}
        return f"mcp:{tool_name}", evaluate_mcp_tool_call(tool_name, args, config)

    if method == "resources/read":
        uri = str(params.get("uri", ""))
        clean = uri[7:] if uri.startswith("file://") else uri
        if clean:
            return uri, evaluate_file_operation(clean, "mcp:resources/read", config)

    return None

def _preview_record(line: int, method: str, decision: str, action: str, rule_ids: list[str]) -> dict[str, Any]:
    return {"line": line, "method": method, "decision": decision, "action": action, "rule_ids": rule_ids}

def preview_client_frames(lines: Iterable[str], config: AirlockConfig) -> Iterator[dict[str, Any]]:
    """Yield the proxy's enforcement decision for each newline-delimited client frame.

    Side-effect free: never launches a child process, takes snapshots, or writes audit
    events. Records carry only trusted metadata (line number, a fixed method label,
    decision, action, catalog rule IDs) and never echo raw frame content.
    """
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            if config.firewall.fail_closed:
                yield _preview_record(line_no, "malformed", "BLOCK", "drop_malformed", [])
            else:
                yield _preview_record(line_no, "malformed", "ALLOW", "forward_malformed", [])
            continue

        method = msg.get("method") if isinstance(msg, dict) else None
        label = method if method in INSPECTED_METHODS else "other"
        evaluated = evaluate_client_frame(msg, config) if isinstance(msg, dict) else None
        if evaluated is None:
            yield _preview_record(line_no, label, "ALLOW", "forward_uninspected", [])
            continue

        _, decision = evaluated
        rule_ids = list(dict.fromkeys(f.rule_id for f in decision.findings))
        yield _preview_record(
            line_no,
            label,
            "ALLOW" if decision.allowed else "BLOCK",
            decision.action,
            rule_ids,
        )

def _blocked_response(req_id: Any, decision: PolicyDecision) -> dict[str, Any]:
    summary = "; ".join(f"{f.rule_id}: {f.message}" for f in decision.findings)
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": JSONRPC_BLOCKED_CODE,
            "message": f"[AIRLOCK BLOCKED] {summary}",
            "data": {"findings": [f.to_dict() for f in decision.findings]},
        },
    }

class StdioMcpProxy:
    """Bidirectional JSON-RPC 2.0 stdio proxy wrapping any local MCP server process."""

    def __init__(
        self,
        command: list[str],
        *,
        config: AirlockConfig,
        client_in: TextIO = sys.stdin,
        client_out: TextIO = sys.stdout,
        proxy_err: TextIO = sys.stderr,
        enable_snapshots: bool = True,
    ) -> None:
        if not command:
            raise ValueError("MCP proxy requires a non-empty child command.")
        self.command = command
        self.config = config
        self.client_in = client_in
        self.client_out = client_out
        self.proxy_err = proxy_err
        self.enable_snapshots = enable_snapshots
        self._out_lock = threading.Lock()
        self._log_file = config.workspace_root / config.audit.log_path

    def _send_to_client(self, message: dict[str, Any]) -> None:
        encoded = json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n"
        with self._out_lock:
            self.client_out.write(encoded)
            self.client_out.flush()

    def _audit(self, event_type: str, action: str, subject: str, details: dict[str, Any]) -> None:
        if not self.config.audit.enabled:
            return
        append_event(
            self._log_file,
            source="mcp-proxy",
            event_type=event_type,
            action=action,
            subject=subject,
            details=details,
        )

    def inspect_client_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Return a JSON-RPC error response if blocked, or None to forward to child."""
        evaluated = evaluate_client_frame(msg, self.config)
        if evaluated is None:
            return None

        method = str(msg.get("method"))
        subject, decision = evaluated
        self._audit(
            method,
            decision.action,
            subject,
            {"findings": [f.to_dict() for f in decision.findings]},
        )
        if not decision.allowed:
            return _blocked_response(msg.get("id"), decision)

        if method == "tools/call":
            tool_name = str(_frame_params(msg).get("name", "unknown"))
            if (
                self.enable_snapshots
                and self.config.snapshots.enabled
                and self.config.mcp.snapshot_mutating_tools
                and _is_mutating_mcp_tool(tool_name)
            ):
                try:
                    create_snapshot(
                        self.config.workspace_root,
                        label=f"pre-mcp:{tool_name}",
                        deduplicate=self.config.snapshots.deduplicate,
                        max_snapshots=self.config.snapshots.max_snapshots,
                        max_untracked_file_mb=self.config.snapshots.max_untracked_file_mb,
                    )
                except SnapshotError:
                    pass

        return None

    def sanitize_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Redact high-confidence secrets from MCP server responses before LLM ingestion."""
        if not self.config.mcp.redact_response_secrets:
            return msg
        if "result" not in msg:
            return msg
        hits: list[str] = []
        sanitized_result = _redact_json_value(msg["result"], hits)
        if hits:
            unique_hits = sorted(set(hits))
            self._audit(
                "response_redaction",
                "redacted",
                f"id:{msg.get('id')}",
                {"secret_types": unique_hits},
            )
            new_msg = dict(msg)
            new_msg["result"] = sanitized_result
            return new_msg
        return msg

    def run(self) -> int:
        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def _pump_server_to_client() -> None:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    with self._out_lock:
                        self.client_out.write(raw_line)
                        self.client_out.flush()
                    continue
                if isinstance(msg, dict):
                    msg = self.sanitize_server_message(msg)
                    self._send_to_client(msg)

        def _pump_server_stderr() -> None:
            assert proc.stderr is not None
            for err_line in proc.stderr:
                self.proxy_err.write(err_line)
                self.proxy_err.flush()

        reader_thread = threading.Thread(target=_pump_server_to_client, daemon=True)
        stderr_thread = threading.Thread(target=_pump_server_stderr, daemon=True)
        reader_thread.start()
        stderr_thread.start()

        try:
            for raw_line in self.client_in:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    if self.config.firewall.fail_closed:
                        self.proxy_err.write("[airlock-mcp] Dropped malformed JSON-RPC frame\n")
                        continue
                    proc.stdin.write(raw_line)
                    proc.stdin.flush()
                    continue

                if isinstance(msg, dict):
                    blocked_resp = self.inspect_client_message(msg)
                    if blocked_resp is not None:
                        if "id" in msg:
                            self._send_to_client(blocked_resp)
                        continue

                proc.stdin.write(json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n")
                proc.stdin.flush()
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            reader_thread.join(timeout=3.0)
            stderr_thread.join(timeout=2.0)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=2.0)
            for stream in (proc.stdout, proc.stderr):
                try:
                    stream.close()
                except OSError:
                    pass

        return proc.returncode or 0

def run_mcp_proxy(command: list[str], workspace_root: Path | None = None) -> int:
    config = load_config(workspace_root)
    proxy = StdioMcpProxy(command, config=config)
    return proxy.run()
