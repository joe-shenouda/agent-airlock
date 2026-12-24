"""Idempotent hook installer and uninstaller for Claude Code & OpenAI Codex CLI."""

from __future__ import annotations

import json
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any

AIRLOCK_MARKER = "airlock hook"

DEFAULT_CONFIG_TEMPLATE = """# agent-airlock project policy
[firewall]
mode = "enforce"
block_level = "HIGH"
fail_closed = true
disabled_rules = []
allowed_command_prefixes = []

[snapshots]
enabled = true
max_snapshots = 50
deduplicate = true

[mcp]
redact_response_secrets = true
snapshot_mutating_tools = true
enforce_workspace_boundary = true

[audit]
enabled = true
log_path = ".airlock/audit.jsonl"
"""


def resolve_default_command_prefix() -> str:
    """Resolve a working airlock executable prefix for hooks in GUI terminals and virtualenvs."""
    found = shutil.which("airlock")
    if found:
        return shlex.quote(found)
    return f"{shlex.quote(sys.executable)} -m airlock"

def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)

def _read_json_or_empty(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data

def _build_hook_entries(command_prefix: str) -> dict[str, list[dict[str, Any]]]:
    return {
        "PreToolUse": [
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"{command_prefix} hook pre-tool-use",
                    }
                ],
            }
        ],
        "Stop": [
            {
                "matcher": "",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"{command_prefix} hook stop",
                    }
                ],
            }
        ],
    }

def _has_airlock_hook(entries: list[dict[str, Any]]) -> bool:
    for group in entries:
        for h in group.get("hooks", []):
            cmd = str(h.get("command", ""))
            if AIRLOCK_MARKER in cmd:
                return True
    return False

def _strip_airlock_hooks(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for group in entries:
        remaining = [
            h for h in group.get("hooks", [])
            if AIRLOCK_MARKER not in str(h.get("command", ""))
        ]
        if remaining:
            new_group = dict(group)
            new_group["hooks"] = remaining
            cleaned.append(new_group)
    return cleaned

def install_claude_hooks(
    workspace_root: Path,
    *,
    command_prefix: str = "airlock",
) -> Path:
    """Install Airlock PreToolUse + Stop hooks into .claude/settings.json."""
    settings_path = workspace_root / ".claude" / "settings.json"
    if settings_path.is_file():
        shutil.copy2(settings_path, settings_path.with_suffix(".json.airlock.bak"))

    data = _read_json_or_empty(settings_path)
    hooks_obj = data.setdefault("hooks", {})
    desired = _build_hook_entries(command_prefix)

    for event_name, desired_groups in desired.items():
        existing = hooks_obj.get(event_name, [])
        if not isinstance(existing, list):
            existing = []
        if not _has_airlock_hook(existing):
            existing.extend(desired_groups)
        hooks_obj[event_name] = existing

    _atomic_write_json(settings_path, data)
    return settings_path

def install_codex_hooks(
    workspace_root: Path,
    *,
    command_prefix: str = "airlock",
) -> Path:
    """Install Airlock PreToolUse + Stop hooks into .codex/hooks.json (root-level events)."""
    hooks_path = workspace_root / ".codex" / "hooks.json"
    if hooks_path.is_file():
        shutil.copy2(hooks_path, hooks_path.with_suffix(".json.airlock.bak"))

    data = _read_json_or_empty(hooks_path)
    desired = _build_hook_entries(command_prefix)

    for event_name, desired_groups in desired.items():
        existing = data.get(event_name, [])
        if not isinstance(existing, list):
            existing = []
        if not _has_airlock_hook(existing):
            existing.extend(desired_groups)
        data[event_name] = existing

    _atomic_write_json(hooks_path, data)
    return hooks_path

def install_gemini_hooks(
    workspace_root: Path,
    *,
    command_prefix: str = "airlock",
) -> Path:
    """Install Airlock BeforeTool + SessionEnd hooks into .gemini/settings.json."""
    settings_path = workspace_root / ".gemini" / "settings.json"
    if settings_path.is_file():
        shutil.copy2(settings_path, settings_path.with_suffix(".json.airlock.bak"))

    data = _read_json_or_empty(settings_path)
    hooks_obj = data.setdefault("hooks", {})
    desired = {
        "BeforeTool": [
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"{command_prefix} hook pre-tool-use --json",
                    }
                ],
            }
        ],
        "SessionEnd": [
            {
                "matcher": "",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"{command_prefix} hook stop",
                    }
                ],
            }
        ],
    }

    for event_name, desired_groups in desired.items():
        existing = hooks_obj.get(event_name, [])
        if not isinstance(existing, list):
            existing = []
        if not _has_airlock_hook(existing):
            existing.extend(desired_groups)
        hooks_obj[event_name] = existing

    _atomic_write_json(settings_path, data)
    return settings_path


def install_cursor_hooks(
    workspace_root: Path,
    *,
    command_prefix: str = "airlock",
) -> Path:
    """Install Airlock pre-execution hooks into .cursor/hooks.json."""
    hooks_path = workspace_root / ".cursor" / "hooks.json"
    if hooks_path.is_file():
        shutil.copy2(hooks_path, hooks_path.with_suffix(".json.airlock.bak"))

    data = _read_json_or_empty(hooks_path)
    data.setdefault("version", 1)
    hooks_obj = data.setdefault("hooks", {})
    desired = {
        "beforeShellExecution": [{"command": f"{command_prefix} hook pre-tool-use --json"}],
        "beforeReadFile": [{"command": f"{command_prefix} hook pre-tool-use --json"}],
        "stop": [{"command": f"{command_prefix} hook stop"}],
    }

    for event_name, desired_entries in desired.items():
        existing = hooks_obj.get(event_name, [])
        if not isinstance(existing, list):
            existing = []
        if not any(AIRLOCK_MARKER in str(item.get("command", "")) for item in existing if isinstance(item, dict)):
            existing.extend(desired_entries)
        hooks_obj[event_name] = existing

    _atomic_write_json(hooks_path, data)
    return hooks_path


def uninstall_hooks(workspace_root: Path) -> list[Path]:
    """Remove Airlock hook entries cleanly from Claude, Codex, Gemini CLI, and Cursor configs."""
    touched: list[Path] = []

    for rel in ((".claude", "settings.json"), (".gemini", "settings.json")):
        cfg_path = workspace_root / rel[0] / rel[1]
        if cfg_path.is_file():
            data = _read_json_or_empty(cfg_path)
            hooks_obj = data.get("hooks")
            if isinstance(hooks_obj, dict):
                for event_name in list(hooks_obj.keys()):
                    if isinstance(hooks_obj[event_name], list):
                        hooks_obj[event_name] = _strip_airlock_hooks(hooks_obj[event_name])
                        if not hooks_obj[event_name]:
                            del hooks_obj[event_name]
                _atomic_write_json(cfg_path, data)
                touched.append(cfg_path)

    codex_path = workspace_root / ".codex" / "hooks.json"
    if codex_path.is_file():
        data = _read_json_or_empty(codex_path)
        for event_name in ("PreToolUse", "PostToolUse", "Stop"):
            if isinstance(data.get(event_name), list):
                data[event_name] = _strip_airlock_hooks(data[event_name])
                if not data[event_name]:
                    del data[event_name]
        _atomic_write_json(codex_path, data)
        touched.append(codex_path)

    cursor_path = workspace_root / ".cursor" / "hooks.json"
    if cursor_path.is_file():
        data = _read_json_or_empty(cursor_path)
        hooks_obj = data.get("hooks")
        if isinstance(hooks_obj, dict):
            for event_name in list(hooks_obj.keys()):
                if isinstance(hooks_obj[event_name], list):
                    remaining = [
                        item for item in hooks_obj[event_name]
                        if not (isinstance(item, dict) and AIRLOCK_MARKER in str(item.get("command", "")))
                    ]
                    if remaining:
                        hooks_obj[event_name] = remaining
                    else:
                        del hooks_obj[event_name]
            _atomic_write_json(cursor_path, data)
            touched.append(cursor_path)

    return touched

def ensure_project_scaffold(workspace_root: Path) -> list[Path]:
    """Create .airlock.toml and add .airlock/ to .gitignore if missing."""
    created: list[Path] = []
    cfg_path = workspace_root / ".airlock.toml"
    if not cfg_path.exists():
        cfg_path.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
        created.append(cfg_path)

    gitignore = workspace_root / ".gitignore"
    if gitignore.is_file():
        lines = gitignore.read_text(encoding="utf-8").splitlines()
        if ".airlock/" not in lines and ".airlock" not in lines:
            with gitignore.open("a", encoding="utf-8") as fh:
                if lines and lines[-1] != "":
                    fh.write("\n")
                fh.write("# agent-airlock local audit logs\n.airlock/\n")
            created.append(gitignore)
    return created
