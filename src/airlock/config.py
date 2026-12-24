"""Zero-dependency configuration loader for .airlock.toml (Python 3.10+)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

DEFAULT_PROTECTED_PATHS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".aws/credentials",
    ".aws/config",
    ".ssh/*",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    ".cursor/hooks.json",
    ".airlock.toml",
)

DEFAULT_SAFE_EXTERNAL_PATHS: tuple[str, ...] = (
    "/dev/null",
    "/dev/stdout",
    "/dev/stderr",
    "/tmp",
    "/tmp/*",
)

@dataclass(frozen=True)
class FirewallConfig:
    mode: str = "enforce"  # "enforce" | "audit"
    block_level: str = "HIGH"  # "CRITICAL" | "HIGH"
    fail_closed: bool = True
    protected_paths: tuple[str, ...] = DEFAULT_PROTECTED_PATHS
    disabled_rules: tuple[str, ...] = ()
    allowed_command_prefixes: tuple[str, ...] = ()
    safe_external_paths: tuple[str, ...] = DEFAULT_SAFE_EXTERNAL_PATHS

@dataclass(frozen=True)
class SnapshotConfig:
    enabled: bool = True
    max_snapshots: int = 50
    deduplicate: bool = True
    max_untracked_file_mb: int = 25

@dataclass(frozen=True)
class McpConfig:
    redact_response_secrets: bool = True
    snapshot_mutating_tools: bool = True
    enforce_workspace_boundary: bool = True

@dataclass(frozen=True)
class AuditConfig:
    enabled: bool = True
    log_path: str = ".airlock/audit.jsonl"

@dataclass(frozen=True)
class AirlockConfig:
    workspace_root: Path
    firewall: FirewallConfig = field(default_factory=FirewallConfig)
    snapshots: SnapshotConfig = field(default_factory=SnapshotConfig)
    mcp: McpConfig = field(default_factory=McpConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    config_file: Path | None = None

def _strip_inline_comment(value: str) -> str:
    in_quote: str | None = None
    escaped = False
    for i, ch in enumerate(value):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return value[:i].strip()
    return value.strip()

def _parse_toml_value(raw: str) -> Any:
    if raw == "true":
        return True
    if raw == "false":
        return False
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    return ast.literal_eval(raw)

def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal, strict TOML subset parser for Python 3.10 environments."""
    data: dict[str, Any] = {}
    current: dict[str, Any] = data
    lines = text.splitlines()
    idx = 0

    while idx < len(lines):
        raw = lines[idx].strip()
        idx += 1
        if not raw or raw.startswith("#"):
            continue

        sec_match = re.match(r"^\[([A-Za-z0-9_.-]+)\]\s*(?:#.*)?$", raw)
        if sec_match:
            sec_name = sec_match.group(1)
            current = data.setdefault(sec_name, {})
            continue

        if "=" not in raw:
            continue

        key, val_part = raw.split("=", 1)
        key = key.strip()
        val_str = _strip_inline_comment(val_part.strip())

        if val_str.startswith("[") and not val_str.rstrip().endswith("]"):
            buf = [val_str]
            while idx < len(lines):
                nxt = lines[idx].strip()
                idx += 1
                if not nxt or nxt.startswith("#"):
                    continue
                nxt_clean = _strip_inline_comment(nxt)
                buf.append(nxt_clean)
                if nxt_clean.rstrip().endswith("]"):
                    break
            val_str = " ".join(buf)
        else:
            val_str = _strip_inline_comment(val_str)

        current[key] = _parse_toml_value(val_str)

    return data

def parse_toml(text: str) -> dict[str, Any]:
    if tomllib is not None:
        return tomllib.loads(text)
    return _parse_toml_fallback(text)

def load_config(workspace_root: Path | None = None) -> AirlockConfig:
    root = (workspace_root or Path.cwd()).resolve()
    cfg_path = root / ".airlock.toml"
    if not cfg_path.is_file():
        return AirlockConfig(workspace_root=root)

    raw = parse_toml(cfg_path.read_text(encoding="utf-8"))
    fw_raw = raw.get("firewall", {})
    sn_raw = raw.get("snapshots", {})
    mcp_raw = raw.get("mcp", {})
    au_raw = raw.get("audit", {})

    mode = str(fw_raw.get("mode", "enforce")).lower()
    if mode not in ("enforce", "audit"):
        raise ValueError(f"Invalid firewall.mode in {cfg_path}: {mode!r}")

    block_level = str(fw_raw.get("block_level", "HIGH")).upper()
    if block_level not in ("CRITICAL", "HIGH"):
        raise ValueError(f"Invalid firewall.block_level in {cfg_path}: {block_level!r}")

    custom_paths = tuple(str(p) for p in fw_raw.get("protected_paths", ()))
    merged_paths = tuple(dict.fromkeys((*DEFAULT_PROTECTED_PATHS, *custom_paths)))

    custom_safe_ext = tuple(str(p) for p in fw_raw.get("safe_external_paths", ()))
    merged_safe_ext = tuple(dict.fromkeys((*DEFAULT_SAFE_EXTERNAL_PATHS, *custom_safe_ext)))

    return AirlockConfig(
        workspace_root=root,
        config_file=cfg_path,
        firewall=FirewallConfig(
            mode=mode,
            block_level=block_level,
            fail_closed=bool(fw_raw.get("fail_closed", True)),
            protected_paths=merged_paths,
            disabled_rules=tuple(str(r).upper() for r in fw_raw.get("disabled_rules", ())),
            allowed_command_prefixes=tuple(
                str(p) for p in fw_raw.get("allowed_command_prefixes", ())
            ),
            safe_external_paths=merged_safe_ext,
        ),
        snapshots=SnapshotConfig(
            enabled=bool(sn_raw.get("enabled", True)),
            max_snapshots=max(1, int(sn_raw.get("max_snapshots", 50))),
            deduplicate=bool(sn_raw.get("deduplicate", True)),
            max_untracked_file_mb=max(1, int(sn_raw.get("max_untracked_file_mb", 25))),
        ),
        mcp=McpConfig(
            redact_response_secrets=bool(mcp_raw.get("redact_response_secrets", True)),
            snapshot_mutating_tools=bool(mcp_raw.get("snapshot_mutating_tools", True)),
            enforce_workspace_boundary=bool(mcp_raw.get("enforce_workspace_boundary", True)),
        ),
        audit=AuditConfig(
            enabled=bool(au_raw.get("enabled", True)),
            log_path=str(au_raw.get("log_path", ".airlock/audit.jsonl")),
        ),
    )
