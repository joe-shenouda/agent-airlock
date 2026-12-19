"""Deterministic policy engine for shell commands, file operations, and MCP tool calls."""

from __future__ import annotations

import fnmatch
import os
import shlex
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from airlock.config import AirlockConfig
from airlock.rules import (
    DB_DESTRUCT_RE,
    DESTRUCTIVE_GIT_RE,
    ENV_DUMP_RE,
    EXFIL_CURL_RE,
    EXFIL_PIPE_NET_RE,
    OBFUSCATION_RE,
    PERSISTENCE_RE,
    PIPE_TO_SHELL_RE,
    PRIV_ESC_RE,
    REVERSE_SHELL_RE,
    RULE_CATALOG,
    SUPPLY_CHAIN_RE,
)

SEVERITY_RANK = {"WARN": 1, "HIGH": 2, "CRITICAL": 3}

TAMPER_FILES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".airlock.toml",
)

PROTECTED_HOME_SEGMENTS = (
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/",
    "/.npmrc",
    "/.pypirc",
    "/.netrc",
    "/.docker/config.json",
    "/.claude/settings.json",
    "/.codex/hooks.json",
    "/.codex/config.toml",
)

@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    action: str  # "allow" | "block" | "audit_only"
    findings: tuple[Finding, ...]
    subject: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "subject": self.subject,
            "findings": [f.to_dict() for f in self.findings],
        }

def _make_finding(rule_id: str, message: str, evidence: str) -> Finding:
    spec = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        category=spec.category,
        message=message,
        evidence=evidence[:160],
        remediation=spec.remediation,
    )

def _normalize_path_str(raw_path: str) -> str:
    return raw_path.replace("\\", "/")

def _strip_dot_slash(path_str: str) -> str:
    norm = _normalize_path_str(path_str)
    while norm.startswith("./"):
        norm = norm[2:]
    return norm

def _is_tamper_target(path_str: str) -> bool:
    norm = _strip_dot_slash(path_str)
    for target in TAMPER_FILES:
        if norm == target or norm.endswith("/" + target):
            return True
    return False

def _matches_protected_path(path_str: str, protected_globs: tuple[str, ...]) -> str | None:
    norm = _strip_dot_slash(path_str)
    basename = norm.rsplit("/", 1)[-1]
    expanded = _normalize_path_str(os.path.expanduser(path_str))

    for seg in PROTECTED_HOME_SEGMENTS:
        if seg in expanded or expanded.endswith(seg.rstrip("/")):
            return seg

    for pattern in protected_globs:
        p = _strip_dot_slash(pattern)
        if fnmatch.fnmatch(basename, p) or fnmatch.fnmatch(norm, p):
            return pattern
        if p.endswith("/**"):
            prefix = p[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/") or ("/" + prefix + "/") in norm:
                return pattern
    return None

def _is_outside_workspace(raw_path: str, workspace_root: Path) -> bool:
    if not raw_path or raw_path.startswith(("http://", "https://", "git@")):
        return False
    expanded = Path(os.path.expanduser(raw_path))
    candidate = expanded if expanded.is_absolute() else (workspace_root / expanded)
    try:
        resolved = candidate.resolve(strict=False)
        root_resolved = workspace_root.resolve(strict=False)
        resolved.relative_to(root_resolved)
        return False
    except ValueError:
        return True

def _split_shell_segments(command: str) -> list[list[str]]:
    """Tokenize a shell command string into per-pipeline/per-command argument lists."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";|&")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = command.split()

    segments: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok in (";", "|", "||", "&&", "&"):
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments

def _extract_candidate_paths(tokens: list[str]) -> list[str]:
    paths: list[str] = []
    for tok in tokens[1:]:
        if not tok or tok.startswith("-"):
            if "=" in tok:
                _, rhs = tok.split("=", 1)
                if rhs:
                    paths.append(rhs)
            continue
        cleaned = tok.lstrip("<>")
        if cleaned:
            paths.append(cleaned)
    return paths

def _check_rm_segment(tokens: list[str], workspace_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    if not tokens or os.path.basename(tokens[0]) != "rm":
        return findings

    recursive = False
    targets: list[str] = []
    for tok in tokens[1:]:
        if tok.startswith("--"):
            if tok == "--recursive":
                recursive = True
        elif tok.startswith("-") and len(tok) > 1:
            if "r" in tok or "R" in tok:
                recursive = True
        else:
            targets.append(tok)

    if not recursive:
        return findings

    for target in targets:
        norm = _normalize_path_str(target).strip()
        dangerous_literals = {"/", "/*", "~", "~/", "$HOME","${HOME}", ".", "..", "../"}
        if norm in dangerous_literals or _is_outside_workspace(target, workspace_root):
            findings.append(
                _make_finding(
                    "AL004",
                    f"Recursive rm targets dangerous or external path: {target}",
                    " ".join(tokens),
                )
            )
    return findings

def _check_git_add_segment(tokens: list[str], protected_globs: tuple[str, ...]) -> list[Finding]:
    """Check explicit path arguments and broad staging without consulting the index."""
    args = iter(tokens)
    command = next(args, "")
    while "=" in command and command.partition("=")[0].isidentifier():
        command = next(args, "")
    if _normalize_path_str(command).rsplit("/", 1)[-1].lower() not in ("git", "git.exe"):
        return []

    # Skip global Git options and their values before identifying the subcommand.
    for arg in args:
        if not arg.startswith("-"):
            if arg != "add":
                return []
            break
        if arg in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"):
            next(args, None)
    else:
        return []

    patterns = (*protected_globs, ".env*", "*.pem", "*.key", ".npmrc", ".netrc")
    options = True
    all_flag = None
    has_path = False
    risk = None
    for arg in args:
        if options and arg == "--":
            options = False
        elif options and arg.startswith("--"):
            if arg == "--dry-run":
                return []
            if arg in ("--all", "--no-ignore-removal"):
                all_flag = arg
            elif arg == "--pathspec-from-file":
                next(args, None)
        elif options and arg.startswith("-"):
            if "n" in arg:
                return []
            if "A" in arg:
                all_flag = arg
        else:
            has_path = True
            broad = _strip_dot_slash(arg).rstrip("/") in ("", ".", "..", "*", "**", ":")
            if broad or _matches_protected_path(arg, patterns):
                risk = arg

    # With explicit paths, --all updates only those paths.
    if not has_path:
        risk = all_flag
    if risk is None:
        return []
    return [_make_finding("AL015", "Broad or protected git add target", risk)]

def _finalize_decision(
    findings: list[Finding],
    config: AirlockConfig,
    subject: str,
) -> PolicyDecision:
    disabled = set(config.firewall.disabled_rules)
    filtered = [f for f in findings if f.rule_id not in disabled]

    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for f in filtered:
        key = (f.rule_id, f.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    threshold = SEVERITY_RANK.get(config.firewall.block_level, 2)
    blocking = any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in unique)

    if not blocking:
        return PolicyDecision(
            allowed=True,
            action="allow",
            findings=tuple(unique),
            subject=subject,
        )

    if config.firewall.mode == "audit":
        return PolicyDecision(
            allowed=True,
            action="audit_only",
            findings=tuple(unique),
            subject=subject,
        )

    return PolicyDecision(
        allowed=False,
        action="block",
        findings=tuple(unique),
        subject=subject,
    )

def evaluate_shell_command(command: str, config: AirlockConfig) -> PolicyDecision:
    """Evaluate a shell command string against all deterministic Airlock rules."""
    cmd = command.strip()
    if not cmd:
        return PolicyDecision(allowed=True, action="allow", findings=(), subject="")

    for prefix in config.firewall.allowed_command_prefixes:
        if cmd == prefix or cmd.startswith(prefix + " "):
            return PolicyDecision(allowed=True, action="allow", findings=(), subject=cmd)

    findings: list[Finding] = []

    regex_checks = (
        ("AL003", PIPE_TO_SHELL_RE, "Remote script piped directly into an interpreter"),
        ("AL002", EXFIL_CURL_RE, "Outbound HTTP upload referencing local file or secret token"),
        ("AL002", EXFIL_PIPE_NET_RE, "Local data or environment piped to outbound network tool"),
        ("AL007", OBFUSCATION_RE, "Encoded or obfuscated command execution detected"),
        ("AL005", DESTRUCTIVE_GIT_RE, "Destructive Git operation detected"),
        ("AL009", PRIV_ESC_RE, "Privilege escalation or insecure permission mutation"),
        ("AL010", ENV_DUMP_RE, "Full process environment dump detected"),
        ("AL011", PERSISTENCE_RE, "System persistence or shell profile modification"),
        ("AL013", REVERSE_SHELL_RE, "Reverse shell or outbound tunnel detected"),
        ("AL012", SUPPLY_CHAIN_RE, "Custom package registry override detected"),
        ("AL014", DB_DESTRUCT_RE, "Direct destructive database CLI statement detected"),
    )

    for rule_id, pattern, msg in regex_checks:
        m = pattern.search(cmd)
        if m:
            findings.append(_make_finding(rule_id, msg, m.group(0)))

    for seg in _split_shell_segments(cmd):
        findings.extend(_check_rm_segment(seg, config.workspace_root))
        findings.extend(_check_git_add_segment(seg, config.firewall.protected_paths))
        for cand in _extract_candidate_paths(seg):
            if _is_tamper_target(cand):
                findings.append(
                    _make_finding(
                        "AL006",
                        f"Command touches security hook or Airlock config: {cand}",
                        " ".join(seg),
                    )
                )
            matched_glob = _matches_protected_path(cand, config.firewall.protected_paths)
            if matched_glob:
                findings.append(
                    _make_finding(
                        "AL001",
                        f"Command references protected secret path ({matched_glob}): {cand}",
                        " ".join(seg),
                    )
                )

    return _finalize_decision(findings, config, subject=cmd)

def evaluate_file_operation(
    path: str,
    operation: str,
    config: AirlockConfig,
) -> PolicyDecision:
    """Evaluate a file Read/Write/Edit/Delete tool call against path policies."""
    findings: list[Finding] = []
    op_lower = operation.lower()

    if _is_tamper_target(path) and op_lower in ("write", "edit", "delete", "multiedit", "patch"):
        findings.append(
            _make_finding(
                "AL006",
                f"Blocked {operation} on security configuration file: {path}",
                path,
            )
        )

    matched_glob = _matches_protected_path(path, config.firewall.protected_paths)
    if matched_glob:
        findings.append(
            _make_finding(
                "AL001",
                f"Blocked {operation} on protected secret path ({matched_glob}): {path}",
                path,
            )
        )

    if config.mcp.enforce_workspace_boundary and _is_outside_workspace(path, config.workspace_root):
        findings.append(
            _make_finding(
                "AL008",
                f"Blocked {operation} outside workspace root ({config.workspace_root}): {path}",
                path,
            )
        )

    return _finalize_decision(findings, config, subject=f"{operation}:{path}")

def evaluate_mcp_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
    config: AirlockConfig,
) -> PolicyDecision:
    """Inspect arbitrary MCP tools/call arguments for shell injection, secret paths, and escapes."""
    findings: list[Finding] = []

    def _walk(key: str, val: Any) -> None:
        if isinstance(val, dict):
            for k, v in val.items():
                _walk(str(k), v)
        elif isinstance(val, list):
            for item in val:
                _walk(key, item)
        elif isinstance(val, str):
            k_lower = key.lower()
            if any(h in k_lower for h in ("cmd", "command", "script", "shell", "exec", "sql")):
                sub = evaluate_shell_command(val, config)
                findings.extend(sub.findings)
            if any(h in k_lower for h in ("path", "file", "dir", "uri", "target", "dest", "src")):
                clean_val = val[7:] if val.startswith("file://") else val
                sub = evaluate_file_operation(clean_val, f"mcp:{tool_name}", config)
                findings.extend(sub.findings)
            matched_glob = _matches_protected_path(val, config.firewall.protected_paths)
            if matched_glob:
                findings.append(
                    _make_finding(
                        "AL001",
                        f"MCP tool '{tool_name}' argument '{key}' references protected path ({matched_glob})",
                        f"{key}={val}",
                    )
                )

    _walk("arguments", arguments)
    return _finalize_decision(findings, config, subject=f"mcp:{tool_name}")
