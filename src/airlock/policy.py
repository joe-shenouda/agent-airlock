"""Deterministic policy engine for shell commands, file operations, and MCP tool calls."""

from __future__ import annotations

import fnmatch
import os
import re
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
    ".gemini/settings.json",
    ".cursor/hooks.json",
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
    "/.gemini/settings.json",
    "/.cursor/hooks.json",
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
        if not tok:
            continue
        if tok.startswith("-"):
            if "=" in tok:
                _, rhs = tok.split("=", 1)
                cleaned = rhs.lstrip("<>@")
                if cleaned:
                    paths.append(cleaned)
            continue
        cleaned = tok.lstrip("<>@")
        if cleaned:
            paths.append(cleaned)
        if "=" in tok:
            _, rhs = tok.split("=", 1)
            rhs_clean = rhs.lstrip("<>@")
            if rhs_clean and rhs_clean != cleaned:
                paths.append(rhs_clean)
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

_SHELL_WRAPPERS = frozenset({
    "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "pwsh", "powershell", "cmd", "cmd.exe",
})
_INLINE_INTERPRETERS = frozenset({
    "python", "python3", "python3.10", "python3.11", "python3.12", "python3.13",
    "node", "nodejs", "perl", "ruby", "php", "lua",
})
def _inline_strings(script: str) -> list[str]:
    """Return the contents of single- or double-quoted literals in an inline script.

    Backslash escapes are kept exactly as written (matching the previous regex behaviour),
    literals never span lines, and empty quotes are ignored. Linear scan, no backtracking.
    """
    out: list[str] = []
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch not in ("'", '"'):
            i += 1
            continue
        quote = ch
        buf: list[str] = []
        j = i + 1
        closed = False
        while j < n:
            c = script[j]
            if c == "\\" and j + 1 < n and script[j + 1] not in ("\n", "\r"):
                buf.append(script[j : j + 2])
                j += 2
                continue
            if c == quote:
                closed = True
                if buf:
                    out.append("".join(buf))
                i = j + 1
                break
            if c in ("\n", "\r"):
                break
            buf.append(c)
            j += 1
        if not closed:
            i += 1
    return out


_REGEX_CHECKS = (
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


def _extract_command_substitutions(command: str) -> list[str]:
    """Extract $(...) and `...` command substitution bodies outside single quotes."""
    subs: list[str] = []
    i = 0
    n = len(command)
    in_single = False
    while i < n:
        ch = command[i]
        if ch == "\\" and not in_single:
            i += 2
            continue
        if ch == "'" and not in_single:
            in_single = True
            i += 1
            continue
        if ch == "'" and in_single:
            in_single = False
            i += 1
            continue
        if not in_single and ch == "$" and i + 1 < n and command[i + 1] == "(":
            depth = 1
            start = i + 2
            j = start
            while j < n and depth > 0:
                if command[j] == "\\":
                    j += 2
                    continue
                if command[j] == "(" and j > 0 and command[j - 1] == "$":
                    depth += 1
                elif command[j] == "(":
                    depth += 1
                elif command[j] == ")":
                    depth -= 1
                j += 1
            inner = command[start : j - 1].strip() if depth == 0 else command[start:].strip()
            if inner:
                subs.append(inner)
            i = j
            continue
        if not in_single and ch == "`":
            j = i + 1
            while j < n and command[j] != "`":
                if command[j] == "\\":
                    j += 2
                    continue
                j += 1
            inner = command[i + 1 : j].strip()
            if inner:
                subs.append(inner)
            i = j + 1
            continue
        i += 1
    return subs


def _strip_env_assignments(tokens: list[str]) -> list[str]:
    idx = 0
    while idx < len(tokens) and "=" in tokens[idx] and tokens[idx].partition("=")[0].isidentifier():
        idx += 1
    return tokens[idx:]


def _extract_wrapper_and_inline_payloads(tokens: list[str]) -> tuple[list[str], list[str]]:
    """Return (nested_shell_commands, inline_interpreter_scripts) from a segment."""
    clean = _strip_env_assignments(tokens)
    if not clean:
        return [], []
    exe = _normalize_path_str(clean[0]).rsplit("/", 1)[-1].lower()
    if exe == "env" and len(clean) > 1:
        clean = _strip_env_assignments(clean[1:])
        if not clean:
            return [], []
        exe = _normalize_path_str(clean[0]).rsplit("/", 1)[-1].lower()

    shell_payloads: list[str] = []
    inline_scripts: list[str] = []

    if exe in _SHELL_WRAPPERS:
        for idx, tok in enumerate(clean[1:], start=1):
            low = tok.lower()
            if low in ("-c", "-lc", "-ic", "-cl", "-ci", "-command", "/c") and idx + 1 < len(clean):
                shell_payloads.append(clean[idx + 1])
                break
            if low.startswith("-") and not low.startswith("--") and "c" in low[1:] and idx + 1 < len(clean):
                shell_payloads.append(clean[idx + 1])
                break
    elif exe in _INLINE_INTERPRETERS:
        for idx, tok in enumerate(clean[1:], start=1):
            if tok in ("-c", "-e", "--eval") and idx + 1 < len(clean):
                inline_scripts.append(clean[idx + 1])
                break

    return shell_payloads, inline_scripts


def _is_safe_external_path(raw_path: str, safe_globs: tuple[str, ...]) -> bool:
    norm = _normalize_path_str(os.path.expanduser(raw_path)).rstrip("/") or "/"
    for pat in safe_globs:
        p = _normalize_path_str(pat).rstrip("/") or "/"
        if norm == p or fnmatch.fnmatch(norm, p):
            return True
    return False


def _looks_like_external_path_candidate(tok: str) -> bool:
    if not tok or tok.startswith(("http://", "https://", "git@", "ssh://")):
        return False
    norm = _normalize_path_str(tok)
    if norm.startswith("/") and norm.endswith("/") and len(norm) > 1 and norm.count("/") == 2:
        return False
    return norm.startswith(("/", "~/", "../")) or norm in ("~", "..")


def _segment_matches_allowed_prefix(seg: list[str], prefixes: tuple[str, ...]) -> bool:
    if not prefixes or not seg:
        return False
    shell_payloads, inline_scripts = _extract_wrapper_and_inline_payloads(seg)
    if shell_payloads or inline_scripts:
        return False
    seg_str = " ".join(seg).strip()
    for prefix in prefixes:
        p = prefix.strip()
        if p and (seg_str == p or seg_str.startswith(p + " ")):
            return True
    return False


def _collect_shell_findings(
    command: str,
    config: AirlockConfig,
    *,
    depth: int = 0,
) -> list[Finding]:
    cmd = command.strip()
    if not cmd or depth > 4:
        return []

    substitutions = _extract_command_substitutions(cmd)
    segments = _split_shell_segments(cmd)

    # Only allowlist if every segment matches an allowed prefix AND no command substitutions exist.
    if (
        segments
        and not substitutions
        and config.firewall.allowed_command_prefixes
        and all(_segment_matches_allowed_prefix(s, config.firewall.allowed_command_prefixes) for s in segments)
    ):
        return []

    findings: list[Finding] = []

    for rule_id, pattern, msg in _REGEX_CHECKS:
        m = pattern.search(cmd)
        if m:
            findings.append(_make_finding(rule_id, msg, m.group(0)))

    for sub in substitutions:
        findings.extend(_collect_shell_findings(sub, config, depth=depth + 1))

    for seg in segments:
        if (
            not substitutions
            and _segment_matches_allowed_prefix(seg, config.firewall.allowed_command_prefixes)
        ):
            continue

        findings.extend(_check_rm_segment(seg, config.workspace_root))
        findings.extend(_check_git_add_segment(seg, config.firewall.protected_paths))

        shell_payloads, inline_scripts = _extract_wrapper_and_inline_payloads(seg)
        for nested in shell_payloads:
            findings.extend(_collect_shell_findings(nested, config, depth=depth + 1))

        for script in inline_scripts:
            for rule_id, pattern, msg in _REGEX_CHECKS:
                m = pattern.search(script)
                if m:
                    findings.append(_make_finding(rule_id, msg, m.group(0)))
            script_tokens = _inline_strings(script)
            for lit in script_tokens:
                if _is_tamper_target(lit):
                    findings.append(
                        _make_finding(
                            "AL006",
                            f"Inline script touches security hook or Airlock config: {lit}",
                            " ".join(seg),
                        )
                    )
                matched_glob = _matches_protected_path(lit, config.firewall.protected_paths)
                if matched_glob:
                    findings.append(
                        _make_finding(
                            "AL001",
                            f"Inline script references protected secret path ({matched_glob}): {lit}",
                            " ".join(seg),
                        )
                    )
                if (
                    config.mcp.enforce_workspace_boundary
                    and _looks_like_external_path_candidate(lit)
                    and not _is_safe_external_path(lit, config.firewall.safe_external_paths)
                    and _is_outside_workspace(lit, config.workspace_root)
                ):
                    findings.append(
                        _make_finding(
                            "AL008",
                            f"Inline script path escapes workspace root ({config.workspace_root}): {lit}",
                            " ".join(seg),
                        )
                    )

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
            if (
                config.mcp.enforce_workspace_boundary
                and _looks_like_external_path_candidate(cand)
                and not _is_safe_external_path(cand, config.firewall.safe_external_paths)
                and _is_outside_workspace(cand, config.workspace_root)
            ):
                findings.append(
                    _make_finding(
                        "AL008",
                        f"Command path escapes workspace root ({config.workspace_root}): {cand}",
                        " ".join(seg),
                    )
                )

    return findings


def evaluate_shell_command(command: str, config: AirlockConfig) -> PolicyDecision:
    """Evaluate a shell command string against all deterministic Airlock rules."""
    cmd = command.strip()
    if not cmd:
        return PolicyDecision(allowed=True, action="allow", findings=(), subject="")

    findings = _collect_shell_findings(cmd, config, depth=0)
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
