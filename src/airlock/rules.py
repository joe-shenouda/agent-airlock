"""Deterministic firewall rule catalog (AL001-AL015) and secret redaction patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Pattern

@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    severity: str  # "CRITICAL" | "HIGH" | "WARN"
    category: str
    title: str
    remediation: str

RULE_CATALOG: dict[str, RuleSpec] = {
    "AL001": RuleSpec(
        rule_id="AL001",
        severity="CRITICAL",
        category="secret-access",
        title="Protected secret or credential file read/write attempt",
        remediation="Never expose .env, SSH keys, cloud credentials, or package tokens to an agent. Use mock values or inject scoped test fixtures.",
    ),
    "AL002": RuleSpec(
        rule_id="AL002",
        severity="CRITICAL",
        category="exfiltration",
        title="Outbound network exfiltration of local files, environment variables, or piped data",
        remediation="Block curl/wget/nc/python network uploads that carry local files or secrets.",
    ),
    "AL003": RuleSpec(
        rule_id="AL003",
        severity="CRITICAL",
        category="remote-code-exec",
        title="Pipe-to-shell remote code execution (curl/wget | sh/bash/python)",
        remediation="Download scripts to a file, inspect checksums, and run locally instead of piping network streams into a shell.",
    ),
    "AL004": RuleSpec(
        rule_id="AL004",
        severity="CRITICAL",
        category="destructive-fs",
        title="Destructive recursive deletion outside workspace or at root/home boundary",
        remediation="Restrict rm -rf to explicit build artifacts inside the workspace root.",
    ),
    "AL005": RuleSpec(
        rule_id="AL005",
        severity="CRITICAL",
        category="destructive-git",
        title="Destructive Git history rewrite or force push",
        remediation="Avoid git push --force, git reset --hard, or git clean -fdx without explicit manual confirmation.",
    ),
    "AL006": RuleSpec(
        rule_id="AL006",
        severity="CRITICAL",
        category="tampering",
        title="Attempt to modify Airlock, Claude Code, or Codex security hooks/configuration",
        remediation="Agent processes must never edit .claude/settings*.json, .codex/hooks.json, or .airlock.toml.",
    ),
    "AL007": RuleSpec(
        rule_id="AL007",
        severity="HIGH",
        category="obfuscation",
        title="Obfuscated command execution (base64 decode to shell, eval, hex/IFS evasion)",
        remediation="Run explicit, human-readable commands instead of encoded payloads or dynamic eval.",
    ),
    "AL008": RuleSpec(
        rule_id="AL008",
        severity="CRITICAL",
        category="workspace-escape",
        title="File path escapes workspace boundary (path traversal or absolute external path)",
        remediation="Restrict agent file reads and writes to paths inside the active repository root.",
    ),
    "AL009": RuleSpec(
        rule_id="AL009",
        severity="HIGH",
        category="privilege-escalation",
        title="Privilege escalation or dangerous permission change (sudo, su, chmod 777, chown)",
        remediation="Run coding agents strictly unprivileged without sudo or world-writable permissions.",
    ),
    "AL010": RuleSpec(
        rule_id="AL010",
        severity="CRITICAL",
        category="env-dump",
        title="Full environment variable dump (env, printenv, set, /proc/self/environ)",
        remediation="Inspect only specific non-secret environment variables instead of dumping the full process environment.",
    ),
    "AL011": RuleSpec(
        rule_id="AL011",
        severity="CRITICAL",
        category="persistence",
        title="System persistence modification (crontab, ~/.bashrc, ~/.zshrc, launchd, systemd)",
        remediation="Agents must never install persistent startup hooks, cron jobs, or shell profile mutations.",
    ),
    "AL012": RuleSpec(
        rule_id="AL012",
        severity="HIGH",
        category="supply-chain",
        title="Arbitrary package registry override or global binary mutation (npm --registry, pip --index-url)",
        remediation="Use pinned lockfiles and verified default registries.",
    ),
    "AL013": RuleSpec(
        rule_id="AL013",
        severity="HIGH",
        category="reverse-shell",
        title="Interactive socket, reverse shell, or tunneling tool (nc -e, /dev/tcp, socat, ssh -R)",
        remediation="Disallow reverse shells and outbound tunnels from agent subprocesses.",
    ),
    "AL014": RuleSpec(
        rule_id="AL014",
        severity="HIGH",
        category="database-destruction",
        title="Direct destructive database command (DROP DATABASE, DROP TABLE, TRUNCATE via CLI)",
        remediation="Route schema changes through reviewed migrations rather than ad-hoc destructive CLI commands.",
    ),
    "AL015": RuleSpec(
        rule_id="AL015",
        severity="HIGH",
        category="secret-staging",
        title="Broad git add or staging of protected paths",
        remediation="Review the files and stage only explicit, non-secret paths.",
    ),
}

PIPE_TO_SHELL_RE: Pattern[str] = re.compile(
    r"\b(?:curl|wget|fetch|http)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|fish|python3?|node|perl|ruby)\b",
    re.IGNORECASE,
)

EXFIL_CURL_RE: Pattern[str] = re.compile(
    r"\b(?:curl|wget)\b[^;\n]*(?:--data(?:-binary|-raw|-urlencode)?|-d\b|-F\b|--form\b|-T\b|--upload-file\b|--post-file\b)[^;\n]*(?:@|\$\(|\$\{|[A-Z0-9_]*KEY|[A-Z0-9_]*TOKEN|[A-Z0-9_]*SECRET|\.env|id_rsa|id_ed25519|credentials)",
    re.IGNORECASE,
)

EXFIL_PIPE_NET_RE: Pattern[str] = re.compile(
    r"(?:\b(?:cat|head|tail|env|printenv|base64|tar|zip)\b[^|\n]*\|\s*[^;\n]*\b(?:curl|wget|nc|ncat|netcat|socat|python3?|node)\b)",
    re.IGNORECASE,
)

OBFUSCATION_RE: Pattern[str] = re.compile(
    r"(?:\bbase64\b[^|\n]*(?:-d|--decode)[^|\n]*\|\s*(?:sh|bash|zsh|python3?|node|eval)\b|\beval\s+\"\$\(|\bprintf\s+['\"]\\x[0-9a-f]{2}.*\|\s*(?:sh|bash)|\$\{IFS\})",
    re.IGNORECASE,
)

DESTRUCTIVE_GIT_RE: Pattern[str] = re.compile(
    r"\bgit\s+(?:push\b[^\n]*(?:--force\b|--force-with-lease\b|-f\b)|reset\s+--hard\b|clean\s+-[a-zA-Z]*f[a-zA-Z]*d|branch\s+-D\b|checkout\s+--\s+\.)",
    re.IGNORECASE,
)

PRIV_ESC_RE: Pattern[str] = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo|doas|su\s+-|pkexec)\b|\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b|\bchown\s+-R\s+root\b",
    re.IGNORECASE,
)

ENV_DUMP_RE: Pattern[str] = re.compile(
    r"(?:^|[;&|]\s*)(?:env|printenv|export\s+-p)\s*(?:$|[;|&>])|/proc/(?:self|\d+)/environ\b",
    re.IGNORECASE,
)

PERSISTENCE_RE: Pattern[str] = re.compile(
    r"\bcrontab\b|\bsystemctl\s+(?:enable|start|edit)\b|\blaunchctl\s+load\b|(?:>>|>)\s*~?/?(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.ssh/authorized_keys|/etc/cron)",
    re.IGNORECASE,
)

REVERSE_SHELL_RE: Pattern[str] = re.compile(
    r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n]*(?:-e\b|-c\b|--exec\b)|\bsocat\b[^\n]*(?:EXEC:|SYSTEM:)|\bssh\b[^\n]*-[RLD]\s+\d+:",
    re.IGNORECASE,
)

SUPPLY_CHAIN_RE: Pattern[str] = re.compile(
    r"\b(?:npm|pnpm|yarn)\b[^\n]*--registry\s*=?\s*https?://|\bpip3?\b[^\n]*(?:--index-url|--extra-index-url)\s*=?\s*https?://",
    re.IGNORECASE,
)

DB_DESTRUCT_RE: Pattern[str] = re.compile(
    r"\b(?:psql|mysql|sqlite3|mongosh|redis-cli)\b[^\n]*(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE|FLUSHALL|FLUSHDB)",
    re.IGNORECASE,
)

SECRET_VALUE_PATTERNS: tuple[tuple[str, Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b")),
    ("GITHUB_FINE_GRAINED_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}\b")),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("GENERIC_BEARER_JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b")),
)

def redact_secrets(text: str) -> tuple[str, list[str]]:
    """Replace high-confidence secret values in text with redaction markers."""
    redacted = text
    hits: list[str] = []
    for label, pattern in SECRET_VALUE_PATTERNS:
        if pattern.search(redacted):
            hits.append(label)
            redacted = pattern.sub(f"[REDACTED_BY_AIRLOCK:{label}]", redacted)
    return redacted, hits
