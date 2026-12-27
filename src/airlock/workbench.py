"""Compliance policy packs, MCP config risk auditor, policy simulator, and SARIF/HTML reporting."""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from airlock import __version__
from airlock.audit import read_events, verify_chain
from airlock.config import (
    DEFAULT_PROTECTED_PATHS,
    AirlockConfig,
    AuditConfig,
    FirewallConfig,
    McpConfig,
    SnapshotConfig,
)
from airlock.policy import PolicyDecision, evaluate_file_operation, evaluate_shell_command
from airlock.rules import RULE_CATALOG

SECRET_KEY_NAME_RE = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key|auth)", re.I)
SECRET_VALUE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})"
)
HIGH_PRIV_ARG_RE = re.compile(r"(--dangerously-skip-permissions|--allow-all|--no-sandbox|--root\b|^/$)", re.I)
EPHEMERAL_EXEC_RE = re.compile(r"^(npx|uvx|bunx|pnpx|bash|sh|zsh|powershell|pwsh)$", re.I)


@dataclass(frozen=True)
class PolicyPack:
    name: str
    summary: str
    mode: str
    block_level: str
    fail_closed: bool
    extra_protected_paths: tuple[str, ...]
    max_snapshots: int

    def to_config(self, workspace_root: Path) -> AirlockConfig:
        protected = tuple(dict.fromkeys(DEFAULT_PROTECTED_PATHS + self.extra_protected_paths))
        return AirlockConfig(
            workspace_root=workspace_root,
            firewall=FirewallConfig(
                mode=self.mode,
                block_level=self.block_level,
                fail_closed=self.fail_closed,
                protected_paths=protected,
            ),
            snapshots=SnapshotConfig(enabled=True, max_snapshots=self.max_snapshots),
            mcp=McpConfig(redact_response_secrets=True, snapshot_mutating_tools=True, enforce_workspace_boundary=True),
            audit=AuditConfig(enabled=True),
        )

    def render_toml(self) -> str:
        protected = list(dict.fromkeys(DEFAULT_PROTECTED_PATHS + self.extra_protected_paths))
        lines = [
            f"# agent-airlock compliance policy pack: {self.name}",
            f"# {self.summary}",
            "",
            "[firewall]",
            f'mode = "{self.mode}"',
            f'block_level = "{self.block_level}"',
            f"fail_closed = {'true' if self.fail_closed else 'false'}",
            "protected_paths = [",
        ]
        for p in protected:
            lines.append(f'  "{p}",')
        lines += [
            "]",
            "",
            "[snapshots]",
            "enabled = true",
            f"max_snapshots = {self.max_snapshots}",
            "deduplicate = true",
            "",
            "[mcp]",
            "redact_response_secrets = true",
            "snapshot_mutating_tools = true",
            "enforce_workspace_boundary = true",
            "",
            "[audit]",
            "enabled = true",
            'log_path = ".airlock/audit.jsonl"',
            "",
        ]
        return "\n".join(lines)


POLICY_PACKS: dict[str, PolicyPack] = {
    "strict-prod": PolicyPack(
        name="strict-prod",
        summary="Maximum lockdown for production repositories (blocks HIGH & CRITICAL, protects Terraform/Kube/cloud secrets).",
        mode="enforce",
        block_level="HIGH",
        fail_closed=True,
        extra_protected_paths=("terraform.tfstate", "terraform.tfstate.*", "*.tfvars", "*.kubeconfig", "kubeconfig", "secrets/**"),
        max_snapshots=75,
    ),
    "soc2": PolicyPack(
        name="soc2",
        summary="SOC 2 audit-ready guardrail with extended 100-snapshot history, tamper-evident audit logging, and CI secret protection.",
        mode="enforce",
        block_level="HIGH",
        fail_closed=True,
        extra_protected_paths=(".github/workflows/**", "secrets/**", "*.tfstate", ".vault-token"),
        max_snapshots=100,
    ),
    "pci-dss": PolicyPack(
        name="pci-dss",
        summary="PCI-DSS cardholder & payment-environment protection (blocks payment/keystore secret access, strict fail-closed).",
        mode="enforce",
        block_level="HIGH",
        fail_closed=True,
        extra_protected_paths=("*payment*", "*stripe*", "*cardholder*", "*.jks", "*.keystore", "*.crt", "secrets/**"),
        max_snapshots=100,
    ),
    "research-sandbox": PolicyPack(
        name="research-sandbox",
        summary="Non-blocking audit mode with secret redaction and shadow snapshots for initial policy tuning.",
        mode="audit",
        block_level="CRITICAL",
        fail_closed=False,
        extra_protected_paths=(),
        max_snapshots=30,
    ),
}


def get_policy_pack(name: str) -> PolicyPack:
    key = name.strip().lower()
    if key not in POLICY_PACKS:
        raise ValueError(f"Unknown policy pack {name!r}. Available: {', '.join(sorted(POLICY_PACKS))}")
    return POLICY_PACKS[key]


def simulate_scenarios(
    scenarios: list[dict[str, str]],
    config: AirlockConfig,
) -> dict[str, Any]:
    """Dry-run a list of shell commands or file operations against a policy config."""
    results: list[dict[str, Any]] = []
    blocked = 0
    for item in scenarios:
        kind = item.get("kind", "command")
        if kind == "file":
            dec: PolicyDecision = evaluate_file_operation(
                item.get("path", ""),
                item.get("operation", "Read"),
                config,
            )
        else:
            dec = evaluate_shell_command(item.get("command", ""), config)
        if not dec.allowed:
            blocked += 1
        results.append(dec.to_dict())
    return {
        "mode": config.firewall.mode,
        "block_level": config.firewall.block_level,
        "total": len(results),
        "allowed": len(results) - blocked,
        "blocked": blocked,
        "results": results,
    }


def audit_mcp_config(config_path: Path) -> dict[str, Any]:
    """Score MCP server definitions in claude_desktop_config.json / .mcp.json for security risks."""
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("MCP config must be a JSON object")
    servers = raw.get("mcpServers") or raw.get("servers") or {}
    if not isinstance(servers, dict):
        raise ValueError("MCP config must contain an 'mcpServers' or 'servers' object")

    findings: list[dict[str, Any]] = []
    server_reports: list[dict[str, Any]] = []

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        command = str(cfg.get("command") or "")
        args = [str(a) for a in (cfg.get("args") or []) if a is not None]
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        url = str(cfg.get("url") or "")
        wrapped = "airlock" in Path(command).name.lower() or (args and "airlock" in args[0].lower())
        srv_findings: list[dict[str, Any]] = []

        if url and url.startswith("http://"):
            srv_findings.append({
                "rule_id": "AL-MCP-001",
                "severity": "HIGH",
                "server": name,
                "message": f"Remote MCP server '{name}' uses unencrypted HTTP ({url}).",
                "remediation": "Use HTTPS for remote MCP endpoints.",
            })

        cmd_base = Path(command).name if command else ""
        if command and not wrapped:
            srv_findings.append({
                "rule_id": "AL-MCP-002",
                "severity": "MEDIUM",
                "server": name,
                "message": f"MCP server '{name}' runs directly without 'airlock wrap' firewall & secret redaction.",
                "remediation": f"Wrap command with: airlock wrap -- {command} {' '.join(args)}".strip(),
            })
        if cmd_base and EPHEMERAL_EXEC_RE.match(cmd_base):
            if any(a in ("-y", "--yes", "-c") for a in args):
                srv_findings.append({
                    "rule_id": "AL-MCP-003",
                    "severity": "HIGH",
                    "server": name,
                    "message": f"MCP server '{name}' executes unpinned/shell command via '{cmd_base} {' '.join(args[:3])}'.",
                    "remediation": "Pin exact package version and wrap with 'airlock wrap -- ...'.",
                })

        for arg in args:
            if HIGH_PRIV_ARG_RE.search(arg):
                srv_findings.append({
                    "rule_id": "AL-MCP-004",
                    "severity": "CRITICAL",
                    "server": name,
                    "message": f"MCP server '{name}' passes high-privilege or root-scope argument '{arg}'.",
                    "remediation": "Scope MCP servers to the project directory and remove dangerous bypass flags.",
                })

        for k, v in env.items():
            val = str(v or "")
            if not val or val.startswith("${") or val.startswith("$"):
                continue
            if SECRET_VALUE_RE.search(val) or (SECRET_KEY_NAME_RE.search(str(k)) and len(val) >= 12):
                srv_findings.append({
                    "rule_id": "AL-MCP-005",
                    "severity": "CRITICAL",
                    "server": name,
                    "message": f"MCP server '{name}' stores plaintext credential in env var '{k}'.",
                    "remediation": "Reference environment variables dynamically or use a local secret manager.",
                })

        weight = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
        risk = min(100, sum(weight.get(f["severity"], 5) for f in srv_findings))
        server_reports.append({
            "name": name,
            "command": command or url,
            "wrapped_with_airlock": wrapped,
            "risk_score": risk,
            "findings": srv_findings,
        })
        findings.extend(srv_findings)

    overall = max((s["risk_score"] for s in server_reports), default=0)
    grade = "A" if overall == 0 else ("B" if overall <= 20 else ("C" if overall <= 45 else ("D" if overall <= 70 else "F")))
    return {
        "config_path": str(config_path),
        "servers_audited": len(server_reports),
        "overall_risk_score": overall,
        "grade": grade,
        "servers": server_reports,
        "findings": findings,
    }


def _sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev in ("MEDIUM", "WARN"):
        return "warning"
    return "note"


def findings_to_sarif(
    findings: list[dict[str, Any]],
    artifact_uri: str = ".airlock/audit.jsonl",
) -> dict[str, Any]:
    """Convert Airlock policy or MCP audit findings into a SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = str(f.get("rule_id") or "AL000")
        sev = str(f.get("severity") or "HIGH")
        msg = str(f.get("message") or f.get("subject") or rid)
        if rid not in rules_by_id:
            spec = RULE_CATALOG.get(rid)
            rules_by_id[rid] = {
                "id": rid,
                "shortDescription": {"text": spec.title if spec else rid},
                "help": {"text": str(f.get("remediation") or (spec.remediation if spec else "Review Airlock policy."))},
            }
        results.append({
            "ruleId": rid,
            "level": _sarif_level(sev),
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-airlock",
                        "version": __version__,
                        "informationUri": "https://github.com/joe-shenouda/agent-airlock",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def build_audit_report_html(log_file: Path, limit: int = 500) -> str:
    """Build a self-contained dark HTML audit dashboard from .airlock/audit.jsonl."""
    verification = verify_chain(log_file)
    events = read_events(log_file, limit=limit)
    blocked = sum(1 for e in events if str(e.get("action", "")).lower() == "block")
    allowed = sum(1 for e in events if str(e.get("action", "")).lower() == "allow")
    rule_counts: dict[str, int] = {}
    for ev in events:
        details = ev.get("details") or {}
        for rid in details.get("rule_ids", []) if isinstance(details, dict) else []:
            rule_counts[str(rid)] = rule_counts.get(str(rid), 0) + 1

    rule_rows = "".join(
        f"<tr><td><code>{html.escape(rid)}</code></td><td>{cnt}</td></tr>"
        for rid, cnt in sorted(rule_counts.items(), key=lambda kv: -kv[1])
    ) or '<tr><td colspan="2" class="muted">No rule hits recorded.</td></tr>'

    event_rows = "".join(
        f"<tr><td><code>{html.escape(str(e.get('ts', '')))}</code></td>"
        f"<td><span class='pill {html.escape(str(e.get('action', '')).lower())}'>{html.escape(str(e.get('action', '')))}</span></td>"
        f"<td>{html.escape(str(e.get('source', '')))}</td>"
        f"<td><code>{html.escape(str(e.get('subject', '')))}</code></td></tr>"
        for e in reversed(events)
    ) or '<tr><td colspan="4" class="muted">Audit ledger is empty.</td></tr>'

    chain_badge = (
        f"<span class='pill allow'>VERIFIED ({verification.entries_checked} entries)</span>"
        if verification.ok
        else f"<span class='pill block'>TAMPER ALERT: {html.escape(verification.error or 'invalid')}</span>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-airlock Audit Report</title>
<style>
body{{margin:0;background:#070b14;color:#e2e8f0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1040px;margin:0 auto;padding:28px 20px 60px}}
h1{{margin:0 0 6px;font-size:24px}} h2{{font-size:15px;text-transform:uppercase;letter-spacing:.08em;color:#38bdf8;margin:24px 0 10px}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0}}
.kpi{{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:12px 14px}}
.kpi span{{font-size:11px;color:#94a3b8;text-transform:uppercase;display:block}}
.kpi strong{{font-size:22px;color:#f8fafc}}
table{{width:100%;border-collapse:collapse;background:#0f172a;border:1px solid #1e293b;border-radius:8px;overflow:hidden;font-size:12.5px}}
th,td{{padding:8px 10px;border-bottom:1px solid #1e293b;text-align:left;vertical-align:top}}
th{{background:#111c33;color:#94a3b8;font-size:11px;text-transform:uppercase}}
code{{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}}
.pill{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase}}
.pill.block{{background:rgba(225,29,72,.25);color:#fda4af}}
.pill.allow{{background:rgba(16,185,129,.22);color:#6ee7b7}}
.pill.audit_only{{background:rgba(245,158,11,.22);color:#fcd34d}}
.muted{{color:#94a3b8}}
</style>
</head>
<body>
<main>
  <h1>agent-airlock Audit Dashboard</h1>
  <div class="muted">Hash-chain status: {chain_badge} &middot; Log: <code>{html.escape(str(log_file))}</code></div>
  <div class="kpis">
    <div class="kpi"><span>Total Events</span><strong>{len(events)}</strong></div>
    <div class="kpi"><span>Blocked</span><strong style="color:#fb7185">{blocked}</strong></div>
    <div class="kpi"><span>Allowed</span><strong style="color:#34d399">{allowed}</strong></div>
    <div class="kpi"><span>Distinct Rules</span><strong>{len(rule_counts)}</strong></div>
  </div>
  <h2>Rule Breakdown</h2>
  <table><thead><tr><th>Rule ID</th><th>Hits</th></tr></thead><tbody>{rule_rows}</tbody></table>
  <h2>Audit Timeline (Newest First)</h2>
  <table><thead><tr><th>Timestamp</th><th>Action</th><th>Source</th><th>Subject</th></tr></thead><tbody>{event_rows}</tbody></table>
</main>
</body>
</html>
"""
