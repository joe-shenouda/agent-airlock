"""Command-line interface for agent-airlock."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from airlock import __version__
from airlock.audit import read_events, verify_chain
from airlock.config import load_config
from airlock.hooks import handle_pre_tool_use, handle_stop_hook
from airlock.installer import (
    ensure_project_scaffold,
    resolve_default_command_prefix,
    install_claude_hooks,
    install_codex_hooks,
    install_cursor_hooks,
    install_gemini_hooks,
    uninstall_hooks,
)
from airlock.mcp_proxy import preview_client_frames, run_mcp_proxy
from airlock.mcp_server import serve_stdio
from airlock.policy import evaluate_file_operation, evaluate_shell_command
from airlock.rules import RULE_CATALOG
from airlock.snapshot import (
    SnapshotError,
    create_snapshot,
    diff_snapshot,
    ensure_git_repo,
    list_snapshots,
    prune_snapshots,
    restore_snapshot,
)
from airlock.workbench import (
    POLICY_PACKS,
    audit_mcp_config,
    build_audit_report_html,
    findings_to_sarif,
    get_policy_pack,
    simulate_scenarios,
)

def _cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    targets = set(args.agent) if args.agent else {"claude", "codex"}
    scaffolded = ensure_project_scaffold(root)
    command_prefix = args.command_prefix or resolve_default_command_prefix()
    installed: list[Path] = []
    if "claude" in targets:
        installed.append(install_claude_hooks(root, command_prefix=command_prefix))
    if "codex" in targets:
        installed.append(install_codex_hooks(root, command_prefix=command_prefix))
    if "gemini" in targets:
        installed.append(install_gemini_hooks(root, command_prefix=command_prefix))
    if "cursor" in targets:
        installed.append(install_cursor_hooks(root, command_prefix=command_prefix))

    print(f"agent-airlock v{__version__} initialized in {root}")
    for p in scaffolded:
        print(f"  created/updated: {p.relative_to(root)}")
    for p in installed:
        print(f"  installed hooks: {p.relative_to(root)}")
    return 0

def _cmd_uninstall(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    touched = uninstall_hooks(root)
    if not touched:
        print("No Airlock hooks found.")
        return 0
    for p in touched:
        print(f"Removed Airlock hooks from {p.relative_to(root)}")
    return 0

def _cmd_hook(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else None
    if args.event == "pre-tool-use":
        return handle_pre_tool_use(
            workspace_root=root,
            json_output=args.json,
            enable_snapshot=not args.no_snapshot,
        )
    if args.event == "stop":
        return handle_stop_hook(workspace_root=root)
    sys.stderr.write(f"Unknown hook event: {args.event}\n")
    return 2

def _cmd_check(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).resolve())
    if args.path:
        decision = evaluate_file_operation(args.path, args.operation, config)
    else:
        decision = evaluate_shell_command(args.command or "", config)

    if args.format == "json":
        print(json.dumps(decision.to_dict(), indent=2))
    else:
        status = "ALLOW" if decision.allowed else "BLOCK"
        print(f"[{status}] ({decision.action}) {decision.subject}")
        for f in decision.findings:
            print(f"  - [{f.severity}] {f.rule_id}: {f.message}")
    return 0 if decision.allowed else 2

def _cmd_snap(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).resolve())
    try:
        snap = create_snapshot(
            config.workspace_root,
            label=args.label,
            deduplicate=not args.force,
            max_snapshots=config.snapshots.max_snapshots,
            max_untracked_file_mb=config.snapshots.max_untracked_file_mb,
        )
    except SnapshotError as exc:
        sys.stderr.write(f"Snapshot error: {exc}\n")
        return 1
    assert snap is not None
    print(f"Snapshot captured: {snap.snap_id} (tree {snap.tree_oid[:12]}) [{snap.label}]")
    return 0

def _cmd_snapshots(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    try:
        snaps = list_snapshots(root)
    except SnapshotError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
    if not snaps:
        print("No snapshots found.")
        return 0
    for idx, s in enumerate(snaps[: args.limit]):
        marker = "*" if idx == 0 else " "
        print(f"{marker} {s.snap_id}  {s.tree_oid[:10]}  {s.created_at}  {s.label}")
    return 0

def _cmd_undo(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    config = load_config(root)
    try:
        restored = restore_snapshot(
            root,
            snap_id=args.snap_id,
            save_safety_backup=not args.no_backup,
            max_untracked_file_mb=config.snapshots.max_untracked_file_mb,
        )
    except SnapshotError as exc:
        sys.stderr.write(f"Undo failed: {exc}\n")
        return 1
    print(f"Workspace restored to snapshot {restored.snap_id} [{restored.label}]")
    return 0

def _cmd_diff(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    try:
        out = diff_snapshot(root, snap_id=args.snap_id)
    except SnapshotError as exc:
        sys.stderr.write(f"Diff failed: {exc}\n")
        return 1
    print(out if out else "(No differences from snapshot)")
    return 0

def _cmd_prune(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    try:
        removed = prune_snapshots(root, keep=args.keep)
    except SnapshotError as exc:
        sys.stderr.write(f"Prune failed: {exc}\n")
        return 1
    print(f"Pruned {removed} old snapshot(s), kept newest {args.keep}.")
    return 0

def _cmd_mcp(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).resolve())
    return serve_stdio(config)

def _cmd_wrap(args: argparse.Namespace) -> int:
    cmd = list(args.server_cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if args.dry_run:
        return _wrap_dry_run(Path(args.root).resolve(), json_output=args.json)
    if args.json:
        sys.stderr.write("airlock wrap: --json requires --dry-run\n")
        return 2
    if not cmd:
        sys.stderr.write("Usage: airlock wrap -- <mcp-server-command> [args...]\n")
        return 2
    return run_mcp_proxy(cmd, workspace_root=Path(args.root).resolve())

def _wrap_dry_run(root: Path, *, json_output: bool) -> int:
    """Preview proxy decisions for stdin frames; the child MCP command is never launched."""
    config = load_config(root)
    records: list[dict[str, object]] = []
    total = blocked = 0
    for rec in preview_client_frames(sys.stdin, config):
        total += 1
        if rec["decision"] == "BLOCK":
            blocked += 1
        if json_output:
            records.append(rec)
        else:
            rules = ",".join(rec["rule_ids"]) or "-"
            sys.stderr.write(
                f"[airlock dry-run] line {rec['line']}: {rec['decision']} {rec['method']} "
                f"action={rec['action']} rules={rules}\n"
            )
    summary = {"frames": total, "allowed": total - blocked, "blocked": blocked}
    if json_output:
        print(json.dumps({"dry_run": True, "frames": records, "summary": summary}, indent=2))
    else:
        sys.stderr.write(
            f"[airlock dry-run] {summary['frames']} frame(s): {summary['allowed']} allowed, "
            f"{summary['blocked']} blocked. MCP server command not launched\n"
        )
    return 2 if blocked else 0

def _cmd_log(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).resolve())
    log_file = config.workspace_root / config.audit.log_path
    events = read_events(log_file, limit=args.limit)
    if not events:
        print("Audit log is empty.")
        return 0
    for ev in events:
        print(f"{ev['ts']}  [{ev['action']:10s}]  {ev['source']:16s}  {ev['subject']}")
    return 0

def _cmd_verify_log(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).resolve())
    log_file = config.workspace_root / config.audit.log_path
    res = verify_chain(log_file)
    if res.ok:
        print(f"OK: verified {res.entries_checked} hash-chained audit entries.")
        return 0
    sys.stderr.write(f"TAMPER DETECTED: {res.error}\n")
    return 1

def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        payload = [
            {
                "rule_id": r.rule_id,
                "severity": r.severity,
                "category": r.category,
                "title": r.title,
                "remediation": r.remediation,
            }
            for r in RULE_CATALOG.values()
        ]
        print(json.dumps(payload, indent=2))
    else:
        for r in RULE_CATALOG.values():
            print(f"{r.rule_id}  [{r.severity:8s}]  {r.category:20s}  {r.title}")
    return 0

def _cmd_doctor(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    try:
        config = load_config(root)
    except (OSError, ValueError, TypeError, AttributeError, SyntaxError):
        if not args.json:
            raise
        # Config errors can include raw values. Do not echo them or guess the log path.
        print(json.dumps({
            "version": __version__, "healthy": False, "workspace_root": str(root),
            "config": {"ok": False, "path": str(root / ".airlock.toml")},
            "git": None, "snapshots": None, "audit": None,
        }))
        return 1

    git_binary = shutil.which("git")
    try:
        repo = ensure_git_repo(root)
        count = len(list_snapshots(root))
    except (SnapshotError, OSError):
        repo = None
        count = 0

    log_file = config.workspace_root / config.audit.log_path
    try:
        res = verify_chain(log_file)
        healthy, checked = res.ok, res.entries_checked
    except (OSError, ValueError, AttributeError):
        # Unreadable data or a non-object JSON record cannot be verified.
        healthy, checked = False, None

    if args.json:
        print(json.dumps({
            "version": __version__, "healthy": healthy,
            "workspace_root": str(config.workspace_root),
            "config": {
                "ok": True,
                "path": str(config.config_file) if config.config_file else None,
                "firewall_mode": config.firewall.mode,
                "block_level": config.firewall.block_level,
            },
            "git": {"binary": git_binary, "repo_root": str(repo) if repo else None},
            "snapshots": {"enabled": config.snapshots.enabled, "count": count},
            "audit": {"path": str(log_file), "ok": healthy, "entries_checked": checked},
        }))
    else:
        print(f"agent-airlock doctor (v{__version__})")
        print(f"  Workspace root : {config.workspace_root}")
        print(f"  Config file    : {config.config_file or '(defaults)'}")
        print(f"  Firewall mode  : {config.firewall.mode} (block >= {config.firewall.block_level})")
        print(f"  git binary     : {git_binary or 'NOT FOUND (snapshots unavailable)'}")
        if repo:
            print(f"  Git repository : {repo} ({count} shadow snapshot(s))")
        else:
            print("  Git repository : NOT A GIT REPO (snapshots disabled)")
        entries = checked if checked is not None else "unknown"
        print(f"  Audit chain    : {'OK' if healthy else 'BROKEN'} ({entries} entries)")
    return 0 if healthy else 1

def _cmd_pack(args: argparse.Namespace) -> int:
    if args.pack_action == "list":
        for p in POLICY_PACKS.values():
            print(f"{p.name:18s}  mode={p.mode:7s}  block>={p.block_level:8s}  {p.summary}")
        return 0
    if not args.name:
        sys.stderr.write("Usage: airlock pack show|apply <strict-prod|soc2|pci-dss|research-sandbox>\n")
        return 2
    try:
        pack = get_policy_pack(args.name)
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    toml_text = pack.render_toml()
    if args.pack_action == "show":
        print(toml_text)
        return 0
    root = Path(args.root).resolve()
    target = root / ".airlock.toml"
    target.write_text(toml_text, encoding="utf-8")
    print(f"Applied policy pack '{pack.name}' -> {target}")
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    config = get_policy_pack(args.pack).to_config(root) if args.pack else load_config(root)
    scenarios: list[dict[str, str]] = []
    for c in args.command or []:
        scenarios.append({"kind": "command", "command": c})
    for p in args.path or []:
        scenarios.append({"kind": "file", "path": p, "operation": args.operation})
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("FILE:"):
                scenarios.append({"kind": "file", "path": s[5:].strip(), "operation": args.operation})
            else:
                scenarios.append({"kind": "command", "command": s})
    if not scenarios:
        sys.stderr.write("airlock simulate: provide --command, --path, or --file\n")
        return 2

    report = simulate_scenarios(scenarios, config)
    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "sarif":
        all_findings: list[dict[str, object]] = []
        for r in report["results"]:
            for f in r["findings"]:
                all_findings.append({**f, "subject": r["subject"]})
        print(json.dumps(findings_to_sarif(all_findings, artifact_uri=".airlock.toml"), indent=2))
    else:
        print(f"Simulation ({report['mode']}, block>={report['block_level']}): {report['allowed']}/{report['total']} allowed, {report['blocked']} blocked")
        for r in report["results"]:
            tag = "ALLOW" if r["allowed"] else "BLOCK"
            print(f"  [{tag}] {r['subject']}")
            for f in r["findings"]:
                print(f"      - [{f['severity']}] {f['rule_id']}: {f['message']}")
    return 2 if report["blocked"] > 0 else 0


def _cmd_audit_mcp(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).resolve()
    try:
        report = audit_mcp_config(cfg_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"MCP audit error: {exc}\n")
        return 1

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "sarif":
        print(json.dumps(findings_to_sarif(report["findings"], artifact_uri=cfg_path.name), indent=2))
    else:
        print(f"MCP Config Audit: {cfg_path.name}  |  Servers: {report['servers_audited']}  |  Risk: {report['overall_risk_score']}/100 (Grade {report['grade']})")
        for srv in report["servers"]:
            print(f"  - {srv['name']}: risk={srv['risk_score']}/100 wrapped={srv['wrapped_with_airlock']}")
            for f in srv["findings"]:
                print(f"      [{f['severity']}] {f['rule_id']}: {f['message']}")
                print(f"         Fix: {f['remediation']}")
    has_high = any(f["severity"] in ("CRITICAL", "HIGH") for f in report["findings"])
    return 2 if has_high else 0


def _cmd_report(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).resolve())
    log_file = config.workspace_root / config.audit.log_path
    if args.format == "html":
        output = build_audit_report_html(log_file, limit=args.limit)
    elif args.format == "sarif":
        events = read_events(log_file, limit=args.limit)
        findings = []
        for ev in events:
            if str(ev.get("action", "")).lower() != "block":
                continue
            details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
            rids = details.get("rule_ids") or ["AL000"]
            for rid in rids:
                findings.append({
                    "rule_id": str(rid),
                    "severity": "HIGH",
                    "message": f"Blocked {ev.get('source', 'agent')} action: {ev.get('subject', '')}",
                })
        output = json.dumps(findings_to_sarif(findings, artifact_uri=config.audit.log_path), indent=2)
    else:
        events = read_events(log_file, limit=args.limit)
        ver = verify_chain(log_file)
        output = json.dumps({"verified": ver.ok, "entries_checked": ver.entries_checked, "events": events}, indent=2)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print(f"Wrote {args.format.upper()} audit report -> {args.out}")
    else:
        print(output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock",
        description="Local Agent Firewall, Stdio MCP Proxy & Instant Shadow Time-Machine.",
    )
    parser.add_argument("--version", action="version", version=f"agent-airlock {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_init = sub.add_parser("init", help="Install Airlock hooks and scaffold .airlock.toml")
    p_init.add_argument("--root", default=".")
    p_init.add_argument("--agent", action="append", choices=["claude", "codex", "gemini", "cursor"])
    p_init.add_argument("--command-prefix", default=None, help="Override the airlock executable prefix written into hooks")
    p_init.set_defaults(func=_cmd_init)

    p_un = sub.add_parser("uninstall", help="Remove Airlock hooks from .claude, .codex, .gemini, and .cursor")
    p_un.add_argument("--root", default=".")
    p_un.set_defaults(func=_cmd_uninstall)

    p_hook = sub.add_parser("hook", help="Internal entrypoint invoked by coding agent hooks")
    p_hook.add_argument("event", choices=["pre-tool-use", "stop"])
    p_hook.add_argument("--root", default=None)
    p_hook.add_argument("--json", action="store_true", help="Emit structured JSON deny instead of exit 2")
    p_hook.add_argument("--no-snapshot", action="store_true")
    p_hook.set_defaults(func=_cmd_hook)

    p_chk = sub.add_parser("check", help="Dry-run a shell command or file path against firewall rules")
    p_chk.add_argument("command", nargs="?", default=None)
    p_chk.add_argument("--path", default=None)
    p_chk.add_argument("--operation", default="Read")
    p_chk.add_argument("--root", default=".")
    p_chk.add_argument("--format", choices=["text", "json"], default="text")
    p_chk.set_defaults(func=_cmd_check)

    p_pack = sub.add_parser("pack", help="List, preview, or apply compliance policy packs (strict-prod, soc2, pci-dss, research-sandbox)")
    p_pack.add_argument("pack_action", choices=["list", "show", "apply"])
    p_pack.add_argument("name", nargs="?", default=None)
    p_pack.add_argument("--root", default=".")
    p_pack.set_defaults(func=_cmd_pack)

    p_sim = sub.add_parser("simulate", help="Simulate commands or file ops against a policy pack or .airlock.toml")
    p_sim.add_argument("--pack", choices=sorted(POLICY_PACKS.keys()), default=None)
    p_sim.add_argument("--command", action="append", default=[])
    p_sim.add_argument("--path", action="append", default=[])
    p_sim.add_argument("--operation", default="Read")
    p_sim.add_argument("--file", default=None, help="Newline-delimited scenario file (prefix FILE: for paths)")
    p_sim.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_sim.add_argument("--root", default=".")
    p_sim.set_defaults(func=_cmd_simulate)

    p_amcp = sub.add_parser("audit-mcp", help="Audit an MCP config file (claude_desktop_config.json / .mcp.json) for risk & leaked secrets")
    p_amcp.add_argument("config", help="Path to MCP JSON configuration file")
    p_amcp.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_amcp.set_defaults(func=_cmd_audit_mcp)

    p_rep = sub.add_parser("report", help="Export the hash-chained audit ledger as HTML dashboard, SARIF 2.1, or JSON")
    p_rep.add_argument("--format", choices=["html", "sarif", "json"], default="html")
    p_rep.add_argument("--limit", type=int, default=500)
    p_rep.add_argument("--out", default=None, help="Write report to file path instead of stdout")
    p_rep.add_argument("--root", default=".")
    p_rep.set_defaults(func=_cmd_report)

    p_snap = sub.add_parser("snap", help="Capture a manual hidden Git shadow snapshot")
    p_snap.add_argument("--label", default="manual")
    p_snap.add_argument("--force", action="store_true")
    p_snap.add_argument("--root", default=".")
    p_snap.set_defaults(func=_cmd_snap)

    p_snaps = sub.add_parser("snapshots", help="List available shadow snapshots")
    p_snaps.add_argument("--limit", type=int, default=20)
    p_snaps.add_argument("--root", default=".")
    p_snaps.set_defaults(func=_cmd_snapshots)

    p_undo = sub.add_parser("undo", help="Restore workspace to the latest or specified shadow snapshot")
    p_undo.add_argument("snap_id", nargs="?", default=None)
    p_undo.add_argument("--no-backup", action="store_true")
    p_undo.add_argument("--root", default=".")
    p_undo.set_defaults(func=_cmd_undo)

    p_diff = sub.add_parser("diff", help="Show diff between working tree and a shadow snapshot")
    p_diff.add_argument("snap_id", nargs="?", default=None)
    p_diff.add_argument("--root", default=".")
    p_diff.set_defaults(func=_cmd_diff)

    p_prune = sub.add_parser("prune", help="Delete older shadow snapshots")
    p_prune.add_argument("--keep", type=int, default=10)
    p_prune.add_argument("--root", default=".")
    p_prune.set_defaults(func=_cmd_prune)

    p_mcp = sub.add_parser("mcp", help="Run the read-only stdio MCP server exposing policy inspection tools")
    p_mcp.add_argument("--root", default=".")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_wrap = sub.add_parser("wrap", help="Wrap any local stdio MCP server with firewall + secret redaction")
    p_wrap.add_argument("--root", default=".")
    p_wrap.add_argument(
        "--dry-run",
        action="store_true",
        help="Evaluate newline-delimited JSON-RPC frames from stdin without launching the server",
    )
    p_wrap.add_argument("--json", action="store_true", help="With --dry-run, print decisions as JSON on stdout")
    p_wrap.add_argument("server_cmd", nargs=argparse.REMAINDER)
    p_wrap.set_defaults(func=_cmd_wrap)

    p_log = sub.add_parser("log", help="Display recent audit ledger events")
    p_log.add_argument("--limit", type=int, default=30)
    p_log.add_argument("--root", default=".")
    p_log.set_defaults(func=_cmd_log)

    p_vlog = sub.add_parser("verify-log", help="Verify SHA-256 integrity of .airlock/audit.jsonl")
    p_vlog.add_argument("--root", default=".")
    p_vlog.set_defaults(func=_cmd_verify_log)

    p_rules = sub.add_parser("rules", help="List all deterministic firewall rules (AL001-AL015)")
    p_rules.add_argument("--format", choices=["text", "json"], default="text")
    p_rules.set_defaults(func=_cmd_rules)

    p_doc = sub.add_parser("doctor", help="Diagnose Airlock installation, Git repo, and audit integrity")
    p_doc.add_argument("--root", default=".")
    p_doc.add_argument("--json", action="store_true", help="Print a JSON health report")
    p_doc.set_defaults(func=_cmd_doctor)

    return parser

def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
