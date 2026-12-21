"""Exercise the doctor command with synthetic workspaces and audit events."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from airlock import __version__
from airlock.audit import append_event
from airlock.cli import main


class TestDoctor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "项目"
        self.root.mkdir()
        self.log = self.root / ".airlock" / "audit.jsonl"

    def run_doctor(self, *flags):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(["doctor", "--root", str(self.root), *flags])
        return code, stdout.getvalue()

    def test_defaults_without_git(self):
        with patch("airlock.cli.shutil.which", return_value=None), \
             patch("airlock.cli.ensure_git_repo", side_effect=FileNotFoundError):
            code, output = self.run_doctor("--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output), {
            "version": __version__,
            "healthy": True,
            "workspace_root": str(self.root),
            "config": {"ok": True, "path": None, "firewall_mode": "enforce", "block_level": "HIGH"},
            "git": {"binary": None, "repo_root": None},
            "snapshots": {"enabled": True, "count": 0},
            "audit": {"path": str(self.log), "ok": True, "entries_checked": 0},
        })
        self.assertEqual(list(self.root.iterdir()), [])

    def test_custom_paths_and_counts(self):
        config = self.root / ".airlock.toml"
        config.write_text('[audit]\nlog_path = "events.jsonl"\n', encoding="utf-8")
        log = self.root / "events.jsonl"
        append_event(log, source="hook", event_type="Bash", action="allow", subject="private-input")
        with patch("airlock.cli.ensure_git_repo", return_value=self.root), \
             patch("airlock.cli.list_snapshots", return_value=[object(), object()]):
            code, output = self.run_doctor("--json")
        self.assertEqual(code, 0)
        self.assertNotIn("private-input", output)
        report = json.loads(output)
        self.assertEqual(report["config"]["path"], str(config))
        self.assertEqual(report["git"]["repo_root"], str(self.root))
        self.assertEqual(report["snapshots"]["count"], 2)
        self.assertEqual(report["audit"], {"ok": True, "path": str(log), "entries_checked": 1})

    def test_broken_audit_matches_text_exit(self):
        append_event(self.log, source="hook", event_type="Bash", action="allow", subject="hello")
        with self.log.open("a", encoding="utf-8") as f:
            f.write("bad record\n")
        code, output = self.run_doctor("--json")
        self.assertEqual(code, 1)
        report = json.loads(output)
        self.assertFalse(report["healthy"])
        self.assertFalse(report["audit"]["ok"])
        self.assertEqual(report["audit"]["entries_checked"], 1)
        text_code, text = self.run_doctor()
        self.assertEqual(text_code, code)
        self.assertIn("Audit chain    : BROKEN (1 entries)", text)

    def test_invalid_config_is_reported_without_values(self):
        (self.root / ".airlock.toml").write_text('[firewall]\nmode = "private-value"\n', encoding="utf-8")
        code, output = self.run_doctor("--json")
        self.assertEqual(code, 1)
        self.assertNotIn("private-value", output)
        report = json.loads(output)
        self.assertFalse(report["healthy"])
        self.assertFalse(report["config"]["ok"])
        self.assertIsNone(report["audit"])
