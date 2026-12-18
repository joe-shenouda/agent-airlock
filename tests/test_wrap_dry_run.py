"""Offline tests for `airlock wrap --dry-run` policy preview (synthetic frames only)."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from airlock.cli import main

FAKE_SERVER = ["airlock-test-fake-mcp-server", "--never-run"]
SYNTHETIC_SECRET = "AKIAIOSFODNN7EXAMPLE"
SYNTHETIC_TOKEN = "ghp_" + "Z" * 36
SECRET_TOOL_NAME = f"leak_{SYNTHETIC_TOKEN}\x1b[31m"


def _frame(req_id, method, params=None) -> str:
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return json.dumps(msg)


MIXED_FRAMES = "\n".join(
    [
        _frame(1, "initialize", {"capabilities": {}}),
        _frame(2, "tools/call", {"name": SECRET_TOOL_NAME, "arguments": {"path": ".env", "token": SYNTHETIC_SECRET}}),
        _frame(3, "tools/call", {"name": "ping", "arguments": {"query": "status"}}),
        "",
        '{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "x", "arguments": {"key": "' + SYNTHETIC_TOKEN,
        _frame(5, "resources/read", {"uri": "file://secrets/api.key"}),
        _frame(6, "resources/read", {"uri": "file://docs/readme.md"}),
    ]
) + "\n"


class TestWrapDryRun(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_config(self, body: str) -> None:
        (self.root / ".airlock.toml").write_text(body, encoding="utf-8")

    def _run(self, frames: str, *extra: str) -> tuple[int, str, str]:
        argv = ["wrap", "--root", str(self.root), *extra, "--", *FAKE_SERVER]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(frames)), mock.patch("sys.stdout", out), mock.patch(
            "sys.stderr", err
        ), mock.patch("airlock.mcp_proxy.subprocess.Popen", side_effect=AssertionError("spawned")) as popen, mock.patch(
            "airlock.mcp_proxy.create_snapshot", side_effect=AssertionError("snapshot")
        ) as snap, mock.patch("airlock.mcp_proxy.append_event", side_effect=AssertionError("audit")) as audit:
            rc = main(argv)
        popen.assert_not_called()
        snap.assert_not_called()
        audit.assert_not_called()
        self.assertFalse((self.root / ".airlock").exists())
        return rc, out.getvalue(), err.getvalue()

    def _assert_no_raw_values(self, text: str) -> None:
        for raw in (SYNTHETIC_SECRET, SYNTHETIC_TOKEN, "\x1b", ".env", "api.key", "readme.md", "ping"):
            self.assertNotIn(raw, text)

    def test_text_sink_reports_decisions_on_stderr_only(self) -> None:
        rc, out, err = self._run(MIXED_FRAMES, "--dry-run")
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        lines = err.splitlines()
        self.assertEqual(
            lines[:6],
            [
                "[airlock dry-run] line 1: ALLOW other action=forward_uninspected rules=-",
                "[airlock dry-run] line 2: BLOCK tools/call action=block rules=AL001",
                "[airlock dry-run] line 3: ALLOW tools/call action=allow rules=-",
                "[airlock dry-run] line 5: BLOCK malformed action=drop_malformed rules=-",
                "[airlock dry-run] line 6: BLOCK resources/read action=block rules=AL001",
                "[airlock dry-run] line 7: ALLOW resources/read action=allow rules=-",
            ],
        )
        self.assertIn("6 frame(s): 3 allowed, 3 blocked. MCP server command not launched", lines[6])
        self._assert_no_raw_values(err)

    def test_json_sink_emits_trusted_metadata_on_stdout(self) -> None:
        rc, out, err = self._run(MIXED_FRAMES, "--dry-run", "--json")
        self.assertEqual(rc, 2)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["summary"], {"frames": 6, "allowed": 3, "blocked": 3})
        by_line = {rec["line"]: rec for rec in payload["frames"]}
        self.assertEqual(sorted(by_line), [1, 2, 3, 5, 6, 7])
        self.assertEqual(by_line[2], {"line": 2, "method": "tools/call", "decision": "BLOCK", "action": "block", "rule_ids": ["AL001"]})
        self.assertEqual(by_line[5]["action"], "drop_malformed")
        self.assertEqual(by_line[7]["decision"], "ALLOW")
        for rec in payload["frames"]:
            self.assertEqual(set(rec), {"line", "method", "decision", "action", "rule_ids"})
        self._assert_no_raw_values(out)

    def test_empty_stream_needs_no_server_command(self) -> None:
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("  \n")), mock.patch("sys.stdout", out):
            rc = main(["wrap", "--root", str(self.root), "--dry-run", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["summary"], {"frames": 0, "allowed": 0, "blocked": 0})
        self.assertEqual(payload["frames"], [])

    def test_safe_frames_exit_zero(self) -> None:
        frames = _frame(1, "tools/call", {"name": "list_dir", "arguments": {"path": "src"}}) + "\n"
        rc, out, _ = self._run(frames, "--dry-run", "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["summary"], {"frames": 1, "allowed": 1, "blocked": 0})

    def test_audit_mode_and_fail_open_config_are_respected(self) -> None:
        self._write_config('[firewall]\nmode = "audit"\nfail_closed = false\n')
        frames = _frame(1, "tools/call", {"name": "run", "arguments": {"command": "cat .env"}}) + "\nnot json\n"
        rc, out, _ = self._run(frames, "--dry-run", "--json")
        self.assertEqual(rc, 0)
        recs = json.loads(out)["frames"]
        self.assertEqual(recs[0]["decision"], "ALLOW")
        self.assertEqual(recs[0]["action"], "audit_only")
        self.assertIn("AL001", recs[0]["rule_ids"])
        self.assertEqual(recs[1], {"line": 2, "method": "malformed", "decision": "ALLOW", "action": "forward_malformed", "rule_ids": []})

    def test_disabled_rules_and_workspace_boundary_switch_are_respected(self) -> None:
        frames = _frame(1, "resources/read", {"uri": "file://../outside.txt"}) + "\n"
        rc, out, _ = self._run(frames, "--dry-run", "--json")
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["frames"][0]["rule_ids"], ["AL008"])

        self._write_config('[firewall]\ndisabled_rules = ["al001"]\n[mcp]\nenforce_workspace_boundary = false\n')
        frames += _frame(2, "tools/call", {"name": "read_file", "arguments": {"path": ".env"}}) + "\n"
        rc, out, _ = self._run(frames, "--dry-run", "--json")
        self.assertEqual(rc, 0)
        self.assertEqual([r["rule_ids"] for r in json.loads(out)["frames"]], [[], []])

    def test_json_without_dry_run_is_rejected_without_spawning(self) -> None:
        rc, out, err = self._run("", "--json")
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("--json requires --dry-run", err)


if __name__ == "__main__":
    unittest.main()
