"""Unit tests for the SHA-256 hash-chained tamper-evident audit ledger."""

import tempfile
import unittest
from pathlib import Path

from airlock.audit import append_event, read_events, verify_chain

class TestAuditLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / ".airlock" / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_chain_verifies(self) -> None:
        append_event(self.log, source="hook", event_type="Bash", action="allow", subject="pytest")
        append_event(self.log, source="hook", event_type="Bash", action="block", subject="cat .env")
        append_event(self.log, source="mcp", event_type="tools/call", action="redacted", subject="id:2")

        res = verify_chain(self.log)
        self.assertTrue(res.ok)
        self.assertEqual(res.entries_checked, 3)
        self.assertEqual(len(read_events(self.log)), 3)

    def test_detects_single_character_tampering(self) -> None:
        append_event(self.log, source="hook", event_type="Bash", action="block", subject="cat .env")
        append_event(self.log, source="hook", event_type="Bash", action="allow", subject="git status")

        raw = self.log.read_text(encoding="utf-8")
        self.log.write_text(raw.replace('"action": "block"', '"action": "allow"', 1), encoding="utf-8")

        res = verify_chain(self.log)
        self.assertFalse(res.ok)
        self.assertIn("hash mismatch", res.error or "")

    def test_detects_tail_deletion_via_head_anchor(self) -> None:
        for idx in range(3):
            append_event(
                self.log,
                source="hook",
                event_type="Bash",
                action="allow",
                subject=f"event-{idx}",
            )

        lines = self.log.read_text(encoding="utf-8").splitlines()
        self.log.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")

        res = verify_chain(self.log)
        self.assertFalse(res.ok)
        self.assertEqual(res.entries_checked, 2)
        self.assertIn("anchor", res.error or "")

    def test_detects_whole_log_deletion_while_anchor_remains(self) -> None:
        append_event(self.log, source="hook", event_type="Bash", action="allow", subject="only")
        self.log.unlink()

        res = verify_chain(self.log)
        self.assertFalse(res.ok)
        self.assertIn("missing", res.error or "")

    def test_concurrent_appends_keep_chain_and_anchor_consistent(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        def add(i: int) -> None:
            append_event(
                self.log,
                source="mcp",
                event_type="tools/call",
                action="redacted",
                subject=f"id:{i}",
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(add, range(40)))

        res = verify_chain(self.log)
        self.assertTrue(res.ok, res.error)
        self.assertEqual(res.entries_checked, 40)
        self.assertEqual(len(read_events(self.log, limit=0)), 40)

    def test_write_anchor_retries_transient_permission_error(self) -> None:
        from unittest import mock

        original_replace = Path.replace
        calls = {"count": 0}

        def flaky_replace(self_path, target):
            calls["count"] += 1
            if calls["count"] == 1:
                raise PermissionError(13, "file locked", str(self_path))
            return original_replace(self_path, target)

        with mock.patch.object(Path, "replace", flaky_replace):
            append_event(self.log, source="hook", event_type="Bash", action="block", subject="cat .env")

        self.assertEqual(calls["count"], 2)
        self.assertTrue(verify_chain(self.log).ok)
