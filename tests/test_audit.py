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
