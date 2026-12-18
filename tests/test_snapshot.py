"""Unit & live Git end-to-end tests for the Hidden Shadow Time-Machine."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from airlock.snapshot import REF_PREFIX, create_snapshot, diff_snapshot, restore_snapshot

class TestShadowSnapshotEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_plumbing_sequence_uses_isolated_index_and_shadow_refs(self) -> None:
        calls: list[tuple[list[str], dict[str, str] | None]] = []

        def fake_git(args, *, cwd, env=None, input_text=None):
            calls.append((list(args), dict(env) if env else None))
            cmd = args[0]
            if cmd == "rev-parse":
                return subprocess.CompletedProcess(args, 0, str(self.root) + "\n", "")
            if cmd == "write-tree":
                return subprocess.CompletedProcess(args, 0, "aaaa1111bbbb2222cccc3333dddd4444eeee5555\n", "")
            if cmd == "commit-tree":
                return subprocess.CompletedProcess(args, 0, "9999888877776666555544443333222211110000\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        snap = create_snapshot(self.root, label="pre:Bash", run_git=fake_git)
        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertTrue(snap.ref_name.startswith(REF_PREFIX))

        add_call = next(c for c in calls if c[0][0] == "add")
        self.assertIn("GIT_INDEX_FILE", add_call[1] or {})
        self.assertIn(":(exclude).airlock", add_call[0])

    @unittest.skipUnless(shutil.which("git"), "Live git binary required for end-to-end rollback test")
    def test_live_git_end_to_end_bash_damage_undo(self) -> None:
        subprocess.run(["git", "init"], cwd=self.root, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@local"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.root, check=True)

        app = self.root / "app.py"
        app.write_text("print('v1')\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.root, check=True, capture_output=True)

        notes = self.root / "notes.txt"
        notes.write_text("important unsaved work\n", encoding="utf-8")
        snap = create_snapshot(self.root, label="pre:Bash")
        self.assertIsNotNone(snap)

        # Simulate destructive shell command deleting tracked+untracked and adding junk
        app.unlink()
        notes.write_text("CORRUPTED\n", encoding="utf-8")
        junk = self.root / "bad_output.tmp"
        junk.write_text("junk", encoding="utf-8")

        restore_snapshot(self.root, snap_id=snap.snap_id)
        self.assertEqual(app.read_text(encoding="utf-8"), "print('v1')\n")
        self.assertEqual(notes.read_text(encoding="utf-8"), "important unsaved work\n")
        self.assertFalse(junk.exists())

        log_count = subprocess.check_output(
            ["git", "rev-list", "--count", "HEAD"], cwd=self.root, text=True
        ).strip()
        self.assertEqual(log_count, "1")

    @unittest.skipUnless(shutil.which("git"), "Live git binary required")
    def test_diff_includes_untracked_changes_without_false_deletions(self) -> None:
        subprocess.run(["git", "init"], cwd=self.root, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@local"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.root, check=True)

        app = self.root / "app.py"
        app.write_text("print('v1')\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.root, check=True, capture_output=True)

        notes = self.root / "notes.txt"
        notes.write_text("untracked but unchanged\n", encoding="utf-8")
        snap = create_snapshot(self.root, label="pre:Bash")
        self.assertIsNotNone(snap)

        app.write_text("print('v2')\n", encoding="utf-8")
        junk = self.root / "junk.tmp"
        junk.write_text("junk\n", encoding="utf-8")

        out = diff_snapshot(self.root)
        self.assertIn("app.py", out)
        self.assertIn("junk.tmp", out)
        self.assertNotIn("notes.txt", out)
        self.assertIn("-print('v1')", out)
        self.assertIn("+print('v2')", out)

    @unittest.skipUnless(shutil.which("git"), "Live git binary required")
    def test_oversized_untracked_file_is_excluded_from_snapshot(self) -> None:
        subprocess.run(["git", "init"], cwd=self.root, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@local"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.root, check=True)

        (self.root / "small.txt").write_text("ok\n", encoding="utf-8")
        big = self.root / "big.bin"
        big.write_bytes(b"x" * (1024 * 1024 + 1))

        snap = create_snapshot(self.root, label="size-limit", max_untracked_file_mb=1)
        self.assertIsNotNone(snap)
        assert snap is not None
        tree = subprocess.check_output(
            ["git", "ls-tree", "-r", "--name-only", snap.tree_oid],
            cwd=self.root,
            text=True,
        ).splitlines()
        self.assertIn("small.txt", tree)
        self.assertNotIn("big.bin", tree)
        self.assertTrue(big.exists())
