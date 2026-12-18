"""Hidden Git Shadow Time-Machine: sub-100ms shell-safe snapshots without touching HEAD."""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

REF_PREFIX = "refs/airlock/snapshots/"

class SnapshotError(RuntimeError):
    """Raised when a Git shadow snapshot operation cannot complete safely."""

@dataclass(frozen=True)
class SnapshotMeta:
    snap_id: str
    ref_name: str
    commit_oid: str
    tree_oid: str
    created_at: str
    label: str

RunGitFn = Callable[..., subprocess.CompletedProcess[str]]

def _default_run_git(
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=merged_env,
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
    )

def _git_checked(
    args: list[str],
    *,
    cwd: Path,
    run_git: RunGitFn,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> str:
    proc = run_git(args, cwd=cwd, env=env, input_text=input_text)
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        raise SnapshotError(f"git {' '.join(args)} failed (rc={proc.returncode}): {stderr}")
    return proc.stdout.strip()

def ensure_git_repo(workspace_root: Path, run_git: RunGitFn = _default_run_git) -> Path:
    top = _git_checked(["rev-parse", "--show-toplevel"], cwd=workspace_root, run_git=run_git)
    return Path(top).resolve()

def list_snapshots(
    workspace_root: Path,
    *,
    run_git: RunGitFn = _default_run_git,
) -> list[SnapshotMeta]:
    """Return all shadow snapshots sorted newest-first."""
    repo_root = ensure_git_repo(workspace_root, run_git=run_git)
    out = _git_checked(
        [
            "for-each-ref",
            "--sort=-committerdate",
            "--format=%(refname)\t%(objectname)\t%(tree)\t%(committerdate:iso-strict)\t%(subject)",
            REF_PREFIX,
        ],
        cwd=repo_root,
        run_git=run_git,
    )
    if not out:
        return []

    items: list[SnapshotMeta] = []
    for line in out.splitlines():
        parts = line.split("\t", 4)
        if len(parts) < 5:
            continue
        ref_name, commit_oid, tree_oid, created_at, label = parts
        snap_id = ref_name[len(REF_PREFIX):] if ref_name.startswith(REF_PREFIX) else ref_name
        items.append(
            SnapshotMeta(
                snap_id=snap_id,
                ref_name=ref_name,
                commit_oid=commit_oid,
                tree_oid=tree_oid,
                created_at=created_at,
                label=label,
            )
        )
    return items

def create_snapshot(
    workspace_root: Path,
    *,
    label: str = "pre-tool",
    deduplicate: bool = True,
    max_snapshots: int = 50,
    max_untracked_file_mb: int = 25,
    run_git: RunGitFn = _default_run_git,
) -> SnapshotMeta | None:
    """Capture tracked + untracked workspace state into refs/airlock/snapshots/<id>."""
    repo_root = ensure_git_repo(workspace_root, run_git=run_git)

    fd, tmp_index = tempfile.mkstemp(prefix="airlock-index-")
    os.close(fd)
    os.unlink(tmp_index)

    try:
        idx_env = {
            "GIT_INDEX_FILE": tmp_index,
            "GIT_AUTHOR_NAME": "agent-airlock",
            "GIT_AUTHOR_EMAIL": "airlock@local",
            "GIT_COMMITTER_NAME": "agent-airlock",
            "GIT_COMMITTER_EMAIL": "airlock@local",
        }

        oversized_untracked: list[str] = []
        if max_untracked_file_mb > 0:
            ls_proc = run_git(
                ["ls-files", "--others", "--exclude-standard", "-z"],
                cwd=repo_root,
            )
            limit_bytes = max_untracked_file_mb * 1024 * 1024
            if ls_proc.returncode == 0:
                for rel in ls_proc.stdout.split("\0"):
                    if not rel:
                        continue
                    try:
                        size = (repo_root / rel).lstat().st_size
                    except OSError:
                        continue
                    if size > limit_bytes:
                        oversized_untracked.append(rel)

        _git_checked(
            ["add", "-A", "--", ".", ":(exclude).airlock"],
            cwd=repo_root,
            run_git=run_git,
            env=idx_env,
        )
        for rel in oversized_untracked:
            _git_checked(
                ["rm", "--cached", "--ignore-unmatch", "--", f":(literal){rel}"],
                cwd=repo_root,
                run_git=run_git,
                env=idx_env,
            )
        tree_oid = _git_checked(["write-tree"], cwd=repo_root, run_git=run_git, env=idx_env)

        existing = list_snapshots(repo_root, run_git=run_git)
        if deduplicate and existing and existing[0].tree_oid == tree_oid:
            return existing[0]

        commit_args = ["commit-tree", tree_oid, "-m", label]
        if existing:
            commit_args.extend(["-p", existing[0].commit_oid])
        commit_oid = _git_checked(commit_args, cwd=repo_root, run_git=run_git, env=idx_env)

        now = datetime.now(timezone.utc)
        snap_id = now.strftime("%Y%m%dT%H%M%S_%fZ")
        ref_name = f"{REF_PREFIX}{snap_id}"
        _git_checked(
            ["update-ref", ref_name, commit_oid],
            cwd=repo_root,
            run_git=run_git,
        )

        if max_snapshots > 0 and len(existing) + 1 > max_snapshots:
            for stale in existing[max_snapshots - 1 :]:
                run_git(["update-ref", "-d", stale.ref_name], cwd=repo_root)

        return SnapshotMeta(
            snap_id=snap_id,
            ref_name=ref_name,
            commit_oid=commit_oid,
            tree_oid=tree_oid,
            created_at=now.isoformat(timespec="seconds"),
            label=label,
        )
    finally:
        if os.path.exists(tmp_index):
            os.unlink(tmp_index)

def restore_snapshot(
    workspace_root: Path,
    *,
    snap_id: str | None = None,
    save_safety_backup: bool = True,
    max_untracked_file_mb: int = 25,
    run_git: RunGitFn = _default_run_git,
) -> SnapshotMeta:
    """Restore the working tree to a shadow snapshot without mutating HEAD or .git/index."""
    repo_root = ensure_git_repo(workspace_root, run_git=run_git)
    snaps = list_snapshots(repo_root, run_git=run_git)
    if not snaps:
        raise SnapshotError("No Airlock snapshots found in this repository.")

    target: SnapshotMeta | None = None
    if snap_id is None:
        target = snaps[0]
    else:
        for s in snaps:
            if s.snap_id == snap_id or s.snap_id.startswith(snap_id):
                target = s
                break
        if target is None:
            raise SnapshotError(f"Snapshot not found: {snap_id}")

    if save_safety_backup:
        create_snapshot(
            repo_root,
            label=f"pre-undo->{target.snap_id}",
            deduplicate=True,
            max_untracked_file_mb=max_untracked_file_mb,
            run_git=run_git,
        )

    snap_files_out = _git_checked(
        ["ls-tree", "-r", "--name-only", target.tree_oid],
        cwd=repo_root,
        run_git=run_git,
    )
    snap_files = set(snap_files_out.splitlines()) if snap_files_out else set()

    current_tracked = _git_checked(["ls-files"], cwd=repo_root, run_git=run_git)
    current_untracked = _git_checked(
        ["ls-files", "--others", "--exclude-standard"],
        cwd=repo_root,
        run_git=run_git,
    )
    current_files = set(current_tracked.splitlines()) | set(current_untracked.splitlines())

    fd, tmp_index = tempfile.mkstemp(prefix="airlock-restore-")
    os.close(fd)
    os.unlink(tmp_index)
    try:
        idx_env = {"GIT_INDEX_FILE": tmp_index}
        _git_checked(["read-tree", target.tree_oid], cwd=repo_root, run_git=run_git, env=idx_env)
        _git_checked(["checkout-index", "-a", "-f"], cwd=repo_root, run_git=run_git, env=idx_env)
    finally:
        if os.path.exists(tmp_index):
            os.unlink(tmp_index)

    to_remove = current_files - snap_files
    for rel in sorted(to_remove):
        if not rel or rel == ".airlock" or rel.startswith(".airlock/"):
            continue
        victim = (repo_root / rel).resolve()
        try:
            victim.relative_to(repo_root)
        except ValueError:
            continue
        if victim.is_file() or victim.is_symlink():
            victim.unlink(missing_ok=True)

    return target

def diff_snapshot(
    workspace_root: Path,
    *,
    snap_id: str | None = None,
    run_git: RunGitFn = _default_run_git,
) -> str:
    """Return a unified diff between a shadow snapshot and the current working tree."""
    repo_root = ensure_git_repo(workspace_root, run_git=run_git)
    snaps = list_snapshots(repo_root, run_git=run_git)
    if not snaps:
        raise SnapshotError("No Airlock snapshots found.")
    target = snaps[0] if snap_id is None else next(
        (s for s in snaps if s.snap_id == snap_id or s.snap_id.startswith(snap_id)),
        None,
    )
    if target is None:
        raise SnapshotError(f"Snapshot not found: {snap_id}")

    fd, tmp_index = tempfile.mkstemp(prefix="airlock-diff-")
    os.close(fd)
    os.unlink(tmp_index)
    try:
        idx_env = {"GIT_INDEX_FILE": tmp_index}
        _git_checked(
            ["add", "-A", "--", ".", ":(exclude).airlock"],
            cwd=repo_root,
            run_git=run_git,
            env=idx_env,
        )
        current_tree = _git_checked(["write-tree"], cwd=repo_root, run_git=run_git, env=idx_env)
    finally:
        if os.path.exists(tmp_index):
            os.unlink(tmp_index)

    return _git_checked(["diff", target.tree_oid, current_tree], cwd=repo_root, run_git=run_git)

def prune_snapshots(
    workspace_root: Path,
    *,
    keep: int = 10,
    run_git: RunGitFn = _default_run_git,
) -> int:
    """Delete older shadow snapshots, retaining the newest `keep` entries."""
    repo_root = ensure_git_repo(workspace_root, run_git=run_git)
    snaps = list_snapshots(repo_root, run_git=run_git)
    removed = 0
    for stale in snaps[max(0, keep) :]:
        proc = run_git(["update-ref", "-d", stale.ref_name], cwd=repo_root)
        if proc.returncode == 0:
            removed += 1
    return removed
