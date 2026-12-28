"""Tamper-evident SHA-256 hash-chained JSONL audit log."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
_APPEND_LOCK = threading.Lock()

@dataclass(frozen=True)
class AuditVerification:
    ok: bool
    entries_checked: int
    error: str | None = None

def _compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(f"{prev_hash}\n{canonical}".encode("utf-8")).hexdigest()

def _chain_tail(log_file: Path) -> tuple[int, str]:
    """Return (non-empty record count, last entry hash or GENESIS_HASH)."""
    if not log_file.is_file():
        return 0, GENESIS_HASH
    count = 0
    last_hash = GENESIS_HASH
    with log_file.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            count += 1
            try:
                record = json.loads(stripped)
                last_hash = str(record.get("entry_hash", GENESIS_HASH))
            except json.JSONDecodeError:
                last_hash = GENESIS_HASH
    return count, last_hash

def _anchor_path(log_file: Path) -> Path:
    return log_file.with_name(log_file.name + ".head")

def _write_anchor(log_file: Path, entries: int, entry_hash: str) -> None:
    anchor = _anchor_path(log_file)
    anchor.parent.mkdir(parents=True, exist_ok=True)
    # One unique temp file per writer: concurrent appends must never race on a shared .tmp path.
    tmp = anchor.with_name(f"{anchor.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    payload = json.dumps({"entries": entries, "entry_hash": entry_hash}, sort_keys=True) + "\n"
    # On Windows a just-written file can be briefly locked (WinError 32); retry the atomic replace.
    for attempt in range(6):
        try:
            tmp.write_text(payload, encoding="utf-8")
            tmp.replace(anchor)
            return
        except PermissionError:
            if attempt == 5:
                raise
            time.sleep(0.02 * (attempt + 1))

def _read_anchor(log_file: Path) -> dict[str, Any] | None:
    anchor = _anchor_path(log_file)
    if not anchor.is_file():
        return None
    try:
        data = json.loads(anchor.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}

def append_event(
    log_file: Path,
    *,
    source: str,
    event_type: str,
    action: str,
    subject: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a hash-chained event to the local audit ledger."""
    with _APPEND_LOCK:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        prev_count, prev_hash = _chain_tail(log_file)

        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "source": source,
            "event_type": event_type,
            "action": action,
            "subject": subject[:300],
            "details": details or {},
        }
        entry_hash = _compute_entry_hash(prev_hash, payload)
        record = {
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            **payload,
        }

        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
        _write_anchor(log_file, prev_count + 1, entry_hash)
        return record

def read_events(log_file: Path, limit: int = 50) -> list[dict[str, Any]]:
    if not log_file.is_file():
        return []
    records: list[dict[str, Any]] = []
    with log_file.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                records.append(json.loads(stripped))
    return records[-limit:] if limit > 0 else records

def verify_chain(log_file: Path) -> AuditVerification:
    """Recompute every SHA-256 link in the audit log to detect deletions or tampering."""
    if not log_file.is_file():
        anchor = _read_anchor(log_file)
        if anchor is not None and anchor.get("entries", 0) != 0:
            return AuditVerification(
                ok=False,
                entries_checked=0,
                error="Audit log is missing but its head anchor expects entries",
            )
        return AuditVerification(ok=True, entries_checked=0)

    expected_prev = GENESIS_HASH
    count = 0

    with log_file.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return AuditVerification(
                    ok=False,
                    entries_checked=count,
                    error=f"Line {line_no}: invalid JSON ({exc})",
                )

            if record.get("prev_hash") != expected_prev:
                return AuditVerification(
                    ok=False,
                    entries_checked=count,
                    error=f"Line {line_no}: broken chain (expected prev_hash={expected_prev[:12]}...)",
                )

            payload = {
                k: v
                for k, v in record.items()
                if k not in ("prev_hash", "entry_hash")
            }
            recomputed = _compute_entry_hash(expected_prev, payload)
            if record.get("entry_hash") != recomputed:
                return AuditVerification(
                    ok=False,
                    entries_checked=count,
                    error=f"Line {line_no}: hash mismatch (entry modified after write)",
                )

            expected_prev = recomputed
            count += 1

    anchor = _read_anchor(log_file)
    if anchor is None:
        if count > 0:
            return AuditVerification(
                ok=False,
                entries_checked=count,
                error=f"Missing audit head anchor for {count} entries (log truncated or anchor removed)",
            )
        return AuditVerification(ok=True, entries_checked=count)

    anchor_entries = anchor.get("entries")
    anchor_hash = anchor.get("entry_hash")
    if anchor_entries != count or anchor_hash != expected_prev:
        return AuditVerification(
            ok=False,
            entries_checked=count,
            error=(
                "Audit head anchor mismatch: log has "
                f"{count} entries ending in {expected_prev[:12]}..., anchor expects "
                f"{anchor_entries} entries ending in {str(anchor_hash)[:12]}... "
                "(tail deleted or log truncated)"
            ),
        )
    return AuditVerification(ok=True, entries_checked=count)
