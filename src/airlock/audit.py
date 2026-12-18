"""Tamper-evident SHA-256 hash-chained JSONL audit log."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64

@dataclass(frozen=True)
class AuditVerification:
    ok: bool
    entries_checked: int
    error: str | None = None

def _compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(f"{prev_hash}\n{canonical}".encode("utf-8")).hexdigest()

def _read_last_hash(log_file: Path) -> str:
    if not log_file.is_file():
        return GENESIS_HASH
    last_line = ""
    with log_file.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                last_line = stripped
    if not last_line:
        return GENESIS_HASH
    try:
        record = json.loads(last_line)
        return str(record.get("entry_hash", GENESIS_HASH))
    except json.JSONDecodeError:
        return GENESIS_HASH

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
    log_file.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = _read_last_hash(log_file)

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

    return AuditVerification(ok=True, entries_checked=count)
