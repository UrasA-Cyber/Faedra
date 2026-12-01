# Uras AKAS | urasakas.com
"""Append-only, hash-linked local audit journal with tamper verification."""
from __future__ import annotations
import hashlib, json, os, threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_LOCK = threading.RLock()
GENESIS = "0" * 64


def _canonical(event: dict[str, Any]) -> bytes:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def append_event(path: str | Path, *, actor: str, action: str, resource: str, outcome: str = "success", metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    """Append only when the existing journal is structurally and cryptographically valid."""
    if not actor.strip() or not action.strip() or not resource.strip():
        raise ValueError("actor, action and resource are required")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        verification = verify_chain(target)
        if not verification["valid"]:
            raise ValueError(f"Cannot append to invalid audit journal: {verification['error']}")
        previous = verification["head_hash"]
        sequence = verification["records_checked"] + 1
        event = {
            "sequence": sequence,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "metadata": metadata or {},
            "previous_hash": previous,
        }
        event["event_hash"] = hashlib.sha256(_canonical(event)).hexdigest()
        with target.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return event


def verify_chain(path: str | Path) -> dict[str, Any]:
    target = Path(path); previous = GENESIS; checked = 0; error = None
    if not target.exists(): return {"valid": True, "records_checked": 0, "head_hash": GENESIS, "error": None}
    with _LOCK:
        for line_no, line in enumerate(target.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip(): continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                error = f"malformed_json_at_line_{line_no}"; break
            if not isinstance(event, dict):
                error = f"invalid_record_type_at_line_{line_no}"; break
            supplied = event.pop("event_hash", None)
            sequence = event.get("sequence")
            if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence != checked + 1:
                error = f"sequence_mismatch_at_line_{line_no}"; break
            if event.get("previous_hash") != previous:
                error = f"chain_link_mismatch_at_line_{line_no}"; break
            expected = hashlib.sha256(_canonical(event)).hexdigest()
            if supplied != expected:
                error = f"event_hash_mismatch_at_line_{line_no}"; break
            previous = supplied; checked += 1
    return {"valid": error is None, "records_checked": checked, "head_hash": previous, "error": error}
