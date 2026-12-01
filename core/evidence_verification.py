# Uras AKAS | urasakas.com
"""Offline evidence integrity and quality verification.

This module validates evidence records supplied to Faedra. It does not fetch,
replay, exploit, or otherwise interact with assessed systems.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable

ENGINE_VERSION = "1.0"


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def evidence_digest(content: str | bytes) -> str:
    data = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(data).hexdigest()


def verify_evidence_record(record: dict[str, Any], *, now: datetime | None = None,
                           max_age_days: int = 90) -> dict[str, Any]:
    """Check record shape, supplied content digest, provenance and freshness.

    A valid result means the supplied bytes match the supplied digest and the
    metadata passes these checks; it does not prove a vulnerability exists.
    """
    if not isinstance(record, dict):
        raise TypeError("evidence record must be an object")
    if not isinstance(max_age_days, int) or isinstance(max_age_days, bool) or max_age_days < 1:
        raise ValueError("max_age_days must be a positive integer")
    issues: list[str] = []
    content = record.get("content")
    expected = str(record.get("sha256", "")).lower().removeprefix("sha256:")
    content_size = len(content.encode("utf-8")) if isinstance(content, str) else len(content) if isinstance(content, bytes) else 0
    actual = evidence_digest(content) if isinstance(content, (str, bytes)) and content_size <= 1_000_000 else None
    if content_size > 1_000_000:
        issues.append("content_too_large")
    elif actual is None:
        issues.append("content_missing")
    if not expected:
        issues.append("digest_missing")
    elif not re.fullmatch(r"[0-9a-f]{64}", expected):
        issues.append("digest_invalid_format")
    elif actual and not hmac.compare_digest(expected, actual):
        issues.append("digest_mismatch")
    if not str(record.get("source", "")).strip():
        issues.append("source_missing")
    if not str(record.get("finding_id", "")).strip():
        issues.append("finding_id_missing")
    timestamp = record.get("captured_at")
    captured = None
    if timestamp:
        try:
            captured = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
            if captured.tzinfo is None:
                issues.append("timestamp_timezone_missing")
            else:
                captured = captured.astimezone(timezone.utc)
        except (TypeError, ValueError):
            issues.append("timestamp_invalid")
    else:
        issues.append("timestamp_missing")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)
    if captured:
        age = (current - captured).total_seconds()
        if age < -300:
            issues.append("timestamp_in_future")
        elif age > max_age_days * 86400:
            issues.append("evidence_stale")
    status = "integrity_valid" if not any(x in issues for x in ("content_missing", "digest_missing", "digest_invalid_format", "digest_mismatch")) else "integrity_invalid"
    quality = "complete" if not issues else "incomplete_or_unverified"
    return {
        "engine_version": ENGINE_VERSION,
        "status": status,
        "quality": quality,
        "finding_id": record.get("finding_id"),
        "source": record.get("source"),
        "captured_at": captured.isoformat() if captured else None,
        "content_sha256": actual,
        "issues": issues,
        "exploitability_verified": False,
        "interpretation": "Evidence integrity and metadata only; not proof of vulnerability or exploitability.",
    }


def verify_evidence_bundle(records: Iterable[dict[str, Any]], *, now: datetime | None = None,
                           max_age_days: int = 90) -> dict[str, Any]:
    results = [verify_evidence_record(row, now=now, max_age_days=max_age_days) for row in records]
    return {
        "engine_version": ENGINE_VERSION,
        "records_checked": len(results),
        "integrity_valid": sum(row["status"] == "integrity_valid" for row in results),
        "integrity_invalid": sum(row["status"] == "integrity_invalid" for row in results),
        "complete": sum(row["quality"] == "complete" for row in results),
        "results": results,
        "limitations": ["No target-side verification is performed.", "A matching digest proves byte integrity relative to the supplied digest, not source authenticity.", "Evidence validity does not prove exploitability."],
    }
