"""Transparent data quality scoring for supplied security records (offline)."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any


def score_record(record: dict[str, Any], *, observed_at: datetime | None = None) -> dict[str, Any]:
    now = observed_at or datetime.now(timezone.utc)
    weights = {"source": 0.20, "verified": 0.25, "complete": 0.20, "consistent": 0.20, "fresh": 0.15}
    checks: dict[str, bool] = {
        "source": bool(record.get("source") or record.get("provenance")),
        "verified": bool(record.get("verified", False)),
        "complete": bool(record.get("required_fields_complete", False)),
        "consistent": bool(record.get("consistent", True)),
    }
    freshness = None
    ts = record.get("observed_at") or record.get("updated_at")
    if ts:
        try:
            parsed = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            if parsed.tzinfo is None: parsed = parsed.replace(tzinfo=timezone.utc)
            age_days = max(0.0, (now - parsed).total_seconds() / 86400)
            freshness = max(0.0, 1.0 - min(age_days / 90.0, 1.0))
        except (ValueError, TypeError):
            freshness = 0.0
    checks["fresh"] = freshness is not None and freshness >= 0.5
    raw = sum(weights[k] * (float(freshness) if k == "fresh" and freshness is not None else float(checks[k])) for k in weights)
    score = round(raw * 100)
    missing = [k for k, ok in checks.items() if not ok]
    return {"score": score, "grade": "high" if score >= 85 else "medium" if score >= 60 else "low",
            "checks": checks, "freshness_score": round(freshness * 100) if freshness is not None else None,
            "missing_or_weak": missing, "note": "Quality score describes record confidence, not security risk."}
