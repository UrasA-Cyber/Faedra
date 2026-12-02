"""Read-only analytics for locally supplied Faedra finding records.

This module performs no network activity, target interaction, or mutation. It is a
reporting helper for executive posture snapshots and finding hygiene.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterable

SEVERITY_ORDER = ("critical", "high", "moderate", "medium", "low", "informational", "unknown")
_SEVERITY_ALIASES = {"medium": "moderate", "info": "informational", "none": "unknown"}


def _norm(value: Any, default: str = "unknown") -> str:
    text = str(value or default).strip().lower().replace("_", "-")
    return text or default


def _score(finding: dict[str, Any]) -> float | None:
    for key in ("contextual_score", "risk_score", "technical_score", "score"):
        value = finding.get(key)
        try:
            if value is not None:
                return max(0.0, min(100.0, float(value)))
        except (TypeError, ValueError):
            continue
    return None



def _date(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _identity(finding: dict[str, Any]) -> str:
    explicit = finding.get("fingerprint") or finding.get("finding_id") or finding.get("id")
    if explicit:
        return str(explicit)
    asset = finding.get("asset") or finding.get("host") or finding.get("url") or "unknown-asset"
    title = finding.get("title") or finding.get("name") or finding.get("type") or "unknown-finding"
    return f"{asset}|{title}".strip().lower()


def summarize_posture(findings: Iterable[dict[str, Any]], *, now: datetime | None = None) -> dict[str, Any]:
    """Aggregate an offline posture summary from finding dictionaries.



    Scores are descriptive only. Unknown or unconfirmed records are not silently
    treated as verified vulnerabilities.
    """
    records = [dict(row) for row in findings if isinstance(row, dict)]
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")

    severity = Counter()
    lifecycle = Counter()
    categories = Counter()
    evidence_total = 0
    evidence_records = 0
    confidence_values: list[float] = []
    scored: list[float] = []
    verified = 0
    overdue = 0
    overdue_unknown = 0
    duplicate_keys = Counter()

    for row in records:
        sev = _norm(row.get("severity") or row.get("risk_band"))
        sev = _SEVERITY_ALIASES.get(sev, sev)
        severity[sev if sev in SEVERITY_ORDER else "unknown"] += 1
        status = _norm(row.get("status") or row.get("lifecycle_state"))
        lifecycle[status] += 1
        category = _norm(row.get("category") or row.get("type"))
        categories[category] += 1
        duplicate_keys[_identity(row)] += 1
        verification = _norm(row.get("verification_status") or row.get("verification"))
        if verification in {"confirmed", "verified", "validated"}:
            verified += 1
        score = _score(row)
        if score is not None:
            scored.append(score)
        evidence = row.get("evidence") or row.get("evidence_items") or []
        if isinstance(evidence, (list, tuple)):
            evidence_count = len(evidence)
        elif evidence:
            evidence_count = 1
        else:
            evidence_count = 0
        evidence_total += evidence_count
        evidence_records += bool(evidence_count)
        confidence = row.get("evidence_confidence")
        try:
            if confidence is not None:
                confidence_values.append(max(0.0, min(1.0, float(confidence))))
        except (TypeError, ValueError):
            pass
        due = _date(row.get("sla_due_at") or row.get("due_at"))
        if due:
            if due < current and status not in {"resolved", "closed", "accepted", "false-positive", "false positive"}:
                overdue += 1
        elif status not in {"resolved", "closed", "accepted", "false-positive", "false positive"}:
            overdue_unknown += 1

    severity_counts = {name: severity.get(name, 0) for name in SEVERITY_ORDER}
    return {
        "schema_version": "1.0",
        "generated_at": current.astimezone(timezone.utc).isoformat(),
        "total_findings": len(records),
        "verified_findings": verified,
        "verification_coverage_percent": round(verified / len(records) * 100, 2) if records else 0.0,
        "severity_counts": severity_counts,
        "lifecycle_counts": dict(sorted(lifecycle.items())),
        "category_counts": dict(sorted(categories.items())),
        "findings_with_evidence": evidence_records,
        "evidence_coverage_percent": round(evidence_records / len(records) * 100, 2) if records else 0.0,
        "evidence_items_total": evidence_total,
        "average_evidence_confidence": round(sum(confidence_values) / len(confidence_values), 3) if confidence_values else None,
        "average_available_score": round(sum(scored) / len(scored), 2) if scored else None,
        "overdue_remediation": overdue,
        "remediation_due_date_missing": overdue_unknown,
        "duplicate_record_groups": sum(1 for count in duplicate_keys.values() if count > 1),
        "duplicate_records_excess": sum(count - 1 for count in duplicate_keys.values() if count > 1),
        "limitations": [
            "Summary is based only on locally supplied records; it does not verify targets or findings.",
            "A missing due date is counted separately and is not assumed overdue.",
            "Severity and confidence values are normalized for reporting, not recalculated.",
        ],
    }


def compare_posture_snapshots(older: Iterable[dict[str, Any]], newer: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Compare two offline snapshots by stable finding identity."""
    old = {_identity(row): dict(row) for row in older if isinstance(row, dict)}
    new = {_identity(row): dict(row) for row in newer if isinstance(row, dict)}
    added = sorted(new.keys() - old.keys())
    removed = sorted(old.keys() - new.keys())
    changed = sorted(key for key in old.keys() & new.keys() if old[key] != new[key])
    return {
        "schema_version": "1.0",
        "older_count": len(old),
        "newer_count": len(new),
        "added": added,
        "removed": removed,
        "changed": changed,
        "net_change": len(new) - len(old),
        "limitations": ["Comparison is record-based; removal from a snapshot does not prove remediation.",
                        "Records without explicit IDs use asset and title/name/type as a fallback identity."],
    }
