# Uras AKAS | urasakas.com
"""Explainable finding-evidence quality assessment (offline only).

A high score means a record is easier to review and reproduce. It never
confirms exploitability, upgrades finding status, or changes severity.
"""
from __future__ import annotations

from typing import Any

ENGINE_VERSION = "1.0"
_STRUCTURED_KEYS = {
    "url", "path", "method", "status_code", "http_status",
    "response_headers", "captured_at", "request_id",
}


def assess_evidence_quality(finding: Any) -> dict[str, Any]:
    """Score evidence completeness without mutating the finding (0-100)."""
    raw = getattr(finding, "raw", None)
    raw = raw if isinstance(raw, dict) else {}
    evidence = getattr(finding, "evidence", None)
    references = getattr(finding, "references", None) or []
    module = str(getattr(finding, "module", "") or "").strip()
    asset = str(getattr(finding, "asset", "") or "").strip()
    status = getattr(getattr(finding, "status", None), "value", getattr(finding, "status", "unknown"))

    score = 0
    gaps: list[str] = []
    if isinstance(evidence, str) and evidence.strip():
        score += 25
    else:
        gaps.append("evidence_missing")
    if module:
        score += 10
    else:
        gaps.append("source_module_missing")
    if asset:
        score += 10
    else:
        gaps.append("affected_asset_missing")
    if references:
        score += 10
    else:
        gaps.append("references_missing")

    present = sorted(key for key in _STRUCTURED_KEYS if key in raw and raw[key] not in (None, "", [], {}))
    if present:
        score += min(30, 5 * len(present))
    else:
        gaps.append("structured_observation_metadata_missing")

    created_at = getattr(finding, "created_at", None)
    if created_at is not None and getattr(created_at, "tzinfo", None) is not None:
        score += 5
    else:
        gaps.append("timezone_aware_timestamp_missing")

    # Status contributes only a small amount to record readiness; it is not
    # interpreted as independent proof.
    if status == "confirmed":
        score += 10
    elif status in {"potential", "unverified"}:
        score += 5
    else:
        score += 2

    score = min(100, score)
    grade = "strong_record" if score >= 90 else "reviewable" if score >= 55 else "incomplete"
    return {
        "engine_version": ENGINE_VERSION,
        "finding_id": getattr(finding, "id", None),
        "score": score,
        "grade": grade,
        "status": str(status),
        "structured_fields_present": present,
        "gaps": gaps,
        "exploitability_verified": False,
        "status_changed": False,
        "severity_changed": False,
        "interpretation": "Evidence completeness only; this score is not proof of vulnerability, impact, or exploitability.",
    }


def summarize_evidence_quality(findings: list[Any]) -> dict[str, Any]:
    assessments = [assess_evidence_quality(item) for item in findings]
    grades = {key: sum(row["grade"] == key for row in assessments)
              for key in ("strong_record", "reviewable", "incomplete")}
    return {
        "engine_version": ENGINE_VERSION,
        "findings_assessed": len(assessments),
        "average_score": round(sum(row["score"] for row in assessments) / len(assessments), 2) if assessments else 0.0,
        "by_grade": grades,
        "assessments": assessments,
        "limitations": [
            "Evidence completeness does not prove source authenticity or exploitability.",
            "No target requests, replay, exploitation, or status promotion are performed.",
        ],
    }
