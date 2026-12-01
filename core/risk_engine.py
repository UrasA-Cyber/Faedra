# Uras AKAS | urasakas.com
"""Deterministic, evidence-aware risk scoring for Faedra 4.0.

This engine ranks recorded findings for defensive triage. It performs no network
activity and does not prove exploitability, business impact, or remediation.
"""
from __future__ import annotations

from math import isfinite
from typing import Any

from core.evidence import FindingStatus
from core.models import Finding, Severity

_SEVERITY_BASE = {
    Severity.INFO: 5.0,
    Severity.LOW: 20.0,
    Severity.MEDIUM: 45.0,
    Severity.HIGH: 70.0,
    Severity.CRITICAL: 90.0,
    Severity.UNKNOWN: 25.0,
}

_STATUS_FACTOR = {
    FindingStatus.CONFIRMED: 1.0,
    FindingStatus.POTENTIAL: 0.7,
    FindingStatus.UNVERIFIED: 0.4,
    FindingStatus.INFORMATIONAL: 0.1,
    FindingStatus.ACCESS_RESTRICTED: 0.0,
    FindingStatus.FALSE_POSITIVE: 0.0,
}


def assess_finding_risk(finding: Finding) -> dict[str, Any]:
    """Return a reproducible 0-100 triage score with explicit contributing factors.

    CVSS, when supplied, contributes 60% of the technical base; otherwise the
    declared severity supplies the base. Confidence and evidence status then
    reduce the score. The result is a prioritization aid, not a CVSS replacement.
    """
    status = finding.status
    status_factor = _STATUS_FACTOR.get(status, 0.25)

    input_warnings: list[str] = []
    normalized_cvss = None
    if finding.cvss is not None:
        candidate_cvss = float(finding.cvss)
        if isfinite(candidate_cvss):
            normalized_cvss = min(max(candidate_cvss, 0.0), 10.0)
            if normalized_cvss != candidate_cvss:
                input_warnings.append("CVSS value was outside 0-10 and was clamped for triage.")
        else:
            input_warnings.append("Non-finite CVSS value was ignored; severity-only scoring was used.")
    if status in (FindingStatus.FALSE_POSITIVE, FindingStatus.ACCESS_RESTRICTED):
        score = 0.0
        basis = "non_reportable_status"
        base = 0.0
    else:
        severity_base = _SEVERITY_BASE.get(finding.severity, 25.0)
        if normalized_cvss is not None:
            base = (normalized_cvss * 10.0 * 0.6) + (severity_base * 0.4)
            basis = "cvss_and_severity"
        else:
            base = severity_base
            basis = "severity_only"
        score = round(min(100.0, max(0.0, base * finding.confidence * status_factor)), 2)

    if score >= 75:
        band = "critical"
    elif score >= 50:
        band = "high"
    elif score >= 25:
        band = "moderate"
    elif score > 0:
        band = "low"
    else:
        band = "informational"

    return {
        "model_version": "1.1",
        "finding_id": finding.id,
        "score": score,
        "band": band,
        "basis": basis,
        "factors": {
            "severity": finding.severity.value,
            "cvss": normalized_cvss,
            "confidence": finding.confidence,
            "evidence_status": status.value,
            "evidence_status_factor": status_factor,
        },
        "input_warnings": input_warnings,
        "limitations": [
            "Triage score only; not a prediction of exploitability or business loss.",
            "CVSS input is accepted as supplied and is not independently validated.",
            "Scope, asset criticality, exposure, and compensating controls are not modeled.",
        ],
    }
