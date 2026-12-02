# Uras AKAS | urasakas.com
"""Business-context overlays for defensive finding triage.

This module enriches existing risk scores with owner-supplied asset context.
It is deterministic, offline, and does not perform network or target actions.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any



CRITICALITY = {"low": 0.85, "medium": 1.0, "high": 1.15, "critical": 1.30}
EXPOSURE = {"internal": 0.90, "restricted": 0.95, "public": 1.15, "unknown": 1.0}
BUSINESS_IMPACT = {"low": 0.90, "medium": 1.0, "high": 1.15, "critical": 1.25}
SLA_DAYS = {"critical": 1, "high": 7, "moderate": 30, "low": 90, "informational": None}


class ContextError(ValueError):
    """Invalid business context input."""



def _normalize_choice(value: Any, allowed: dict[str, Any], field: str) -> str:
    normalized = str(value or "unknown").strip().lower()
    if normalized not in allowed:
        raise ContextError(f"Unsupported {field}: {normalized}")
    return normalized



def assess_business_context(technical_score: float, *, criticality: str = "medium",
                           exposure: str = "unknown", business_impact: str = "medium",
                           asset_owner: str | None = None, asset_name: str | None = None) -> dict[str, Any]:
    """Return a bounded contextual score with a transparent factor breakdown.



    `technical_score` is expected to be Faedra's existing 0-100 triage score.
    Context is owner-provided and should be reviewed; it is not proof of impact.
    """
    try:
        score = float(technical_score)
    except (TypeError, ValueError) as exc:
        raise ContextError("technical_score must be numeric") from exc
    if not 0 <= score <= 100:
        raise ContextError("technical_score must be between 0 and 100")

    criticality = _normalize_choice(criticality, CRITICALITY, "criticality")
    exposure = _normalize_choice(exposure, EXPOSURE, "exposure")
    business_impact = _normalize_choice(business_impact, BUSINESS_IMPACT, "business_impact")
    factors = {
        "asset_criticality": CRITICALITY[criticality],
        "exposure": EXPOSURE[exposure],
        "business_impact": BUSINESS_IMPACT[business_impact],
    }
    multiplier = factors["asset_criticality"] * factors["exposure"] * factors["business_impact"]
    contextual_score = round(min(100.0, max(0.0, score * multiplier)), 2)
    if contextual_score >= 75:
        band = "critical"
    elif contextual_score >= 50:
        band = "high"
    elif contextual_score >= 25:
        band = "moderate"
    elif contextual_score > 0:
        band = "low"
    else:
        band = "informational"
    return {
        "model_version": "1.0",
        "technical_score": round(score, 2),
        "contextual_score": contextual_score,
        "band": band,
        "multiplier": round(multiplier, 4),
        "factors": {"criticality": criticality, "exposure": exposure, "business_impact": business_impact, **factors},
        "asset_owner": (asset_owner or "").strip() or None,
        "asset_name": (asset_name or "").strip() or None,
        "limitations": ["Context values are user-supplied and should be reviewed.",
                       "Contextual score is a prioritization aid, not an exploitability or loss prediction."],
    }



def remediation_sla(contextual_band: str, *, assigned_at: datetime | None = None,
                   owner: str | None = None, ticket_id: str | None = None) -> dict[str, Any]:
    """Create an advisory remediation target date; does not change systems or tickets."""
    band = str(contextual_band or "").strip().lower()
    if band not in SLA_DAYS:
        raise ContextError(f"Unsupported contextual band: {band}")
    start = assigned_at or datetime.now(timezone.utc)
    if start.tzinfo is None:
        raise ContextError("assigned_at must be timezone-aware")
    days = SLA_DAYS[band]
    due = start + timedelta(days=days) if days is not None else None
    return {
        "band": band,
        "target_days": days,
        "assigned_at": start.isoformat(),
        "due_at": due.isoformat() if due else None,
        "owner": (owner or "").strip() or None,
        "ticket_id": (ticket_id or "").strip() or None,
        "policy": "advisory_only",
        "limitations": ["Targets are suggested policy defaults; organizations should configure their own SLAs.",
                       "An SLA deadline does not imply the finding is confirmed or resolved."],
    }
