"""Evidence-aware finding validation with an explicit authorization boundary.

A status decision is a privileged operation. A caller-supplied boolean is not
an identity: callers must provide a server-resolved actor context. Evidence
presence alone never proves exploitability.
"""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any
from core.access_control import Principal, has_permission

STATUSES = {"detected", "needs_review", "validation_pending", "confirmed", "false_positive", "inconclusive", "accepted_risk", "remediated"}
PRIVILEGED_DECISIONS = {"confirmed", "false_positive", "accepted_risk", "remediated"}
PRIVILEGED_ROLES = {"analyst", "admin", "security_lead"}


def _authorized_actor(actor: Principal | None) -> str:
    if not isinstance(actor, Principal):
        raise PermissionError("A server-resolved Principal is required for analyst decisions")
    subject = str(actor.subject).strip()
    role = str(actor.role).strip().lower()
    if not subject or role not in PRIVILEGED_ROLES or not has_permission(actor, "finding:transition"):
        raise PermissionError("Actor is not authorized to make analyst decisions")
    return subject


def validate_finding(finding: dict[str, Any], evidence: list[dict[str, Any]] | None = None,
                     analyst_decision: str | None = None, *, actor: Principal | None = None) -> dict[str, Any]:
    evidence = evidence or []
    if analyst_decision is not None and analyst_decision not in STATUSES:
        raise ValueError(f"Unsupported finding status: {analyst_decision}")
    actor_subject = None
    if analyst_decision in PRIVILEGED_DECISIONS:
        actor_subject = _authorized_actor(actor)
        if analyst_decision == "confirmed" and not evidence:
            raise ValueError("A finding cannot be confirmed without validation evidence")
    status = "detected"
    if analyst_decision in PRIVILEGED_DECISIONS:
        status = analyst_decision
    elif not evidence:
        status = "needs_review"
    else:
        status = "validation_pending"
    quality = "strong" if evidence and all(isinstance(e, dict) and e.get("source") and e.get("collected_at") for e in evidence) else "incomplete"
    return {"finding_id": str(finding.get("id", "")), "status": status, "evidence_count": len(evidence),
            "evidence_quality": quality, "validated_at": datetime.now(timezone.utc).isoformat(),
            "decision_basis": "authorized_analyst_decision" if actor_subject else "evidence_presence_only",
            "actor": actor_subject,
            "limitations": ["Evidence presence does not independently prove exploitability.",
                            "Automated validation must be implemented by a module-specific safe validator.",
                            "Only a server-authenticated analyst or trusted validator may confirm or close a finding."]}


def transition_finding(current: str, new: str, *, evidence_count: int = 0,
                       actor: Principal | None = None, analyst_authorized: bool | None = None) -> dict[str, Any]:
    if current not in STATUSES or new not in STATUSES:
        raise ValueError("Unknown finding lifecycle status")
    actor_subject = None
    if new in PRIVILEGED_DECISIONS:
        actor_subject = _authorized_actor(actor)
    if new == "confirmed" and evidence_count < 1:
        raise ValueError("Confirmation requires at least one evidence record")
    return {"from": current, "to": new, "changed_at": datetime.now(timezone.utc).isoformat(),
            "evidence_count": evidence_count, "actor": actor_subject,
            "actor_type": "authorized_analyst" if actor_subject else "system"}
