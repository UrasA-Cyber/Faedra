"""Deterministic offline analyst assistant for locally supplied findings."""
from __future__ import annotations
from collections import Counter
from typing import Any, Iterable
from .posture_analytics import summarize_posture

def analyst_summary(findings: Iterable[dict[str, Any]], *, title: str = "Local findings summary") -> dict[str, Any]:
    rows = [dict(x) for x in findings if isinstance(x, dict)]
    summary = summarize_posture(rows)
    sev = summary["severity_counts"]
    highest = [r for r in rows if str(r.get("severity", r.get("risk_band", ""))).lower() in {"critical", "high"}]
    evidence_gaps = [r for r in rows if not (r.get("evidence") or r.get("evidence_items"))]
    unverified = [r for r in rows if str(r.get("verification_status", r.get("verification", "unknown"))).lower() not in {"confirmed", "verified", "validated"}]
    lines = [f"{title}: {len(rows)} records supplied."]
    if rows:
        lines.append(f"Critical/high records: {len(highest)} (critical={sev.get('critical', 0)}, high={sev.get('high', 0)}).")
        lines.append(f"Evidence is missing on {len(evidence_gaps)} records; {len(unverified)} are not marked verified.")
        if summary["overdue_remediation"]:
            lines.append(f"{summary['overdue_remediation']} open record(s) have past advisory due dates.")
        if summary["remediation_due_date_missing"]:
            lines.append(f"{summary['remediation_due_date_missing']} open record(s) lack a due date.")
        lines.append("Suggested review order: critical/high records, evidence gaps, then overdue remediation. Confirm all records manually.")
    else:
        lines.append("No records were supplied; no security conclusion can be drawn.")
    return {"mode": "deterministic_offline_assistant", "summary": summary, "text": " ".join(lines), "high_priority_record_ids": [r.get("id") or r.get("finding_id") for r in highest], "evidence_gap_record_ids": [r.get("id") or r.get("finding_id") for r in evidence_gaps], "limitations": ["No AI model or network service was called.", "Recommendations are triage aids, not a verification of security or exploitability."]}
