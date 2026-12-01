# Uras AKAS | urasakas.com
"""Evidence-grounded local analyst; deterministic summaries, no external LLM calls."""
from __future__ import annotations
from typing import Any


def analyze_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rows = [row for row in findings if isinstance(row, dict)]
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    ranked = sorted(rows, key=lambda row: (order.get(str(row.get("severity", "info")).lower(), -1), float(row.get("confidence", 0) or 0)), reverse=True)
    actions = []
    for row in ranked[:10]:
        actions.append({"finding_id": row.get("id"), "title": row.get("title", "Untitled finding"),
                        "severity": row.get("severity", "unknown"), "status": row.get("status", "unverified"),
                        "evidence_present": bool(row.get("evidence")), "cve": row.get("cve"),
                        "recommended_next_step": "Review source evidence and validate within the approved scope; do not infer exploitability from severity alone."})
    return {"analyst": "faedra-deterministic-security-analyst", "mode": "local_evidence_grounded", "findings_analyzed": len(rows),
            "priority_queue": actions, "summary": {"critical_or_high": sum(order.get(str(r.get("severity", "info")).lower(), -1) >= 3 for r in rows),
            "unverified": sum(str(r.get("status", "unverified")).lower() in {"unverified", "potential"} for r in rows),
            "without_evidence": sum(not bool(r.get("evidence")) for r in rows)},
            "limitations": ["No generative model or external API is called.", "Recommendations are triage guidance, not proof of exploitability or automated remediation.", "Only supplied finding fields are analyzed."]}
