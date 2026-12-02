"""Non-executing what-if analytics over supplied findings."""
from __future__ import annotations
from typing import Iterable
_SEVERITY_WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 1, "unknown": 1}


def risk_proxy(findings: Iterable[dict]) -> int:
    total = sum(_SEVERITY_WEIGHTS.get(str(f.get("severity", "unknown")).lower(), 1) for f in findings
               if str(f.get("status", "open")).lower() not in {"resolved", "resolved_simulated", "closed", "accepted"})
    return min(100, total)


def simulate_status_changes(findings: Iterable[dict], *, mark_resolved_ids: Iterable[str] = ()) -> dict:
    records = [dict(f) for f in findings]
    ids = {str(i) for i in mark_resolved_ids}
    baseline = risk_proxy(records)
    changed = []
    for item in records:
        if str(item.get("id")) in ids:
            item["status"] = "resolved_simulated"
            changed.append(str(item.get("id")))
    simulated = risk_proxy(records)
    return {"baseline_risk_proxy": baseline, "simulated_risk_proxy": simulated,
            "difference": simulated - baseline, "simulated_resolved_ids": changed,
            "is_simulation": True, "note": "No source records were modified; this is a local what-if calculation."}
