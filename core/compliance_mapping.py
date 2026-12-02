"""Offline control-reference suggestions for defensive findings.

Mappings are heuristic and never represent a compliance attestation.
"""
from __future__ import annotations
from typing import Any, Iterable

CONTROL_MAP = {
    "vulnerability": {"nist_csf": ["PR.PS-02", "DE.CM-09"], "iso27001": ["8.8", "8.9"], "cis": ["7", "16"]},
    "patch": {"nist_csf": ["PR.PS-02"], "iso27001": ["8.8"], "cis": ["7"]},
    "configuration": {"nist_csf": ["PR.PS-01", "PR.PS-02"], "iso27001": ["8.9", "8.32"], "cis": ["4"]},
    "access": {"nist_csf": ["PR.AA-01", "PR.AA-05"], "iso27001": ["5.15", "5.18"], "cis": ["6"]},
    "identity": {"nist_csf": ["PR.AA-01", "PR.AA-02"], "iso27001": ["5.16", "5.17"], "cis": ["5", "6"]},
    "logging": {"nist_csf": ["DE.CM-01", "DE.CM-03"], "iso27001": ["8.15", "8.16"], "cis": ["8"]},
    "backup": {"nist_csf": ["PR.DS-11", "RC.RP-01"], "iso27001": ["8.13", "5.30"], "cis": ["11"]},
    "encryption": {"nist_csf": ["PR.DS-01", "PR.DS-02"], "iso27001": ["8.24"], "cis": ["3"]},
    "network": {"nist_csf": ["PR.IR-01", "DE.CM-01"], "iso27001": ["8.20", "8.21"], "cis": ["12", "13"]},
    "incident": {"nist_csf": ["RS.MA-01", "RS.AN-06"], "iso27001": ["5.24", "5.26"], "cis": ["17"]},
    "privacy": {"nist_csf": ["GV.PO-01", "PR.DS-01"], "iso27001": ["5.34"], "cis": ["3"]},
}

def _terms(row: dict[str, Any]) -> str:
    return " ".join(str(row.get(k, "")) for k in ("title", "name", "description", "category", "type", "tags")).lower()

def suggest_controls(findings: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = [dict(x) for x in findings if isinstance(x, dict)]
    results = []
    totals: dict[str, set[str]] = {"nist_csf": set(), "iso27001": set(), "cis": set()}
    for row in rows:
        text = _terms(row)
        matched = []
        for key, mapping in CONTROL_MAP.items():
            if key in text:
                matched.append(key)
                for framework, ids in mapping.items():
                    totals[framework].update(ids)
        controls = {framework: sorted(set(cid for key in matched for cid in CONTROL_MAP[key][framework])) for framework in totals}
        results.append({"finding_id": row.get("id") or row.get("finding_id"), "title": row.get("title") or row.get("name"), "matched_topics": matched, "suggested_controls": controls})
    return {"schema_version": "1.0", "findings_mapped": len(results), "control_coverage_suggestions": {k: sorted(v) for k, v in totals.items()}, "items": results, "disclaimer": "Heuristic control references only. Review against current official framework text; not a compliance assessment or certification."}
