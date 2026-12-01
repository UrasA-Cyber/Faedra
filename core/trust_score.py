# Uras AKAS | urasakas.com
"""Transparent benchmark score; missing metrics never produce a fabricated score."""
from __future__ import annotations
from typing import Any

WEIGHTS = {"precision": 0.30, "recall": 0.20, "evidence_completeness": 0.20,
           "reproducibility": 0.15, "module_test_coverage": 0.15}

def calculate_trust_score(metrics: dict[str, Any]) -> dict[str, Any]:
    normalized, missing, invalid = {}, [], []
    for key in WEIGHTS:
        value = metrics.get(key)
        if value is None:
            missing.append(key); continue
        try: value = float(value)
        except (TypeError, ValueError):
            invalid.append(key); continue
        if not 0 <= value <= 1:
            invalid.append(key); continue
        normalized[key] = value
    if invalid:
        return {"score": None, "status": "invalid_metrics", "invalid_metrics": invalid, "missing_metrics": missing, "components": normalized}
    if missing:
        return {"score": None, "status": "incomplete", "missing_metrics": missing, "components": normalized,
                "message": "A score is withheld until all benchmark metrics are measured."}
    score = round(sum(normalized[k] * weight for k, weight in WEIGHTS.items()) * 100, 1)
    return {"score": score, "status": "measured", "missing_metrics": [], "components": normalized,
            "weights": WEIGHTS, "message": "Benchmark-derived score; not a guarantee of security or complete detection."}
