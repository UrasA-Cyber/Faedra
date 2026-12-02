"""Explainable offline trend projection from historical snapshots. Not predictive certainty."""
from __future__ import annotations
from typing import Iterable


def project_trend(values: Iterable[float], *, horizon: int = 1) -> dict:
    series = [float(v) for v in values]
    if len(series) < 3:
        raise ValueError("At least 3 historical points are required")
    if horizon < 1 or horizon > 12:
        raise ValueError("horizon must be between 1 and 12 periods")
    if any(v < 0 or v > 100 for v in series):
        raise ValueError("values must be within 0..100")
    n = len(series); x_mean = (n - 1) / 2; y_mean = sum(series) / n
    denom = sum((x - x_mean) ** 2 for x in range(n))
    slope = sum((x - x_mean) * (series[x] - y_mean) for x in range(n)) / denom
    intercept = y_mean - slope * x_mean
    predictions = [max(0.0, min(100.0, intercept + slope * (n - 1 + i))) for i in range(1, horizon + 1)]
    return {"historical": series, "slope_per_period": round(slope, 3), "projected": [round(p, 2) for p in predictions],
            "direction": "increasing" if slope > 0.25 else "decreasing" if slope < -0.25 else "stable",
            "method": "least-squares linear trend", "confidence": "low",
            "warning": "Trend projection only. It is not a prediction of future incidents or compromise."}
