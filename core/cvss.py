# Uras AKAS | urasakas.com
"""
Faedra Pro - CVSS 3.1 Base Score Calculator (offline; no external dependencies)
Author: Uras AKAS | urasakas.com
"""

from dataclasses import dataclass
from typing import Dict, Optional, Any

# Metric weight tables (FIRST.org spec)
_METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": {"U": 0.62, "C": 0.68}, "H": {"U": 0.27, "C": 0.5}},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": None, "C": None},  # special
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _pr_weight(pr: str, scope: str) -> float:
    metric = _METRICS["PR"][pr]
    if isinstance(metric, dict):
        return metric["C" if scope == "C" else "U"]
    return metric


def _roundup(value: float) -> float:
    """CVSS 3.1 spec roundup."""
    int_val = int(value * 100000)
    if int_val % 10000 == 0:
        return int_val / 100000.0
    return (int_val // 10000 + 1) / 10.0


def cvss_score(vector: str) -> Dict[str, Any]:
    """Parse CVSS 3.1 vector string, return {score, severity, vector}."""
    parts: Dict[str, str] = {}
    for p in vector.split("/"):
        if ":" in p:
            key, val = p.split(":", 1)
            parts[key] = val

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - parts.keys()
    if missing:
        raise ValueError(f"Missing CVSS metrics: {missing}")

    scope = parts["S"]
    iss = 1 - ((1 - _METRICS["C"][parts["C"]]) *
               (1 - _METRICS["I"][parts["I"]]) *
               (1 - _METRICS["A"][parts["A"]]))

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    exploitability = (8.22 * _METRICS["AV"][parts["AV"]] *
                      _METRICS["AC"][parts["AC"]] *
                      _pr_weight(parts["PR"], scope) *
                      _METRICS["UI"][parts["UI"]])

    if impact <= 0:
        base = 0.0
    elif scope == "U":
        base = _roundup(min(impact + exploitability, 10))
    else:
        base = _roundup(min(1.08 * (impact + exploitability), 10))

    if base == 0:
        sev = "none"
    elif base < 4.0:
        sev = "low"
    elif base < 7.0:
        sev = "medium"
    elif base < 9.0:
        sev = "high"
    else:
        sev = "critical"

    return {"score": base, "severity": sev, "vector": vector}


# Severity → default vector heuristics (fallback when module has no explicit CVSS)
DEFAULT_VECTORS = {
    "missing_hsts": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",       # 3.1 Low
    "missing_csp": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",        # 3.7 Low
    "missing_x_frame": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",    # 6.1 Medium
    "missing_x_content_type": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "exposed_env": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",        # 9.8 Critical
    "exposed_git": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",        # 7.5 High
    "exposed_actuator": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "docker_api_exposed": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 9.8
    "kubernetes_api_exposed": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
}


def assign_vector(finding) -> Optional[str]:
    """Best-effort vector assignment based on finding title/tags."""
    title = (getattr(finding, "title", "") or "").lower()
    tags = " ".join(getattr(finding, "tags", []) or []).lower()
    text = f"{title} {tags}"

    if "hsts" in text or "strict-transport" in text:
        return DEFAULT_VECTORS["missing_hsts"]
    if "content-security-policy" in text or "csp" in text:
        return DEFAULT_VECTORS["missing_csp"]
    if "x-frame" in text:
        return DEFAULT_VECTORS["missing_x_frame"]
    if "x-content-type" in text:
        return DEFAULT_VECTORS["missing_x_content_type"]
    if ".env" in text or "exposed env" in text:
        return DEFAULT_VECTORS["exposed_env"]
    if ".git" in text:
        return DEFAULT_VECTORS["exposed_git"]
    if "actuator" in text:
        return DEFAULT_VECTORS["exposed_actuator"]
    if "docker" in text and "api" in text:
        return DEFAULT_VECTORS["docker_api_exposed"]
    if "kubernetes" in text and "api" in text:
        return DEFAULT_VECTORS["kubernetes_api_exposed"]
    return None