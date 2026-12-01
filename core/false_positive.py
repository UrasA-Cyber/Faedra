# Uras AKAS | urasakas.com
"""Explainable false-positive triage (offline; never auto-dismisses findings).

The engine identifies weak observation patterns for human review. It does not
change finding status/severity and never treats missing headers or banners as
proof that a finding is false.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

ENGINE_VERSION = "2.0"

# Backslash karakterini paste bozulmasına karşı runtime'da üret
_BS = chr(92)

# Common CDN/WAF and analytics cookies are not security findings by themselves.
COOKIE_ALLOWLIST = {"_abck", "bm_sz", "bm_so", "cf_clearance", "_ga", "_gid", "_gat", "_gcl_au", "_fbp", "ak_bmsc"}


def cookie_review(name: str, attributes: str = "") -> dict[str, Any]:
    normalized = (name or "").strip().casefold()
    allowed = normalized in COOKIE_ALLOWLIST
    return {"cookie": name, "allowlisted": allowed, "review_required": not allowed,
            "reason": "Known WAF/CDN/analytics cookie; not a vulnerability by name alone." if allowed else
                      "Assess whether this cookie carries authentication or security-sensitive state."}


def calibrate_header_finding(title: str, description: str = "") -> dict[str, Any] | None:
    text = f"{title} {description}".casefold()
    headers = ("content-security-policy", "csp", "referrer-policy", "permissions-policy")
    if any(token in text for token in headers) and any(token in text for token in ("missing", "absent", "not set", "not configured")):
        return {"severity": "info", "status": "informational", "reason": "Header absence alone is informational; demonstrated impact is required for higher severity."}
    return None


_RULES = (
    ("missing_security_header",
     re.compile(_BS + "b(missing|absent|not set)" + _BS + "b.*" + _BS + "b(hsts|strict-transport-security|content-security-policy|csp|x-frame-options|x-content-type-options)" + _BS + "b", re.I),
     "Header absence alone rarely demonstrates exploitable impact; review deployment context and browser-facing exposure."),
    ("cookie_attribute_observation",
     re.compile(_BS + "b(cookie|samesite|httponly|secure flag)" + _BS + "b", re.I),
     "Cookie attribute observations require confirmation that the cookie is security-sensitive and used in the affected context."),
    ("technology_disclosure",
     re.compile(_BS + "b(server banner|version disclosure|technology disclosure|framework disclosure)" + _BS + "b", re.I),
     "Technology identification alone is not a vulnerability; require a supported affected-version and impact chain."),
    ("actuator_unproven",
     re.compile(_BS + "b(actuator|management endpoint)" + _BS + "b", re.I),
     "An endpoint name or generic response is insufficient; record exact authorized path, response metadata and demonstrated exposure."),
    ("generic_server_error",
     re.compile(_BS + "b(500|internal server error|server error)" + _BS + "b", re.I),
     "A server error without repeatable security impact is an observation, not a confirmed vulnerability."),
    ("nikto_generic_observation",
     re.compile(_BS + "bnikto" + _BS + "s+observation" + _BS + "b", re.I),
     "Generic nikto output without a specific vulnerability class is informational only; suppress from report unless manually confirmed."),
    ("ai_placeholder_finding",
     re.compile(_BS + "b(ai" + _BS + "s+analysis|smart" + _BS + "s+prioritization)" + _BS + "b", re.I),
     "AI-generated finding without raw evidence is a heuristic signal, not a vulnerability."),
)


def assess_false_positive_risk(finding: Any) -> dict[str, Any]:
    """Return review signals without mutating or dismissing the supplied finding."""
    title = str(getattr(finding, "title", "") or "")
    description = str(getattr(finding, "description", "") or "")
    evidence = str(getattr(finding, "evidence", "") or "")
    raw = getattr(finding, "raw", None)
    raw = raw if isinstance(raw, dict) else {}
    text = " ".join((title, description, evidence))
    matched = [(rule, advice) for rule, pattern, advice in _RULES if pattern.search(text)]
    cookie_name = str(raw.get("cookie_name") or "").casefold()
    if cookie_name in COOKIE_ALLOWLIST:
        matched.append(("known_waf_or_analytics_cookie", "Known CDN/WAF/analytics cookie; cookie name alone is not a security finding."))

    proof_fields = ("status_code", "http_status", "response_headers", "response_body_excerpt", "captured_at", "url", "path")
    present = [key for key in proof_fields if raw.get(key) not in (None, "", [], {})]
    gaps = [key for key in ("url", "status_code", "captured_at") if raw.get(key) in (None, "", [], {})]

    score = min(95, len(matched) * 25 + len(gaps) * 8)
    if not evidence.strip():
        score = min(100, score + 20)
    if raw.get("impact_demonstrated") is True:
        score = max(0, score - 35)
    band = "high_review_priority" if score >= 65 else "review" if score >= 30 else "low_signal"
    reasons = [advice for _, advice in matched]
    if gaps:
        reasons.append("Evidence metadata is incomplete: " + ", ".join(gaps) + ".")
    if not reasons:
        reasons.append("No known weak-signal pattern matched; manual validation is still required.")
    return {
        "engine_version": ENGINE_VERSION,
        "finding_id": getattr(finding, "id", None),
        "review_score": score,
        "review_band": band,
        "matched_signals": [rule for rule, _ in matched],
        "evidence_fields_present": present,
        "evidence_gaps": gaps,
        "reasons": reasons,
        "auto_dismissed": False,
        "status_changed": False,
        "severity_changed": False,
        "requires_human_review": True,
    }


def summarize_false_positive_risk(findings: Iterable[Any]) -> dict[str, Any]:
    assessments = [assess_false_positive_risk(item) for item in findings]
    counts = {band: sum(row["review_band"] == band for row in assessments)
              for band in ("high_review_priority", "review", "low_signal")}
    return {
        "engine_version": ENGINE_VERSION,
        "findings_assessed": len(assessments),
        "by_review_band": counts,
        "assessments": assessments,
        "limitations": [
            "Signals prioritize manual review; they do not prove a false positive.",
            "No finding is automatically dismissed, downgraded, or status-changed.",
        ],
    }


def soft404_similarity(reference: str, candidate: str) -> float:
    """Token-set similarity for soft-404 triage (heuristic, not a verdict)."""
    def tokens(value: str) -> set[str]:
        return set(re.findall("[a-z0-9]{2,}", (value or "").casefold()))
    left, right = tokens(reference), tokens(candidate)
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return round(len(left & right) / len(left | right), 4)


def assess_soft404(reference_body: str, candidate_body: str, threshold: float = 0.88) -> dict[str, Any]:
    score = soft404_similarity(reference_body, candidate_body)
    return {"similarity": score, "soft_404_suspected": score >= max(0.5, min(float(threshold), 1.0)),
            "method": "token-set Jaccard", "requires_manual_review": True}


def is_noise_finding(finding: Any) -> bool:
    """Nikto observations and AI placeholders are auto-suppressed from reports."""
    title = str(getattr(finding, "title", "") or "").strip().casefold()
    if not title:
        return True
    if title in ("nikto observation", "ai analysis", "smart prioritization"):
        return True
    if title.startswith("nikto observation") and len(title) < 25:
        return True
    return False
