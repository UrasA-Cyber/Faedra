# Uras AKAS | urasakas.com
"""Faedra Pro - HackerOne / Bugcrowd / Intigriti submission format renderers.
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations

from typing import List, Optional

from core.cvss import cvss_score
from core.models import Finding


# CWE mapping (finding title heuristiği → CWE)
CWE_BY_TAG = {
    "x-frame-options": ("CWE-1021", "Improper Restriction of Rendered UI Layers"),
    "content-security-policy": ("CWE-693", "Protection Mechanism Failure"),
    "strict-transport-security": ("CWE-319", "Cleartext Transmission of Sensitive Information"),
    "x-content-type-options": ("CWE-693", "Protection Mechanism Failure"),
    "hsts": ("CWE-319", "Cleartext Transmission of Sensitive Information"),
    "exposed": ("CWE-200", "Exposure of Sensitive Information"),
    "git": ("CWE-538", "File and Directory Information Exposure"),
    "env": ("CWE-798", "Use of Hard-coded Credentials"),
    "cors": ("CWE-942", "Permissive Cross-domain Policy"),
    "ssrf": ("CWE-918", "Server-Side Request Forgery"),
    "sql": ("CWE-89", "SQL Injection"),
    "xss": ("CWE-79", "Cross-site Scripting"),
    "csrf": ("CWE-352", "Cross-Site Request Forgery"),
    "race": ("CWE-362", "Race Condition"),
    "auth": ("CWE-287", "Improper Authentication"),
    "idor": ("CWE-639", "Insecure Direct Object Reference"),
}


def _cwe_for(finding: Finding) -> tuple[str, str]:
    text = (finding.title + " " + " ".join(finding.tags or [])).lower()
    for key, (cwe_id, cwe_name) in CWE_BY_TAG.items():
        if key in text:
            return cwe_id, cwe_name
    return "CWE-693", "Protection Mechanism Failure"


def _cvss_line(finding: Finding) -> str:
    if finding.cvss_vector:
        score = finding.cvss_score or cvss_score(finding.cvss_vector)["score"]
        return f"**CVSS 3.1:** `{finding.cvss_vector}` → **{score}**"
    return "**CVSS 3.1:** pending manual assessment"


def render_hackerone(finding: Finding, program_handle: str = "") -> str:
    cwe_id, cwe_name = _cwe_for(finding)
    evidence = (finding.evidence or "").strip()
    desc = (finding.description or "").strip()

    # Extract request/response from raw if present
    raw = finding.raw if isinstance(finding.raw, dict) else {}
    req = raw.get("http_request") or raw.get("request") or ""
    resp = raw.get("http_response") or raw.get("response") or ""

    lines = [
        f"# {finding.title}",
        "",
        f"**Program:** {program_handle or '(unknown)'}",
        f"**Asset:** {finding.asset}",
        f"**Severity:** {finding.severity.value.upper()}",
        _cvss_line(finding),
        f"**CWE:** {cwe_id} — {cwe_name}",
        "",
        "## Summary",
        "",
        desc or f"{finding.title} observed on {finding.asset}.",
        "",
        "## Steps to Reproduce",
        "",
        f"1. Target: `{finding.asset}`",
        f"2. Detection method: {finding.module}",
        f"3. Evidence: `{evidence[:300]}`" if evidence else "3. See attached evidence.",
        "",
    ]
    if req:
        lines += ["```http", req[:2000], "```", ""]
    if resp:
        lines += ["**Response:**", "```http", resp[:2000], "```", ""]

    lines += [
        "## Impact",
        "",
        _impact_text(finding),
        "",
        "## Recommendation",
        "",
        _recommendation_text(finding),
        "",
        "## Supporting Material",
        "",
        f"- Module: `{finding.module}`",
        f"- Status: `{finding.status.value}`",
        f"- Confidence: {finding.confidence}",
    ]
    if finding.references:
        lines += ["- References:"]
        for ref in finding.references[:5]:
            lines.append(f"  - {ref}")

    return "\n".join(lines)


def _impact_text(finding: Finding) -> str:
    sev = finding.severity.value
    if sev in ("high", "critical"):
        return ("An attacker could leverage this to compromise confidentiality, "
                "integrity, or availability of the affected asset. Full impact "
                "requires PoC validation on the target environment.")
    if sev == "medium":
        return ("Medium-severity weakness; can be chained with other findings "
                "or exploited under specific conditions (user interaction, "
                "privileged network position).")
    return ("Low-information finding; hardening recommendation. Impact is "
            "contextual and must be demonstrated to justify severity elevation.")


def _recommendation_text(finding: Finding) -> str:
    text = (finding.title + " " + (finding.description or "")).lower()
    if "hsts" in text:
        return "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`"
    if "content-security-policy" in text or "csp" in text:
        return "Add Content-Security-Policy header with restrictive default-src"
    if "x-frame" in text:
        return "Add `X-Frame-Options: DENY` (or CSP frame-ancestors)"
    if "x-content-type" in text:
        return "Add `X-Content-Type-Options: nosniff`"
    if "exposed" in text and "git" in text:
        return "Block /.git/* paths at web server; rotate any exposed secrets"
    if "env" in text:
        return "Remove .env files from web root; verify credentials and rotate"
    return "Apply defense-in-depth hardening per OWASP ASVS recommendations."


def render_bugcrowd(finding: Finding) -> str:
    """Bugcrowd format — similar to HackerOne but simpler."""
    return render_hackerone(finding)  # Bugcrowd accepts markdown


def render_intigriti(finding: Finding) -> str:
    return render_hackerone(finding)