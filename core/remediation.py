# Uras AKAS | urasakas.com
"""Conservative remediation guidance; never edits target systems."""
from __future__ import annotations
from typing import Any

RULES = [
    (("hsts", "strict-transport-security"), "transport", "Enable HSTS only after confirming HTTPS works across the full host scope.", "Strict-Transport-Security: max-age=31536000; includeSubDomains", "Confirm all subdomains support HTTPS before includeSubDomains."),
    (("content-security-policy", "csp"), "headers", "Define a restrictive Content-Security-Policy based on actual application requirements.", "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'", "Test required scripts, styles, frames and integrations before deployment."),
    (("x-content-type-options", "nosniff"), "headers", "Add the X-Content-Type-Options response header.", "X-Content-Type-Options: nosniff", "Check endpoints that intentionally rely on MIME sniffing."),
    (("cookie", "session", "httponly", "secure flag", "samesite"), "session", "Set Secure, HttpOnly and an appropriate SameSite attribute on session cookies.", "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax", "Use SameSite=None only when cross-site cookie behavior is required; Secure is then mandatory."),
    (("debug", "stack trace", "verbose error"), "errors", "Disable detailed errors in production and log diagnostics server-side.", "Return a generic error response with a correlation ID.", "Ensure logs do not contain credentials or sensitive request bodies."),
    (("secret", "api key", "token exposed", "credential"), "secrets", "Revoke and rotate the exposed credential, then remove it from source history and deployment artifacts.", "Use a managed secret store or injected environment configuration.", "Deleting the current file alone does not invalidate a leaked credential."),
    (("tls", "certificate", "ssl"), "tls", "Use supported TLS versions and renew or replace invalid certificates.", "Prefer TLS 1.2/1.3 with modern AEAD cipher suites.", "Verify compatibility and the complete certificate chain."),
    (("cors", "cross-origin"), "api", "Restrict CORS to explicitly trusted origins.", "Access-Control-Allow-Origin: https://trusted.example", "The correct origin list is application-specific."),
]

def recommend(finding: dict[str, Any]) -> dict[str, Any]:
    text = " ".join(str(finding.get(k, "")) for k in ("title", "description", "module")).lower()
    for needles, category, action, example, caveat in RULES:
        if any(n in text for n in needles):
            return {"category": category, "actions": [action], "example": example,
                    "caveat": caveat, "automation": "manual_review_required"}
    return {"category": "general", "actions": ["Reproduce the finding using its evidence.",
        "Identify the affected component and owner.", "Apply a vendor-supported fix or secure configuration change.",
        "Re-run the same authorized check and compare evidence."], "example": None,
        "caveat": "No specific remediation template matched this finding.", "automation": "manual_review_required"}

def build_remediation_plan(records: list[dict[str, Any]]) -> dict[str, Any]:
    items = []
    for record in records:
        result = record.get("result") or {}
        modules = result.get("results", []) if isinstance(result, dict) else []
        for module in modules:
            if not isinstance(module, dict): continue
            for finding in module.get("findings", []) or []:
                if isinstance(finding, dict):
                    items.append({"scan_id": record.get("id"), "finding": finding, "recommendation": recommend(finding)})
    return {"items": items, "count": len(items), "safety": "Recommendations only; no target-side changes are performed."}


# Product Intelligence convenience API. This only returns advice; it never
# changes target systems or applies patches automatically.
_PRODUCT_RULES = [
    (("hsts", "strict-transport-security"), "HTTP Strict Transport Security",
     "Serve HSTS only after confirming HTTPS support across the relevant host scope. Start with a short max-age; defer includeSubDomains/preload until verified.",
     "Retest HTTPS coverage and header behavior in staging."),
    (("content-security-policy", "csp"), "Content Security Policy",
     "Build CSP from observed application dependencies. Prefer nonces/hashes and use Report-Only during initial rollout.",
     "Review violation reports and application behavior before enforcement."),
    (("cookie", "httponly", "samesite", "secure flag"), "Cookie hardening",
     "Set Secure for HTTPS cookies, HttpOnly when JavaScript access is unnecessary, and a context-appropriate SameSite policy.",
     "Test login, SSO, CSRF protections and session renewal."),
    (("tls", "certificate", "ssl"), "TLS and certificate configuration",
     "Use supported TLS versions and a valid certificate chain; retire weak protocols/ciphers after compatibility review.",
     "Run a fresh TLS audit and verify certificate renewal."),
    (("secret", "api key", "credential"), "Secret exposure response",
     "Revoke and rotate exposed credentials first, review access logs, then remove secrets from source history and deployment artifacts.",
     "Verify old credentials are invalid and review possible misuse."),
    (("dependency", "cve", "package"), "Dependency remediation",
     "Confirm package identity and affected version range, upgrade to a supported fixed version, then test the resolved dependency tree.",
     "Run tests, regenerate SBOM and rescan lockfiles."),
]
def remediation_for(finding: dict[str, Any]) -> dict[str, Any]:
    text = " ".join(str(finding.get(k, "")) for k in
                    ("title", "description", "module", "tags", "cve")).lower()
    for terms, title, steps, validation in _PRODUCT_RULES:
        if any(term in text for term in terms):
            return {
                "title": title, "steps": steps, "validation": validation,
                "confidence": "template_match", "auto_applied": False,
            }
    return {
        "title": "Manual security review required",
        "steps": "Review evidence, reproduce only within authorized scope, identify the affected component and consult vendor documentation before production changes.",
        "validation": "Retest the exact condition and retain before/after evidence.",
        "confidence": "generic", "auto_applied": False,
    }
