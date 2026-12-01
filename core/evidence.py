# Uras AKAS | urasakas.com
"""Evidence classification helpers. Classification is triage, never proof of exploitability."""
from __future__ import annotations

from enum import Enum
from typing import Any, Iterable


class FindingStatus(str, Enum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    UNVERIFIED = "unverified"
    FALSE_POSITIVE = "false_positive"
    INFORMATIONAL = "informational"
    ACCESS_RESTRICTED = "access_restricted"


SENSITIVE_PATHS = {"/.env", "/backup", "/.git", "/config", "/database"}


def classify_http_observation(path: str, method: str, status_code: int) -> dict[str, Any]:
    """Classify a metadata-only HTTP observation without claiming a vulnerability."""
    normalized = "/" + path.lstrip("/")
    sensitive = normalized.lower() in SENSITIVE_PATHS

    if status_code in (401, 403):
        return {
            "status": FindingStatus.ACCESS_RESTRICTED.value,
            "severity": "info",
            "confidence": 1.0,
            "reportable": False,
            "reason": "The server denied this request; resource exposure was not demonstrated.",
        }
    if status_code == 404:
        return {
            "status": FindingStatus.FALSE_POSITIVE.value,
            "severity": "info",
            "confidence": 1.0,
            "reportable": False,
            "reason": "The requested path returned not found.",
        }
    if 300 <= status_code < 400:
        return {
            "status": FindingStatus.INFORMATIONAL.value,
            "severity": "info",
            "confidence": 0.95,
            "reportable": False,
            "reason": "A redirect was observed; it does not establish exposure.",
        }
    if status_code == 200 and sensitive:
        return {
            "status": FindingStatus.UNVERIFIED.value,
            "severity": "info",
            "confidence": 0.35,
            "reportable": False,
            "reason": "A successful metadata response needs authorized content validation; no disclosure is proven.",
        }
    if status_code == 200:
        return {
            "status": FindingStatus.INFORMATIONAL.value,
            "severity": "info",
            "confidence": 0.95,
            "reportable": False,
            "reason": "A public resource responded successfully; no vulnerability is implied.",
        }
    if status_code >= 500:
        return {
            "status": FindingStatus.UNVERIFIED.value,
            "severity": "info",
            "confidence": 0.25,
            "reportable": False,
            "reason": "A server error was observed; impact and reproducibility are unknown.",
        }
    return {
        "status": FindingStatus.UNVERIFIED.value,
        "severity": "info",
        "confidence": 0.2,
        "reportable": False,
        "reason": "The response requires manual review and does not establish a vulnerability.",
    }


def deduplicate_findings(findings: Iterable[Any]) -> list[Any]:
    """Keep first occurrence for identical module/asset/title/evidence tuples."""
    unique = []
    seen: set[tuple[str, str, str, str]] = set()
    for finding in findings:
        key = (
            str(getattr(finding, "module", "")),
            str(getattr(finding, "asset", "")).lower(),
            str(getattr(finding, "title", "")).strip().lower(),
            str(getattr(finding, "evidence", "")).strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def build_curl_reproduction(finding: Any) -> str | None:
    """Build a sanitized curl template from explicitly stored request metadata."""
    import shlex
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    raw = getattr(finding, "raw", None)
    if not isinstance(raw, dict): return None
    request = raw.get("request") if isinstance(raw.get("request"), dict) else raw
    url = request.get("url")
    if not isinstance(url, str) or not url.startswith(("https://", "http://")): return None
    parsed = urlsplit(url)
    sensitive_query = {"token", "access_token", "refresh_token", "api_key", "apikey", "key", "secret", "password", "passwd", "auth", "authorization", "session", "sessionid", "jwt", "signature", "code"}
    query = [(key, "REDACTED" if key.casefold() in sensitive_query else value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)]
    safe_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))
    method = str(request.get("method", "GET")).upper()
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}: return None
    parts = ["curl", "--include", "--request", method]
    for key, value in (request.get("headers") or {}).items():
        name = str(key)
        lowered = name.casefold()
        if lowered in {"authorization", "cookie", "proxy-authorization"} or any(token in lowered for token in ("api-key", "apikey", "auth-token", "session", "secret", "password", "credential")): continue
        if isinstance(value, (str, int, float)):
            parts.extend(["--header", f"{name}: {value}"])
    parts.append(safe_url)
    return " ".join(shlex.quote(str(part)) for part in parts)


def redact_sensitive_text(value: str) -> str:
    import re
    text = str(value or "")
    patterns = [
        (r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/-]+=*", r"\1[REDACTED]"),
        (r"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password)\s*[:=]\s*)['\"]?[^\s,;]+", r"\1[REDACTED]"),
        (r"(?i)(cookie\s*[:=]\s*)[^\r\n]+", r"\1[REDACTED]"),
    ]
    for pattern, replacement in patterns: text = re.sub(pattern, replacement, text)
    return text


def render_hackerone_markdown(finding: Any) -> str:
    """Create a conservative Markdown draft; unknown impact is never invented."""
    from core.evidence import FindingStatus
    poc = build_curl_reproduction(finding) or "Not available: request metadata was not recorded."
    evidence = redact_sensitive_text(getattr(finding, "evidence", None) or "No raw evidence recorded; attach a sanitized request/response pair.")
    title = redact_sensitive_text(finding.title)
    description = redact_sensitive_text(finding.description or "Describe the security impact after manual validation.")
    return (f"# {title}\n\n"
            f"**Severity:** {finding.severity.value.upper()}  \n**Status:** {finding.status.value.upper()}  \n"
            f"**Affected asset:** `{finding.asset}`\n\n"
            f"## Summary\n{description}\n\n"
            f"## Steps to reproduce\n```bash\n{poc}\n```\n\n"
            f"## Evidence\n```text\n{str(evidence)[:6000]}\n```\n\n"
            "## Impact\nDocument only impact demonstrated in the authorized test environment.\n\n"
            "## Remediation\nProvide a specific mitigation after confirming the root cause.\n")
