"""Conservative, authenticated-capable DAST baseline (read-only HTTP GET).

No fuzzing, payload injection, state-changing verbs, authentication bypass,
or WAF evasion is performed. Authentication headers/cookies must be supplied
by the authorized operator and are never written to reports.
"""
from __future__ import annotations
import hashlib
import ipaddress
import asyncio
import socket
import re
from urllib.parse import urlsplit, urlunsplit
from typing import Any

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS missing on HTTPS response",
    "content-security-policy": "Content-Security-Policy missing",
    "x-content-type-options": "X-Content-Type-Options missing",
    "referrer-policy": "Referrer-Policy missing",
}


def normalize_http_url(value: str) -> str:
    parts = urlsplit(str(value).strip())
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ValueError("Only absolute HTTP(S) URLs are supported")
    if parts.username or parts.password:
        raise ValueError("Credentials must not be embedded in URLs")
    host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if not re.fullmatch(r"[a-z0-9.-]+", host) or ".." in host:
            raise ValueError("Invalid hostname")
    port = parts.port
    netloc = f"[{host}]" if ":" in host else host
    if port and not ((parts.scheme.lower() == "https" and port == 443) or (parts.scheme.lower() == "http" and port == 80)):
        netloc += f":{port}"
    path = parts.path or "/"
    # Normalize dot segments while preserving query semantics.
    stack = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if stack: stack.pop()
        else:
            stack.append(segment)
    normalized_path = "/" + "/".join(stack)
    if path.endswith("/") and not normalized_path.endswith("/"):
        normalized_path += "/"
    return urlunsplit((parts.scheme.lower(), netloc, normalized_path, parts.query, ""))


def normalize_headers(headers: dict[str, str] | None) -> dict[str, str]:
    result = {}
    for key, value in (headers or {}).items():
        name = str(key).strip().lower()
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", name):
            raise ValueError("Invalid HTTP header name")
        if "\r" in str(value) or "\n" in str(value):
            raise ValueError("HTTP header value contains a line break")
        if name in {"host", "content-length", "connection", "transfer-encoding"}:
            continue
        result[name] = str(value).strip()
    return result


def _explicitly_allows_ip(scope_policy: Any, address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if address in getattr(scope_policy, "ips", []):
        return True
    for network in getattr(scope_policy, "cidrs", []):
        try:
            if ip in ipaddress.ip_network(network, strict=False):
                return True
        except ValueError:
            continue
    return False


async def _dns_preflight(url: str, scope_policy: Any) -> list[str]:
    host = urlsplit(url).hostname
    if not host:
        raise ValueError("URL host is missing")
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        loop = asyncio.get_running_loop()
        records = await loop.getaddrinfo(host, urlsplit(url).port or (443 if url.startswith("https:") else 80),
                                         type=socket.SOCK_STREAM)
        addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise ValueError("DNS returned no addresses")
    blocked = [address for address in addresses if not ipaddress.ip_address(address).is_global
               and not _explicitly_allows_ip(scope_policy, address)]
    if blocked:
        raise PermissionError("DNS resolved to non-public addresses not explicitly allowlisted: " + ", ".join(blocked))
    return addresses


async def assess_endpoints(endpoints: list[str], scope_policy: Any, *, headers: dict[str, str] | None = None,
                           timeout_seconds: float = 8.0, max_endpoints: int = 50) -> dict[str, Any]:
    import httpx
    endpoint_limit = min(max(int(max_endpoints), 1), 500)
    normalized = list(dict.fromkeys(normalize_http_url(url) for url in endpoints))[:endpoint_limit]
    safe_headers = normalize_headers(headers)
    observations = []
    for url in normalized:
        # Scope check occurs immediately before each outbound request.
        scope_policy.assert_target(url)
        try:
            resolved_addresses = await _dns_preflight(url, scope_policy)
            async with httpx.AsyncClient(timeout=min(max(timeout_seconds, 2.0), 20.0),
                                         follow_redirects=False, verify=True, trust_env=False) as client:
                response = await client.get(url, headers=safe_headers)
            response_headers = {k.lower(): v for k, v in response.headers.items()}
            findings = []
            for header, message in SECURITY_HEADERS.items():
                if url.startswith("https://") and header == "strict-transport-security" and header not in response_headers:
                    findings.append({"check": header, "message": message, "confidence": "observation"})
                elif header != "strict-transport-security" and header not in response_headers:
                    findings.append({"check": header, "message": message, "confidence": "observation"})
            server_banner = response_headers.get("server", "")
            if server_banner:
                findings.append({"check": "server_banner", "message": "Server header discloses product metadata",
                                 "value_hash": hashlib.sha256(server_banner.encode()).hexdigest()[:12]})
            waf_signals = [key for key in ("cf-ray", "x-sucuri-id", "x-akamai-transformed", "x-waf-event-info") if key in response_headers]
            observations.append({"url": url, "resolved_addresses": resolved_addresses, "status_code": response.status_code,
                                 "content_type": response_headers.get("content-type", ""),
                                 "findings": findings, "waf_signals": waf_signals,
                                 "waf_interpretation": "possible filtering layer; no bypass attempted" if waf_signals or response.status_code in (403, 406, 429) else "not_observed",
                                 "redirect_not_followed": response.is_redirect,
                                 "authenticated_request": bool(safe_headers)})
        except Exception as exc:
            observations.append({"url": url, "error": type(exc).__name__, "status": "request_failed"})
    return {"engine": "Faedra Read-only DAST Baseline", "status": "completed", "method": "GET-only",
            "endpoint_count": len(normalized), "observations": observations,
            "limitations": ["No payload-based injection or exploit validation is performed.",
                            "Only supplied endpoints are assessed; crawl and browser workflows are not included.",
                            "Authentication depends on operator-supplied headers; secrets are not persisted.",
                            "Security-header observations are not proof of exploitable vulnerabilities.",
                            "DNS is preflight-checked, but HTTP client's later resolution is not IP-pinned; use controlled DNS/network egress for high-assurance assessments."]}
