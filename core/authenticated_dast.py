"""Authenticated browser DAST for explicitly allowlisted, read-only journeys.

Uses a pre-provisioned Playwright storage-state file. It does not automate
credential entry, submit forms, click destructive controls, fuzz inputs, or
follow requests outside the exact approved origin and scope.
"""
from __future__ import annotations
import asyncio
import json
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any
from core.dast_engine import normalize_http_url, _dns_preflight

def _origin(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    return p.scheme, (p.hostname or "").lower(), p.port or (443 if p.scheme == "https" else 80)

async def authenticated_browser_assessment(start_urls: list[str], scope_policy: Any, *,
        storage_state_path: str | Path, max_pages: int = 20, timeout_ms: int = 12000) -> dict[str, Any]:
    state = Path(storage_state_path)
    if not state.is_file():
        raise ValueError("A local Playwright storage-state JSON file is required")
    if state.stat().st_size > 5_000_000:
        raise ValueError("Storage-state file exceeds 5 MB")
    try:
        parsed = json.loads(state.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("Storage-state file is not valid JSON") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("cookies", []), list):
        raise ValueError("Invalid Playwright storage-state schema")
    urls = list(dict.fromkeys(normalize_http_url(u) for u in start_urls))
    if not urls:
        raise ValueError("At least one start URL is required")
    origins = {_origin(u) for u in urls}
    if len(origins) != 1:
        raise ValueError("A browser journey must use one exact origin per run")
    pinned_addresses: dict[str, str] = {}
    for url in urls:
        scope_policy.assert_target(url)
        host = urlsplit(url).hostname or ""
        resolved = await _dns_preflight(url, scope_policy)
        if host:
            # Pin Chromium's resolver to the preflight-validated address to reduce DNS-rebinding TOCTOU.
            pinned_addresses[host] = resolved[0]
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        return {"engine": "Playwright authenticated DAST", "status": "unavailable",
                "error": "Install playwright and run playwright install chromium",
                "coverage": {"pages": 0}}
    visited: set[str] = set()
    queue = list(urls)
    pages, blocked = [], []
    async with async_playwright() as p:
        resolver_rules = []
        for host, address in sorted(pinned_addresses.items()):
            try:
                ipaddress.ip_address(host)
            except ValueError:
                try:
                    parsed_ip = ipaddress.ip_address(address)
                    mapped = f"[{parsed_ip}]" if parsed_ip.version == 6 else str(parsed_ip)
                    resolver_rules.append(f"MAP {host} {mapped}")
                except ValueError:
                    continue
        launch_args = ["--host-resolver-rules=" + ", ".join(resolver_rules)] if resolver_rules else []
        browser = await p.chromium.launch(headless=True, args=launch_args)
        context = await browser.new_context(storage_state=str(state), ignore_https_errors=False,
                                            service_workers="block")
        page = await context.new_page()
        page.set_default_timeout(min(max(int(timeout_ms), 3000), 30000))
        async def guard(route):
            request_url = route.request.url
            try:
                normalized = normalize_http_url(request_url)
                if _origin(normalized) != next(iter(origins)):
                    blocked.append({"url_origin": str(_origin(normalized)), "reason": "cross_origin_blocked"})
                    return await route.abort()
                scope_policy.assert_target(normalized)
                await _dns_preflight(normalized, scope_policy)
                if route.request.method not in {"GET", "HEAD"}:
                    blocked.append({"method": route.request.method, "reason": "non_read_only_method_blocked"})
                    return await route.abort()
                return await route.continue_()
            except Exception:
                blocked.append({"reason": "scope_or_url_guard_blocked"})
                return await route.abort()
        await context.route("**/*", guard)
        try:
            while queue and len(visited) < min(max(int(max_pages), 1), 100):
                url = queue.pop(0)
                if url in visited: continue
                visited.add(url)
                try:
                    response = await page.goto(url, wait_until="domcontentloaded", timeout=min(max(int(timeout_ms), 3000), 30000))
                    if response is None:
                        pages.append({"url": url, "status": "no_document_response"})
                        continue
                    headers = {k.lower(): v for k, v in (await response.all_headers()).items()}
                    title = await page.title()
                    links = await page.locator("a[href]").evaluate_all(
                        "(els) => els.map(a => a.href).slice(0, 500)")
                    internal = []
                    for link in links:
                        try:
                            normalized = normalize_http_url(link)
                            if _origin(normalized) == next(iter(origins)) and normalized not in visited:
                                scope_policy.assert_target(normalized)
                                internal.append(normalized)
                        except Exception:
                            continue
                    queue.extend(x for x in internal if x not in visited and x not in queue)
                    body_text = (await page.locator("body").inner_text(timeout=3000))[:20000]
                    auth_markers = ["logout", "sign out", "profile", "account"]
                    login_markers = ["sign in", "log in", "login", "password"]
                    auth_state = ("likely_authenticated" if any(x in body_text.lower() for x in auth_markers)
                                  else "login_page_or_unknown" if any(x in body_text.lower() for x in login_markers)
                                  else "unknown")
                    pages.append({"url": url, "http_status": response.status, "title": title[:300],
                                  "auth_state": auth_state, "content_type": headers.get("content-type", ""),
                                  "security_headers": {k: headers.get(k) for k in
                                    ("content-security-policy", "strict-transport-security",
                                     "x-content-type-options", "referrer-policy")},
                                  "same_origin_links_discovered": len(internal)})
                except Exception as exc:
                    pages.append({"url": url, "status": "navigation_error", "error_type": type(exc).__name__})
        finally:
            await context.close()
            await browser.close()
    return {"engine": "Playwright authenticated DAST", "status": "completed",
            "authenticated_session_supplied": True, "pages": pages, "visited_count": len(visited),
            "blocked_requests": blocked[:500], "coverage": {"mode": "same_origin_read_only_crawl",
            "max_pages": min(max(int(max_pages), 1), 100), "forms_submitted": 0,
            "state_changing_requests": 0, "cross_origin_requests": "blocked"},
            "limitations": ["Authentication is inferred from page markers; configure app-specific assertions for certainty.",
                            "This crawler does not test authorization boundaries by changing identities.",
                            "No form submission, mutation, fuzzing, or exploit validation is performed."]}
