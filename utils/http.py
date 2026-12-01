"""
Faedra Pro - Shared HTTP helpers
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations
import asyncio
import json
import random
import time
from pathlib import Path
from typing import Dict, Optional

import httpx

from core.config import FaedraConfig
from core.models import utc_now
from core.scope import ScopeError, ScopePolicy

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
]


def build_headers(config: FaedraConfig) -> Dict[str, str]:
    ua = config.scan.user_agent
    if config.stealth.enabled and config.stealth.randomize_ua:
        ua = random.choice(USER_AGENTS)
    headers = {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "DNT": "1",
        "Connection": "keep-alive",
    }
    headers.update(config.scan.extra_headers)  # e.g. program identification header
    return headers


def make_client(config: FaedraConfig, timeout: float = 12.0,
                transport: Optional[httpx.AsyncBaseTransport] = None) -> httpx.AsyncClient:
    kwargs: dict = {
        "headers": build_headers(config),
        "timeout": timeout,
        "follow_redirects": False,  # Redirects must be validated against scope before following.
    }
    if transport is not None:
        kwargs["transport"] = transport
    proxy = config.stealth.proxy if config.stealth.enabled and transport is None else None
    if proxy:
        try:
            return httpx.AsyncClient(**kwargs, proxy=proxy)
        except TypeError:
            return httpx.AsyncClient(**kwargs, proxies=proxy)
    return httpx.AsyncClient(**kwargs)


class OutOfScopeRequest(httpx.RequestError, ScopeError):
    """A request was blocked because its URL is outside the authorized scope."""

    def __init__(self, url: str, scope_name: str):
        httpx.RequestError.__init__(self, f"Blocked out-of-scope request to {url} (scope: {scope_name})")
        self.url = url


class RateLimiter:
    """Minimum-interval limiter shared by every request of one client."""

    def __init__(self, min_interval: float, jitter_ratio: float = 0.15):
        self.min_interval = max(0.0, float(min_interval))
        self.jitter_ratio = max(0.0, min(float(jitter_ratio), 1.0))
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self) -> None:
        if self.min_interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            delay = self._next - now
            if delay > 0:
                await asyncio.sleep(delay)
            # Jitter spreads bursts without attempting to evade target defenses.
            jitter = random.uniform(0.0, self.min_interval * self.jitter_ratio)
            self._next = max(now, self._next) + self.min_interval + jitter


def request_interval(config: FaedraConfig) -> float:
    """Seconds between requests: the stricter of scan.rate_limit_delay and stealth RPS."""
    interval = float(config.scan.rate_limit_delay or 0)
    rps = float(config.stealth.max_requests_per_second or 0)
    if rps > 0:
        interval = max(interval, 1.0 / rps)
    return interval


def make_scoped_client(
    config: FaedraConfig,
    scope: Optional[ScopePolicy],
    timeout: float = 10.0,
    audit_path: Optional[str | Path] = None,
    limiter: Optional[RateLimiter] = None,
    interval: Optional[float] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> httpx.AsyncClient:
    """httpx client that enforces scope, rate limit and audit logging on EVERY request.

    Defense in depth: modules already filter hosts, but this guarantees that no
    request (including future/plugin code) can leave the authorized scope.
    """
    limiter = limiter or RateLimiter(request_interval(config) if interval is None else interval)
    audit_file = Path(audit_path) if audit_path else None
    scope_name = scope.name if scope else "unrestricted"

    async def guard(request: httpx.Request) -> None:
        url = str(request.url)
        allowed = scope is None or scope.allows(url)
        if audit_file is not None:
            try:
                audit_file.parent.mkdir(parents=True, exist_ok=True)
                with audit_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({
                        "ts": utc_now().isoformat(), "method": request.method,
                        "url": url, "allowed": allowed,
                    }) + "\n")
            except OSError:
                pass
        if not allowed:
            raise OutOfScopeRequest(url, scope_name)
        await limiter.wait()

    client = make_client(config, timeout=timeout, transport=transport)
    # Target requests identify themselves honestly (plus any configured extra headers).
    client.headers["User-Agent"] = config.scan.user_agent
    client.headers.update(config.scan.extra_headers)
    client.event_hooks["request"] = [guard]
    return client
