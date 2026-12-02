# Uras AKAS | urasakas.com
"""
Faedra Pro - Stealth & Evasion Layer
Author: Uras AKAS | urasakas.com

Shared stealth capabilities used by other modules:
- User-Agent rotation (modern browser set)
- Configurable delay / rate limiting with jitter
- Optional HTTP proxy support
- Header normalization (Accept-Language, DNT, etc.)
- Standalone probe to validate connectivity under stealth settings
"""

from __future__ import annotations
import asyncio
import random
from typing import Dict, Optional
from urllib.parse import urlparse

import httpx

from core.plugin_base import BaseModule
from core.models import ModuleResult, Finding, Severity


USER_AGENTS = [
    # Chrome
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    # Firefox
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.3; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0",
    # Safari
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    # Edge
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0",
]

ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "en-US,en;q=0.8,tr;q=0.7",
    "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
]


class StealthModule(BaseModule):
    name = "stealth"
    description = "Stealth layer (UA rotation, rate-limit, proxy, header normalization)"
    version = "1.3.0"
    categories = ["support"]
    is_active = False

    def self_test(self) -> dict:
        try:
            breaker = LatencyCircuitBreaker(consecutive_limit=2)
            assert breaker.observe(403, 0.2) is True
            assert breaker.observe(429, 0.2) is False
            assert breaker.open is True
            assert "cloudflare" in identify_waf({"cf-ray": "synthetic"})
            assert "akamai" in identify_waf({"server": "AkamaiGHost"})
            assert identify_waf({}) == []
            return {"status": "pass", "reason": "Circuit breaker and WAF signature checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        cfg = self.config.stealth

        self.log("Applying / validating stealth configuration")

        result.raw["stealth_config"] = {
            "enabled": cfg.enabled,
            "randomize_ua": cfg.randomize_ua,
            "proxy": bool(cfg.proxy),
            "max_rps": cfg.max_requests_per_second,
            "ua_pool_size": len(USER_AGENTS),
        }

        # Inject helpers so downstream modules can reuse stealth behavior
        if context is not None:
            context["stealth"] = {
                "get_headers": self.get_headers,
                "get_client_kwargs": self.get_client_kwargs,
                "delay": self.adaptive_delay,
                "enabled": cfg.enabled,
            }

        probe_ok = None
        if cfg.enabled:
            probe_ok = await self._probe_with_stealth(target)
            result.stats["stealth_probe_ok"] = probe_ok
            if not probe_ok:
                self.add_finding(result, Finding(
                    title="Stealth probe could not reach target",
                    description=(
                        "Outbound request with current stealth settings (proxy/UA) "
                        "did not receive a usable response. Check proxy and network."
                    ),
                    severity=Severity.INFO,
                    module=self.name,
                    asset=target,
                    tags=["stealth", "connectivity"],
                ))
            else:
                self.add_finding(result, Finding(
                    title="Stealth connectivity probe succeeded",
                    description="Target reachable under current stealth settings",
                    severity=Severity.INFO,
                    confidence=0.9,
                    module=self.name,
                    asset=target,
                    tags=["stealth", "connectivity"],
                ))

        if cfg.proxy:
            parsed = urlparse(cfg.proxy if "://" in cfg.proxy else f"http://{cfg.proxy}")
            self.add_finding(result, Finding(
                title="HTTP proxy configured for outbound requests",
                description=f"Scheme={parsed.scheme or 'http'} host={parsed.hostname or '?'}",
                severity=Severity.INFO,
                module=self.name,
                asset=target,
                tags=["stealth", "proxy"],
            ))

        result.stats.update({
            "enabled": cfg.enabled,
            "proxy_configured": bool(cfg.proxy),
            "max_rps": cfg.max_requests_per_second,
            "randomize_ua": cfg.randomize_ua,
        })
        self.log(
            f"Stealth ready — enabled={cfg.enabled} proxy={'yes' if cfg.proxy else 'no'} "
            f"rps={cfg.max_requests_per_second}",
            "success",
        )
        return result

    def get_headers(self) -> Dict[str, str]:
        """Return a stealth-aware header set."""
        ua = self.config.scan.user_agent
        if self.config.stealth.randomize_ua:
            ua = random.choice(USER_AGENTS)
        return {
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": random.choice(ACCEPT_LANGUAGES),
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Cache-Control": "max-age=0",
        }

    def get_client_kwargs(self) -> dict:
        """Return kwargs suitable for httpx.AsyncClient."""
        kwargs: dict = {
            "headers": self.get_headers(),
            "timeout": 15.0,
            "follow_redirects": False,
        }
        if self.config.stealth.proxy:
            kwargs["proxy"] = self.config.stealth.proxy
        return kwargs

    async def adaptive_delay(self):
        """Sleep according to configured max RPS (with jitter)."""
        rps = max(float(self.config.stealth.max_requests_per_second or 5.0), 0.2)
        base = 1.0 / rps
        jitter = random.uniform(0, base * 0.4)
        await asyncio.sleep(base + jitter)

    async def _probe_with_stealth(self, target: str) -> bool:
        try:
            host = urlparse(target).netloc if "://" in target else target
            async with self.http_client(8.0) as client:
                for scheme in ("https", "http"):
                    url = f"{scheme}://{host}"
                    if not self.is_in_scope(url):
                        continue
                    try:
                        resp = await client.head(url, timeout=8.0)
                        if resp.status_code < 500:
                            return True
                    except httpx.HTTPError:
                        try:
                            resp = await client.get(url, timeout=8.0)
                            if resp.status_code < 500:
                                return True
                        except httpx.HTTPError:
                            continue
        except Exception as e:
            self.log(f"Stealth probe error: {e}", "debug")
        return False


class LatencyCircuitBreaker:
    """Stops a path-discovery sequence when a target is slow or rate-limiting."""
    def __init__(self, max_average_seconds: float = 2.0, consecutive_limit: int = 3, sample_window: int = 10):
        from collections import deque
        self.samples = deque(maxlen=max(1, sample_window)); self.consecutive_limit = max(1, consecutive_limit)
        self.max_average_seconds = max(0.1, max_average_seconds); self.blocked_streak = 0; self.open = False

    def observe(self, status_code: int, latency_seconds: float) -> bool:
        self.samples.append(max(0.0, float(latency_seconds)))
        self.blocked_streak = self.blocked_streak + 1 if status_code in (403, 429) else 0
        average = sum(self.samples) / len(self.samples)
        if self.blocked_streak >= self.consecutive_limit or (len(self.samples) >= self.samples.maxlen and average > self.max_average_seconds):
            self.open = True
        return not self.open


def identify_waf(headers: dict[str, str], body: str = "") -> list[str]:
    combined = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).casefold() + " " + (body or "")[:4000].casefold()
    signatures = {"cloudflare": ("cf-ray", "__cf_bm", "cloudflare"), "akamai": ("akamai", "_abck", "ak_bmsc", "reference #"),
                  "aws_waf": ("awselb", "aws-waf", "x-amzn-waf")}
    return [name for name, needles in signatures.items() if any(n in combined for n in needles)]
