# Uras AKAS | urasakas.com
"""Passive JavaScript and source-map inventory for in-scope web assets."""
from __future__ import annotations
import json, re
from typing import Optional
from urllib.parse import urljoin, urlparse
import httpx
from bs4 import BeautifulSoup
from core.plugin_base import BaseModule
from core.models import Finding, Severity

ROUTE_RE = re.compile(r"(?:['\"`])((?:https?://[^'\"`]+)?/(?:api|graphql|v[0-9]+|rest|auth)[A-Za-z0-9_./?=&${}-]*)['\"`]", re.I)
HOST_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?:/[A-Za-z0-9_./?=&%-]*)?")
SOURCE_MAP_RE = re.compile(r"sourceMappingURL=([^\s*]+)")
SECRET_RE = re.compile(r"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]")


def analyze_javascript(text: str) -> dict:
    routes = sorted(set(ROUTE_RE.findall(text)))
    hosts = sorted(set(HOST_RE.findall(text)))
    maps = sorted(set(SOURCE_MAP_RE.findall(text)))
    # Values are intentionally not returned: only locations and redacted indicators.
    secrets = [{"kind": m.group(0).split("=")[0].split(":")[0].strip(), "redacted": True} for m in SECRET_RE.finditer(text)]
    return {"routes": routes, "urls": hosts, "source_maps": maps, "secret_indicators": secrets,
            "bytes_analyzed": len(text.encode("utf-8", "ignore"))}


class JSAnalyzerModule(BaseModule):
    name = "js_analyzer"; description = "Passive JavaScript and source-map analysis"; version = "1.0.0"
    categories = ["recon", "web", "passive"]; is_active = False

    def self_test(self) -> dict:
        try:
            result = analyze_javascript(
                'const api = "/api/v1/users"; '
                'const api_key = "abcdefghijklmnop1234"; '
                '//# sourceMappingURL=app.js.map'
            )
            assert "/api/v1/users" in result["routes"]
            assert "app.js.map" in result["source_maps"]
            assert result["secret_indicators"]
            assert all(x["redacted"] for x in result["secret_indicators"])
            return {"status": "pass", "reason": "Route, source-map and secret-redaction checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None):
        result = self.create_result(target); context = context or {}
        urls = set(context.get("js_urls", [])); base = target if target.startswith("http") else "https://" + target
        if not self.is_in_scope(base):
            result.success = False; result.errors.append("Target outside authorized scope"); return result
        try:
            async with self.http_client(12) as client:
                response = await client.get(base)
                if response.status_code < 400:
                    soup = BeautifulSoup(response.text, "html.parser")
                    for tag in soup.find_all("script", src=True): urls.add(urljoin(str(response.url), tag["src"]))
                checked = 0; aggregate = {"routes": set(), "urls": set(), "source_maps": set(), "secret_indicators": [], "js_files": 0}
                for url in sorted(urls):
                    if checked >= 30 or not self.is_in_scope(url): continue
                    checked += 1
                    try:
                        resp = await client.get(url)
                        if resp.status_code != 200 or len(resp.content) > 2_000_000: continue
                        data = analyze_javascript(resp.text); aggregate["js_files"] += 1
                        for key in ("routes", "urls", "source_maps"): aggregate[key].update(data[key])
                        aggregate["secret_indicators"].extend({"url": url, **x} for x in data["secret_indicators"])
                        map_candidates = list(data["source_maps"])
                        if not map_candidates and url.lower().endswith(".js"):
                            map_candidates.append(url + ".map")
                        for map_path in map_candidates:
                            map_url = urljoin(url, map_path)
                            if self.is_in_scope(map_url):
                                try:
                                    mr = await client.get(map_url)
                                    if mr.status_code == 200 and len(mr.content) <= 4_000_000:
                                        payload = mr.json()
                                        aggregate["routes"].update(analyze_javascript("\n".join(str(item or "") for item in (payload.get("sourcesContent") or [])))["routes"])
                                except (ValueError, httpx.HTTPError): pass
                    except httpx.HTTPError as exc: result.errors.append(f"JS fetch failed: {type(exc).__name__}")
                normalized = {k: sorted(v) if isinstance(v, set) else v for k,v in aggregate.items()}
                result.raw["js_analysis"] = normalized
                result.stats = {"js_files": aggregate["js_files"], "routes": len(normalized["routes"]), "source_maps": len(normalized["source_maps"]), "secret_indicators": len(normalized["secret_indicators"])}
                for indicator in normalized["secret_indicators"]:
                    result.findings.append(Finding(title="Potential client-side secret indicator", description="A credential-like assignment was detected; value was not retained. Validate whether it is public/client-safe and rotate only if confirmed exposed.", severity=Severity.INFO, confidence=.35, module=self.name, asset=indicator["url"], tags=["javascript", "secret-indicator", "unverified"], raw=indicator))
        except httpx.HTTPError as exc: result.success = False; result.errors.append(f"HTML fetch failed: {type(exc).__name__}")
        return result
