# Uras AKAS | urasakas.com
"""Passive parameter discovery from supplied URLs and JavaScript inventories."""
from __future__ import annotations
import re
from urllib.parse import parse_qsl, urlsplit
from typing import Optional
from core.plugin_base import BaseModule
import httpx

PARAM_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{0,80})=")

def mine_parameters(urls: list[str], js_texts: list[str] | None = None) -> dict:
    params: dict[str, set[str]] = {}
    for url in urls:
        try:
            parsed = urlsplit(url)
            for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
                if key: params.setdefault(parsed.path or "/", set()).add(key)
        except ValueError: continue
    for text in js_texts or []:
        for key in PARAM_RE.findall(text): params.setdefault("<javascript>", set()).add(key)
    return {path: sorted(keys) for path, keys in sorted(params.items())}

async def fetch_wayback_urls(domain: str, limit: int = 500) -> list[str]:
    """Opt-in passive CDX lookup; only archive metadata is queried."""
    if not domain or "/" in domain or ":" in domain: return []
    params = {"url": f"*.{domain}/*", "output": "json", "fl": "original", "filter": "statuscode:200", "collapse": "urlkey", "limit": str(max(1, min(limit, 1000)))}
    async with httpx.AsyncClient(timeout=12, follow_redirects=False) as client:
        response = await client.get("https://web.archive.org/cdx/search/cdx", params=params)
        response.raise_for_status()
        rows = response.json()
    return sorted({row[0] for row in rows[1:] if isinstance(row, list) and row and isinstance(row[0], str)})

async def fetch_commoncrawl_urls(domain: str, limit: int = 500) -> list[str]:
    """Opt-in Common Crawl index lookup; only archived URL metadata is retrieved."""
    if not domain or "/" in domain or ":" in domain: return []
    async with httpx.AsyncClient(timeout=12, follow_redirects=False) as client:
        indexes = await client.get("https://index.commoncrawl.org/collinfo.json")
        indexes.raise_for_status()
        collections = indexes.json()
        if not collections: return []
        index_url = collections[0].get("cdx-api")
        if not isinstance(index_url, str): return []
        response = await client.get(index_url, params={"url": f"*.{domain}/*", "output": "json", "filter": "status:200", "fl": "url", "pageSize": str(max(1, min(limit, 1000)))})
        response.raise_for_status()
        urls = []
        for line in response.text.splitlines():
            try:
                value = __import__("json").loads(line).get("url")
                if isinstance(value, str): urls.append(value)
            except (ValueError, AttributeError): continue
        return sorted(set(urls))[:limit]


class ParamMinerModule(BaseModule):
    name="param_miner"; description="Passive URL and JavaScript parameter inventory"; version="1.0.0"
    categories=["recon", "passive"]; is_active=False
    def self_test(self) -> dict:
        try:
            result = mine_parameters(
                ["https://example.invalid/items?id=1&sort=name"],
                ['fetch("/api/users?token=x&limit=10")']
            )
            assert result["/items"] == ["id", "sort"]
            assert result["<javascript>"] == ["limit", "token"]
            return {"status": "pass", "reason": "URL and JavaScript parameter extraction passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None):
        result=self.create_result(target); context=context or {}
        urls=[]
        for candidate in list(context.get("urls", [])) + list(context.get("endpoints", [])):
            if not isinstance(candidate, str): continue
            if candidate.startswith(("http://", "https://")):
                if self.is_in_scope(candidate): urls.append(candidate)
            elif candidate.startswith("/"):
                urls.append(candidate)
        js_texts=list(context.get("js_texts", []))
        domain = target.split("://")[-1].split("/")[0]
        if context.get("use_wayback_cdx") is True:
            try:
                archive_urls = await fetch_wayback_urls(domain)
                urls.extend(u for u in archive_urls if self.is_in_scope(u))
                result.raw["wayback_urls_collected"] = len(archive_urls)
            except Exception as exc:
                result.errors.append(f"Wayback CDX unavailable: {type(exc).__name__}")
        if context.get("use_commoncrawl") is True:
            try:
                archive_urls = await fetch_commoncrawl_urls(domain)
                urls.extend(u for u in archive_urls if self.is_in_scope(u))
                result.raw["commoncrawl_urls_collected"] = len(archive_urls)
            except Exception as exc:
                result.errors.append(f"Common Crawl unavailable: {type(exc).__name__}")
        result.raw["parameters"]=mine_parameters(urls, js_texts)
        result.stats={"urls_examined":len(urls),"parameter_names":sum(len(v) for v in result.raw["parameters"].values())}
        return result
