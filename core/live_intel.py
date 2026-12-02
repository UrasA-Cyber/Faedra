"""Opt-in live vulnerability intelligence adapters with bounded caching.

Only fixed HTTPS vendor endpoints are contacted. Callers cannot provide URLs.
The cache is usable offline; missing/stale feeds are reported as such rather
than interpreted as evidence that a package is safe.
"""
from __future__ import annotations
import json
import os
import time
from pathlib import Path
from typing import Any

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
KEV_CATALOG = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_ADVISORY_API = "https://api.github.com/advisories"


class IntelligenceError(RuntimeError):
    pass


class LiveVulnerabilityIntelligence:
    def __init__(self, cache_dir: str | Path = "data/intel_cache", ttl_seconds: int = 21600,
                 timeout_seconds: float = 12.0):
        self.cache_dir = Path(cache_dir)
        self.ttl_seconds = max(60, int(ttl_seconds))
        self.timeout_seconds = min(max(float(timeout_seconds), 2.0), 30.0)

    def _cache_path(self, key: str) -> Path:
        import hashlib
        return self.cache_dir / (hashlib.sha256(key.encode()).hexdigest() + ".json")

    def _read_cache(self, key: str) -> tuple[Any | None, bool]:
        path = self._cache_path(key)
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
            return item.get("payload"), (time.time() - float(item.get("stored_at", 0))) <= self.ttl_seconds
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return None, False

    def _write_cache(self, key: str, payload: Any) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        path = self._cache_path(key)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"stored_at": time.time(), "payload": payload}, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)

    async def _get_json(self, url: str, *, params: dict[str, str] | None = None,
                        headers: dict[str, str] | None = None) -> Any:
        import httpx
        async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False,
                                     headers={"User-Agent": "Faedra-Security-Platform/10.0"}) as client:
            response = await client.get(url, params=params, headers=headers)
            response.raise_for_status()
            if len(response.content) > 12_000_000:
                raise IntelligenceError("Intelligence response exceeded 12 MB safety limit")
            data = response.json()
            if not isinstance(data, (dict, list)):
                raise IntelligenceError("Intelligence provider returned an unsupported JSON response")
            return data

    async def _post_json(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        import httpx
        async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False,
                                     headers={"User-Agent": "Faedra-Security-Platform/10.0"}) as client:
            response = await client.post(url, json=payload)
            response.raise_for_status()
            if len(response.content) > 12_000_000:
                raise IntelligenceError("Intelligence response exceeded 12 MB safety limit")
            data = response.json()
            if not isinstance(data, dict):
                raise IntelligenceError("Intelligence provider returned a non-object JSON response")
            return data

    async def osv_batch(self, components: list[dict[str, Any]], *, offline: bool = False) -> dict[str, Any]:
        packages = []
        for component in components[:500]:
            name, version, ecosystem = component.get("name"), component.get("version"), component.get("ecosystem")
            mapping = {"pypi": "PyPI", "npm": "npm", "cargo": "crates.io", "golang": "Go"}
            if name and version and ecosystem in mapping:
                packages.append({"package": {"name": str(name), "ecosystem": mapping[ecosystem]}, "version": str(version)})
        key = "osv:" + json.dumps(packages, sort_keys=True)
        cached, fresh = self._read_cache(key)
        if cached is not None and (fresh or offline):
            return {"source": "OSV", "status": "cached_fresh" if fresh else "cached_stale_offline", "results": cached.get("results", [])}
        if offline:
            return {"source": "OSV", "status": "unavailable_offline", "results": [], "limitations": ["No usable cached response"]}
        if not packages:
            return {"source": "OSV", "status": "not_applicable", "results": []}
        try:
            payload = await self._post_json(OSV_BATCH, {"queries": packages})
            results = payload.get("results", [])
            if not isinstance(results, list) or len(results) != len(packages):
                raise IntelligenceError("OSV response did not match submitted query count")
            self._write_cache(key, {"results": results})
            return {"source": "OSV", "status": "live", "results": results, "queried_components": len(packages)}
        except Exception as exc:
            if cached is not None:
                return {"source": "OSV", "status": "cached_stale_after_error", "results": cached.get("results", []), "error": type(exc).__name__}
            return {"source": "OSV", "status": "error", "results": [], "error": type(exc).__name__}

    async def cisa_kev(self, *, offline: bool = False) -> dict[str, Any]:
        key = "cisa:kev:catalog"
        cached, fresh = self._read_cache(key)
        if cached is not None and (fresh or offline):
            return {"source": "CISA KEV", "status": "cached_fresh" if fresh else "cached_stale_offline", "catalog": cached}
        if offline:
            return {"source": "CISA KEV", "status": "unavailable_offline", "catalog": None}
        try:
            data = await self._get_json(KEV_CATALOG)
            vulnerabilities = data.get("vulnerabilities")
            if not isinstance(vulnerabilities, list):
                raise IntelligenceError("CISA KEV schema missing vulnerabilities array")
            self._write_cache(key, data)
            return {"source": "CISA KEV", "status": "live", "catalog": data}
        except Exception as exc:
            return {"source": "CISA KEV", "status": "cached_stale_after_error" if cached is not None else "error",
                    "catalog": cached, "error": type(exc).__name__}

    async def epss(self, cve_ids: list[str], *, offline: bool = False) -> dict[str, Any]:
        valid = sorted({x.upper() for x in cve_ids if isinstance(x, str) and x.upper().startswith("CVE-")})[:100]
        key = "epss:" + ",".join(valid)
        cached, fresh = self._read_cache(key)
        if cached is not None and (fresh or offline):
            return {"source": "FIRST EPSS", "status": "cached_fresh" if fresh else "cached_stale_offline", "data": cached}
        if offline or not valid:
            return {"source": "FIRST EPSS", "status": "unavailable_offline" if offline else "not_applicable", "data": []}
        try:
            data = await self._get_json(EPSS_API, params={"cve": ",".join(valid)})
            rows = data.get("data")
            if not isinstance(rows, list):
                raise IntelligenceError("EPSS schema missing data array")
            self._write_cache(key, rows)
            return {"source": "FIRST EPSS", "status": "live", "data": rows}
        except Exception as exc:
            return {"source": "FIRST EPSS", "status": "cached_stale_after_error" if cached is not None else "error",
                    "data": cached or [], "error": type(exc).__name__}

    async def nvd_cve(self, cve_id: str, *, offline: bool = False) -> dict[str, Any]:
        cve = str(cve_id).upper().strip()
        if not __import__("re").fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            raise ValueError("A valid CVE identifier is required")
        key = "nvd:" + cve
        cached, fresh = self._read_cache(key)
        if cached is not None and (fresh or offline):
            return {"source": "NVD", "status": "cached_fresh" if fresh else "cached_stale_offline", "data": cached}
        if offline:
            return {"source": "NVD", "status": "unavailable_offline", "data": None}
        headers = {}
        api_key = os.getenv("NVD_API_KEY", "").strip()
        if api_key:
            headers["apiKey"] = api_key
        try:
            data = await self._get_json(NVD_CVE_API, params={"cveId": cve}, headers=headers)
            if not isinstance(data.get("vulnerabilities"), list):
                raise IntelligenceError("NVD schema missing vulnerabilities array")
            self._write_cache(key, data)
            return {"source": "NVD", "status": "live", "data": data}
        except Exception as exc:
            return {"source": "NVD", "status": "cached_stale_after_error" if cached is not None else "error",
                    "data": cached, "error": type(exc).__name__}

    async def github_advisory(self, ghsa_or_cve: str, *, offline: bool = False) -> dict[str, Any]:
        import re
        identifier = str(ghsa_or_cve).upper().strip()
        ghsa_valid = bool(re.fullmatch(r"GHSA-[23456789CFGHJMPQRVWX]{4}-[23456789CFGHJMPQRVWX]{4}-[23456789CFGHJMPQRVWX]{4}", identifier))
        cve_valid = bool(re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier))
        if not (ghsa_valid or cve_valid):
            raise ValueError("A valid GHSA or CVE identifier is required")
        key = "github-advisory:" + identifier
        cached, fresh = self._read_cache(key)
        if cached is not None and (fresh or offline):
            return {"source": "GitHub Advisory Database", "status": "cached_fresh" if fresh else "cached_stale_offline", "data": cached}
        if offline:
            return {"source": "GitHub Advisory Database", "status": "unavailable_offline", "data": None}
        try:
            if ghsa_valid:
                data = await self._get_json(f"{GITHUB_ADVISORY_API}/{identifier}", headers={"Accept": "application/vnd.github+json"})
                if not isinstance(data, dict) or str(data.get("ghsa_id", "")).upper() != identifier:
                    raise IntelligenceError("GitHub advisory response did not match the requested GHSA identifier")
            else:
                rows = await self._get_json(GITHUB_ADVISORY_API, params={"cve_id": identifier, "per_page": "100"},
                                            headers={"Accept": "application/vnd.github+json"})
                if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                    raise IntelligenceError("GitHub advisory search returned an invalid collection")
                data = {"advisories": rows}
            self._write_cache(key, data)
            return {"source": "GitHub Advisory Database", "status": "live", "data": data}
        except Exception as exc:
            return {"source": "GitHub Advisory Database", "status": "cached_stale_after_error" if cached is not None else "error",
                    "data": cached, "error": type(exc).__name__}
