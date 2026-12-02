"""Opt-in periodic threat-intelligence refresh service."""
from __future__ import annotations
import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from core.live_intel import LiveVulnerabilityIntelligence

class ThreatIntelScheduler:
    def __init__(self, *, cache_dir: str | Path = "data/intel_cache",
                 state_file: str | Path = "data/intel_scheduler_state.json",
                 interval_seconds: int = 21600, intel: Any = None):
        self.intel = intel or LiveVulnerabilityIntelligence(cache_dir=cache_dir)
        self.state_file = Path(state_file)
        self.interval_seconds = min(max(int(interval_seconds), 300), 86400)
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    async def refresh_once(self, *, cve_ids: list[str] | None = None,
                           components: list[dict[str, Any]] | None = None,
                           advisory_ids: list[str] | None = None) -> dict[str, Any]:
        results = [await self.intel.cisa_kev(offline=False)]
        import re
        valid_cves = sorted({x.upper() for x in (cve_ids or [])
                             if isinstance(x, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", x.upper())})[:50]
        if valid_cves:
            results.append(await self.intel.epss(valid_cves, offline=False))
            for cve in valid_cves:
                results.append(await self.intel.nvd_cve(cve, offline=False))
        safe_components = [x for x in (components or []) if isinstance(x, dict) and
                           isinstance(x.get("name"), str) and isinstance(x.get("version"), str) and
                           isinstance(x.get("ecosystem"), str)][:500]
        if safe_components:
            results.append(await self.intel.osv_batch(safe_components, offline=False))
        valid_advisories = sorted({str(x).upper() for x in (advisory_ids or [])
                                   if isinstance(x, str) and
                                   (re.fullmatch(r"CVE-\d{4}-\d{4,}", x.upper()) or
                                    re.fullmatch(r"GHSA-[23456789CFGHJMPQRVWX]{4}-[23456789CFGHJMPQRVWX]{4}-[23456789CFGHJMPQRVWX]{4}", x.upper()))})[:100]
        for advisory_id in valid_advisories:
            results.append(await self.intel.github_advisory(advisory_id, offline=False))

        def count_records(result: dict[str, Any]) -> int | None:
            catalog = result.get("catalog")
            if isinstance(catalog, dict) and isinstance(catalog.get("vulnerabilities"), list):
                return len(catalog["vulnerabilities"])
            for key in ("data", "results"):
                value = result.get(key)
                if isinstance(value, list): return len(value)
                if isinstance(value, dict):
                    for nested in ("advisories", "vulnerabilities", "results"):
                        if isinstance(value.get(nested), list): return len(value[nested])
            return None

        payload = {"refreshed_at": datetime.now(timezone.utc).isoformat(),
                   "results": [{"source": r.get("source"), "status": r.get("status"),
                                "record_count": count_records(r)} for r in results]}
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        temp = self.state_file.with_suffix(self.state_file.suffix + ".tmp")
        temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temp, self.state_file)
        return payload

    @staticmethod
    def _read_json_list(path_value: str, *, max_items: int) -> list[Any]:
        if not path_value:
            return []
        try:
            payload = json.loads(Path(path_value).read_text(encoding="utf-8"))
            return [item for item in payload[:max_items] if isinstance(item, dict)] if isinstance(payload, list) else []
        except (OSError, ValueError, TypeError):
            return []

    @staticmethod
    def _read_lines(path_value: str, *, max_items: int) -> list[str]:
        if not path_value:
            return []
        try:
            return [line.strip() for line in Path(path_value).read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.lstrip().startswith("#")][:max_items]
        except OSError:
            return []

    async def _loop(self):
        while not self._stop.is_set():
            try:
                components = self._read_json_list(os.getenv("FAEDRA_INTEL_COMPONENTS_FILE", ""), max_items=500)
                cves = self._read_lines(os.getenv("FAEDRA_INTEL_CVE_FILE", ""), max_items=50)
                advisory_ids = self._read_lines(os.getenv("FAEDRA_INTEL_ADVISORY_IDS_FILE", ""), max_items=100)
                await self.refresh_once(cve_ids=cves, components=components, advisory_ids=advisory_ids)
            except Exception:
                # Keep scheduler alive; provider errors remain visible in logs/state.
                import logging
                logging.getLogger("faedra.intel_scheduler").exception("intel_refresh_failed")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                pass

    def start(self) -> asyncio.Task:
        if self._task and not self._task.done():
            return self._task
        self._stop.clear()
        self._task = asyncio.create_task(self._loop(), name="faedra-threat-intel-refresh")
        return self._task

    async def stop(self):
        self._stop.set()
        if self._task:
            await self._task
            self._task = None

def scheduler_config_from_env() -> dict[str, Any]:
    enabled = os.getenv("FAEDRA_INTEL_SCHEDULER_ENABLED", "0").strip().lower() in {"1", "true", "yes"}
    try: interval = int(os.getenv("FAEDRA_INTEL_REFRESH_SECONDS", "21600"))
    except ValueError: interval = 21600
    return {"enabled": enabled, "interval_seconds": min(max(interval, 300), 86400)}
