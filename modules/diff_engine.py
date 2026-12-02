# Uras AKAS | urasakas.com
"""Scan-to-scan asset inventory diff module."""
from __future__ import annotations
from pathlib import Path
from typing import Optional
from core.plugin_base import BaseModule
from core.diff_engine import SnapshotStore

class DiffEngineModule(BaseModule):
    name="diff_engine"; description="Persistent scan-to-scan asset and exposure diff"; version="1.0.0"
    categories=["monitoring","analysis"]; is_active=False
    def self_test(self) -> dict:
        import tempfile
        try:
            with tempfile.TemporaryDirectory(prefix="faedra-diff-test-") as directory:
                store = SnapshotStore(Path(directory) / "test.sqlite3")
                first = store.compare_and_save(
                    "self-test",
                    {"assets": ["a.example"], "endpoints": ["/old"]},
                )
                second = store.compare_and_save(
                    "self-test",
                    {"assets": ["a.example", "b.example"], "endpoints": ["/new"]},
                )
                assert first["previous_fingerprint"] is None
                assert second["has_changes"] is True
                assert second["changes"]["assets"]["added"] == ["b.example"]
                assert second["changes"]["endpoints"]["removed"] == ["/old"]
            return {"status": "pass", "reason": "SQLite snapshot persistence and diff checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self,target:str,context:Optional[dict]=None):
        result=self.create_result(target); context=context or {}
        assets=context.get("assets",[])
        snapshot={"assets":sorted({a.value for a in assets}),"ports":sorted({f"{a.value}:{p}" for a in assets for p in a.ports}),
                  "technologies":sorted({f"{a.value}:{t}" for a in assets for t in a.technologies}),
                  "endpoints":sorted(set(context.get("endpoints",[]))),"js_routes":sorted(set(context.get("js_routes",[]))),
                  "http_statuses":context.get("http_statuses",{})}
        store=SnapshotStore(Path(self.config.paths.db_path).with_name("snapshots.sqlite3"))
        diff=store.compare_and_save(target,snapshot); result.raw["diff"]=diff
        result.stats={"has_changes":diff["has_changes"],"added_assets":len(diff["changes"]["assets"]["added"]),"removed_assets":len(diff["changes"]["assets"]["removed"]),"new_endpoints":len(diff["changes"]["endpoints"]["added"])}
        return result
