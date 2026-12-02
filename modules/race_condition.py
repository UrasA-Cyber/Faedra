# Uras AKAS | urasakas.com
"""Explicitly opt-in concurrency probe for caller-supplied harmless test endpoints."""
from __future__ import annotations
import asyncio
from typing import Optional
import httpx
from core.plugin_base import BaseModule

class RaceConditionModule(BaseModule):
    name="race_condition"; description="Bounded HTTP/2 concurrency consistency probe"; version="1.0.0"
    categories=["active","business-logic"]; is_active=True

    def self_test(self):
        try:
            import inspect

            source = inspect.getsource(self.run)

            required_checks = (
                "teaching_mode",
                "safe_mode",
                "GET",
                "HEAD",
                "is_in_scope",
            )

            missing = [item for item in required_checks if item not in source]
            assert not missing, f"Race-condition safety checks missing: {missing}"

            return {"status": "pass", "message": "Race-condition safety guard checks passed"}
        except Exception as exc:
            return {"status": "fail", "message": f"{type(exc).__name__}: {exc}"}

    async def run(self,target:str,context:Optional[dict]=None):
        result=self.create_result(target); context=context or {}; cfg=context.get("race_test",{})

        # --- teaching_mode guard (agresif modül için açık onay şartı) ---
        # Eğer teaching_mode False ise, context'te race_test.enabled=True olsa bile skip
        if not getattr(getattr(self.config, "app", None), "teaching_mode", False):
            import logging
            logging.getLogger(__name__).warning(
                f"race_condition agresif modül — teaching_mode olmadan atlandı: {target}"
            )
            result.stats = {
                "executed": False,
                "reason": "teaching_mode disabled - aggressive concurrency probe skipped",
            }
            return result
        # -------------------------------------------------------

        if self.safe_mode or not cfg.get("enabled"):
            result.stats={"executed":False,"reason":"Safe Mode enabled or explicit race_test.enabled not supplied"}; return result
        url=str(cfg.get("url","")); method=str(cfg.get("method","GET")).upper(); count=max(2,min(int(cfg.get("concurrency",5)),10))
        if method not in {"GET","HEAD"}:
            result.success=False; result.errors.append("This built-in probe only permits idempotent GET/HEAD requests; state-changing tests require a dedicated test harness."); return result
        if not url or not self.is_in_scope(url):
            result.success=False; result.errors.append("A concrete in-scope test URL is required"); return result
        async def one(client):
            response=await client.request(method,url); return {"status":response.status_code,"length":len(response.content),"etag":response.headers.get("etag")}
        try:
            async with httpx.AsyncClient(http2=True,timeout=8,follow_redirects=False) as client:
                values=await asyncio.gather(*(one(client) for _ in range(count)),return_exceptions=True)
            observations=[v for v in values if isinstance(v,dict)]
            result.raw["race_probe"]={"url":url,"protocol":"HTTP/2 preferred","requested":count,"observations":observations,"errors":sum(not isinstance(v,dict) for v in values),"inconsistency_detected":len({(v["status"],v["length"],v["etag"]) for v in observations})>1}
            result.stats={"executed":True,"responses":len(observations),"inconsistent_responses":result.raw["race_probe"]["inconsistency_detected"],"interpretation":"Response variance is a review signal, not proof of a race condition."}
        except Exception as exc:result.success=False;result.errors.append(f"Probe failed: {type(exc).__name__}")
        return result
