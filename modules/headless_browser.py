# Uras AKAS | urasakas.com
"""Optional Playwright SPA inventory; passive observation only."""
from __future__ import annotations
from typing import Optional
from urllib.parse import urlparse
from core.plugin_base import BaseModule

class HeadlessBrowserModule(BaseModule):
    name="headless_browser"; description="Rendered SPA, DOM and network request inventory"; version="1.0.0"
    categories=["web", "browser", "passive"]; is_active=False

    def self_test(self):
        try:
            import inspect

            source = inspect.getsource(self.run)
            scope_check = source.find("is_in_scope")
            browser_import = source.find("async_playwright")

            assert scope_check != -1, "Scope validation is missing"
            assert browser_import != -1, "Playwright dependency check is missing"
            assert scope_check < browser_import, "Scope validation must occur before browser initialization"

            return {"status": "pass", "message": "Browser scope guard and dependency ordering passed"}
        except Exception as exc:
            return {"status": "fail", "message": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None):
        result=self.create_result(target); url=target if target.startswith("http") else "https://"+target
        if not self.is_in_scope(url): result.success=False; result.errors.append("Target outside authorized scope"); return result
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            result.success=False; result.errors.append("Optional dependency missing: install playwright and run `playwright install chromium`")
            result.stats={"available":False}; return result
        requests=[]
        try:
            async with async_playwright() as p:
                browser=await p.chromium.launch(headless=True)
                page=await browser.new_page()
                async def scope_guard(route):
                    request = route.request
                    if not self.is_in_scope(request.url):
                        await route.abort()
                        return
                    if self.safe_mode and request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
                        await route.abort()
                        return
                    limiter = getattr(self, "request_limiter", None)
                    if limiter is not None:
                        await limiter.wait()
                    await route.continue_()
                await page.route("**/*", scope_guard)
                page.on("request", lambda req: requests.append({"url":req.url,"method":req.method,"resource_type":req.resource_type}) if self.is_in_scope(req.url) else None)
                response=await page.goto(url, wait_until="domcontentloaded", timeout=20000)
                await page.wait_for_timeout(1200)
                result.raw["browser"]={"final_url":page.url,"status":response.status if response else None,"title":await page.title(),"dom_bytes":len((await page.content()).encode()),"requests":requests[:500]}
                result.stats={"requests_observed":len(requests),"in_scope_requests":len(requests),"status":response.status if response else None}
                await browser.close()
        except Exception as exc: result.success=False; result.errors.append(f"Browser execution failed: {type(exc).__name__}: {str(exc)[:180]}")
        return result
