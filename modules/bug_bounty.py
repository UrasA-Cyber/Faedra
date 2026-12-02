# Uras AKAS | urasakas.com
"""
Faedra Pro - Bug Bounty Automation
Author: Uras AKAS | urasakas.com

- Live host checking (httpx binary or python httpx)
- Light path discovery + optional ffuf
- Nuclei integration
"""

from __future__ import annotations
import asyncio
import json
import tempfile
from pathlib import Path
from typing import List, Optional, Set

import httpx

from core.plugin_base import BaseModule
from core.models import ModuleResult, Asset, Finding, AssetType, Severity
from utils.tools import is_available
from utils.proc import run_tool, ToolTimeout
from core.evidence import classify_http_observation, deduplicate_findings


class BugBountyModule(BaseModule):
    name = "bug_bounty"
    description = "Bug Bounty Automation (live hosts, ffuf, nuclei, httpx)"
    version = "1.5.0"
    categories = ["recon", "bugbounty", "safe-read-only"]
    # Safe Mode has a bounded GET-only path. Aggressive helpers remain gated below.
    is_active = False

    def __init__(self, config, command_tracker=None, scope=None):
        super().__init__(config, command_tracker, scope)


    def self_test(self):
        try:
            title = self._extract_title("<html><head><title>Faedra Test</title></head></html>")
            safe = self._safe("test/path:name")
            assert title == "Faedra Test", f"Title extraction failed: {title!r}"
            assert safe == "test_path_name", f"Filename sanitization failed: {safe!r}"
            assert self._extract_title("<html></html>") is None
            return {"status": "pass", "message": "Title extraction and filename sanitization passed"}
        except Exception as exc:
            return {"status": "fail", "message": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        context = context or {}
        assets: List[Asset] = context.get("assets", [])

        candidates: Set[str] = set([target])
        for a in assets:
            if a.type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
                candidates.add(a.value)

        candidates = set(self.filter_in_scope(candidates))
        self.log(f"Probing {len(candidates)} in-scope hosts...")

        # Prefer ProjectDiscovery httpx if available
        live_hosts: List[str] = []
        if is_available("httpx") and not self.safe_mode:
            live_hosts = await self._probe_httpx(list(candidates), result)
        if not live_hosts:
            # No (or an empty/failed) external probe: fall back to the built-in prober.
            live_hosts = await self._check_live(list(candidates), result)
        # External scanners may report redirect destinations; never chain them into later scans.
        live_hosts = self.filter_in_scope(live_hosts)

        if live_hosts:
            if self.safe_mode:
                self.log("Safe mode ON — limited path discovery", "warning")
                await self._light_path_probe(live_hosts[:10], result, aggressive=False)
            else:
                await self._light_path_probe(live_hosts[:20], result, aggressive=True)
                await self._run_ffuf(live_hosts[:8], result)

        if live_hosts and is_available("nuclei") and not self.safe_mode:
            await self._run_nuclei(live_hosts, result)
        elif not is_available("nuclei") or self.safe_mode:
            self.log("nuclei skipped (not installed or Safe Mode enabled)", "debug")

        if live_hosts:
            export_path = Path(self.config.paths.assets_dir) / f"{self._safe(target)}_live.txt"
            export_path.parent.mkdir(parents=True, exist_ok=True)
            export_path.write_text("\n".join(sorted(live_hosts)) + "\n", encoding="utf-8")
            result.raw["live_hosts_file"] = str(export_path)

        before_dedup = len(result.findings)
        result.findings = deduplicate_findings(result.findings)
        result.stats = {
            "findings_before_deduplication": before_dedup,
            "findings_after_deduplication": len(result.findings),
            "duplicates_removed": before_dedup - len(result.findings),
            "candidates": len(candidates),
            "live_hosts": len(live_hosts),
            "nuclei": result.raw.get("nuclei_ran", False),
            "ffuf": result.raw.get("ffuf_ran", False),
            "httpx_bin": is_available("httpx"),
        }
        self.log(f"Bug bounty finished — {len(live_hosts)} live hosts", "success")
        return result

    async def _probe_httpx(self, hosts: List[str], result: ModuleResult) -> List[str]:
        """Use ProjectDiscovery httpx for fast probing."""
        self.log("Using ProjectDiscovery httpx for probing...")
        live = []
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("\n".join(hosts))
            targets_file = f.name
        try:
            cmd = [
                "httpx", "-l", targets_file, "-silent", "-status-code", "-title",
                "-tech-detect", "-json", "-timeout", "5", "-threads", "5", "-rate-limit", "5",
            ]
            scope = getattr(self, "scope_policy", None)
            if scope and scope.ports is not None:
                cmd.extend(["-ports", ",".join(map(str, sorted(scope.ports)))])
            _, stdout, _ = await run_tool(
                cmd, timeout=45,
                tracker=getattr(self, "command_tracker", None),
                description="httpx live host probe",
                target=targets_file,
            )
            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                host = item.get("host") or item.get("input") or ""
                # normalize host
                host = host.replace("https://", "").replace("http://", "").split("/")[0]
                if not host:
                    continue
                live.append(host)
                techs = item.get("tech", []) or item.get("technologies", []) or []
                if isinstance(techs, str):
                    techs = [techs]
                self.add_asset(result, Asset(
                    value=host,
                    type=AssetType.SUBDOMAIN if host.count(".") >= 2 else AssetType.DOMAIN,
                    source="httpx",
                    alive=True,
                    technologies=list(techs)[:10],
                    metadata={
                        "status_code": item.get("status_code") or item.get("status-code"),
                        "title": item.get("title"),
                        "url": item.get("url"),
                        "webserver": item.get("webserver"),
                    },
                ))
        except Exception as e:
            result.errors.append(f"httpx: {e}")
            self.log(f"httpx binary failed, falling back: {e}", "warning")
            return await self._check_live(hosts, result)
        finally:
            Path(targets_file).unlink(missing_ok=True)
        return list(dict.fromkeys(live))

    async def _check_live(self, hosts: List[str], result: ModuleResult) -> List[str]:
        live = []
        sem = asyncio.Semaphore(self.config.scan.max_concurrent)

        async with self.http_client(8.0) as client:
            async def probe(host: str):
                async with sem:
                    for scheme in ("https", "http"):
                        if not self.is_in_scope(f"{scheme}://{host}"):
                            continue
                        try:
                            resp = await client.get(f"{scheme}://{host}")
                            asset = Asset(
                                value=host,
                                type=AssetType.SUBDOMAIN if host.count(".") >= 2 else AssetType.DOMAIN,
                                source=self.name, alive=True,
                                metadata={
                                    "scheme": scheme,
                                    "status_code": resp.status_code,
                                    "final_url": str(resp.url),
                                    "server": resp.headers.get("server"),
                                    "title": self._extract_title(resp.text),
                                },
                                headers={k.lower(): v for k, v in resp.headers.items()},
                            )
                            techs = []
                            if resp.headers.get("server"):
                                techs.append(resp.headers["server"])
                            if resp.headers.get("x-powered-by"):
                                techs.append(resp.headers["x-powered-by"])
                            asset.technologies = techs
                            self.add_asset(result, asset)
                            live.append(host)
                            return
                        except Exception:
                            continue
            await asyncio.gather(*(probe(h) for h in hosts))
        return live

    async def _light_path_probe(self, hosts: List[str], result: ModuleResult, aggressive: bool = False):
        """Collect low-impact path metadata; sensitive paths receive HEAD only."""
        paths = [
            "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
            "/favicon.ico", "/crossdomain.xml",
        ]
        if aggressive:
            paths.extend(["/admin", "/api", "/api/v1", "/graphql", "/swagger", "/docs",
                          "/actuator/health", "/.env", "/backup"])

        sensitive_paths = {"/.env", "/backup"}
        from modules.stealth import LatencyCircuitBreaker, identify_waf
        breaker_by_host = {}
        waf_detected = set()
        async with self.http_client(6.0) as client:
            for host in hosts:
                if not self.is_in_scope(f"https://{host}"):
                    continue
                soft404_reference = ""
                try:
                    import secrets
                    baseline = await client.get(f"https://{host}/__faedra_missing_{secrets.token_hex(6)}")
                    if baseline.status_code < 500:
                        soft404_reference = baseline.text[:12000]
                except httpx.HTTPError:
                    pass
                breaker = LatencyCircuitBreaker(max_average_seconds=2.0, consecutive_limit=2, sample_window=10)
                breaker_by_host[host] = breaker
                for path in paths:
                    if breaker.open:
                        result.raw.setdefault("circuit_breakers", []).append({"host": host, "reason": "latency_or_rate_limit"})
                        break
                    url = f"https://{host}{path}"
                    method = "HEAD" if path in sensitive_paths else "GET"
                    try:
                        import time
                        started = time.monotonic()
                        resp = await client.request(method, url)
                        latency = time.monotonic() - started
                        breaker.observe(resp.status_code, latency)
                        waf = identify_waf(dict(resp.headers), resp.text[:1200])
                        waf_detected.update(waf)
                        decision = classify_http_observation(path, method, resp.status_code)
                        soft404 = None
                        if soft404_reference and method == "GET" and resp.status_code == 200:
                            from core.false_positive import assess_soft404
                            soft404 = assess_soft404(soft404_reference, resp.text[:12000])

                        # 404s and likely soft-404s are retained in telemetry, not emitted as findings.
                        observation = {
                            "url": url,
                            "method": method,
                            "status_code": resp.status_code,
                            "content_type": resp.headers.get("content-type"),
                            "content_length": resp.headers.get("content-length"),
                            "location": resp.headers.get("location"),
                            "server": resp.headers.get("server"),
                            "classification": decision["status"],
                            "latency_seconds": round(latency, 3),
                            "waf_signatures": waf,
                            "soft404": soft404,
                        }
                        result.raw.setdefault("http_observations", []).append(observation)

                        if decision["status"] == "false_positive" or (soft404 and soft404["soft_404_suspected"]):
                            continue

                        self.add_finding(result, Finding(
                            title=f"HTTP path observation: {path}",
                            description=(
                                f"{method} {url} returned HTTP {resp.status_code}. "
                                f"{decision['reason']}"
                            ),
                            severity=Severity(decision["severity"]),
                            confidence=decision["confidence"],
                            status=decision["status"],
                            module=self.name,
                            asset=host,
                            evidence=url,
                            tags=["path", "discovery", "http-observation", decision["status"]],
                            raw={"http": observation, "reason": decision["reason"]},
                        ))
                    except httpx.HTTPError as exc:
                        result.raw.setdefault("http_observation_errors", []).append({
                            "url": url, "method": method, "error": str(exc)[:300]
                        })
        result.raw["waf_detected"] = sorted(waf_detected)

    async def _run_ffuf(self, hosts: List[str], result: ModuleResult):
        if not is_available("ffuf"):
            self.log("ffuf not installed — skip", "debug")
            return
        self.log(f"Running ffuf on {len(hosts)} hosts (small wordlist)...")
        result.raw["ffuf_ran"] = True

        # Minimal built-in wordlist for common paths
        wordlist = [
            "admin", "api", "login", "dashboard", "backup", "config", "test",
            "dev", "staging", "internal", "swagger", "docs", "graphql",
            "actuator", "metrics", "debug", "console", ".git", ".env",
            "robots.txt", "sitemap.xml", "wp-admin", "phpmyadmin",
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as wf:
            wf.write("\n".join(wordlist) + "\n")
            wl_path = wf.name

        try:
            for host in hosts:
                if not self.is_in_scope(f"https://{host}"):
                    continue
                url = f"https://{host}/FUZZ"
                out_path = wl_path + ".out.json"
                try:
                    await run_tool(
                        ["ffuf", "-u", url, "-w", wl_path,
                         "-mc", "200,204,301,302,401,403",
                         "-t", "5", "-rate", "10", "-timeout", "5",
                         "-of", "json", "-o", out_path, "-s"],
                        timeout=60,
                        tracker=getattr(self, "command_tracker", None),
                        description="ffuf directory fuzz",
                        target=host,
                    )
                    outp = Path(out_path)
                    text = outp.read_text(encoding="utf-8", errors="ignore").strip() if outp.exists() else ""
                    outp.unlink(missing_ok=True)
                    if not text:
                        continue
                    # ffuf may print JSON object
                    try:
                        data = json.loads(text)
                        results = data.get("results", []) if isinstance(data, dict) else data
                    except json.JSONDecodeError:
                        continue
                    for item in results[:30]:
                        status = item.get("status", 0)
                        path = item.get("input", {}).get("FUZZ") or item.get("url", "")
                        self.add_finding(result, Finding(
                            title=f"ffuf hit: {path}",
                            description=f"HTTP {status} on {host}",
                            severity=Severity.INFO if status in (301, 302, 403) else Severity.LOW,
                            confidence=0.75, module=self.name, asset=host,
                            evidence=item.get("url") or path,
                            tags=["ffuf", "path"],
                            raw=item,
                        ))
                except ToolTimeout:
                    result.errors.append(f"ffuf {host}: timed out and was killed")
                except Exception as e:
                    result.errors.append(f"ffuf {host}: {e}")
        finally:
            Path(wl_path).unlink(missing_ok=True)

    async def _run_nuclei(self, hosts: List[str], result: ModuleResult):
        self.log(f"Running nuclei on {len(hosts)} hosts...")
        result.raw["nuclei_ran"] = True
        scope = getattr(self, "scope_policy", None)
        schemes = ["https"]
        if scope and scope.ports is not None:
            schemes = (["https"] if 443 in scope.ports else []) + (["http"] if 80 in scope.ports else [])
        if not schemes:
            result.raw["nuclei_ran"] = False
            self.log("Nuclei skipped: scope does not allow HTTP/HTTPS default ports", "warning")
            return
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            for h in hosts:
                for scheme in schemes:
                    if self.is_in_scope(f"{scheme}://{h}"):
                        f.write(f"{scheme}://{h}\n")
            targets_file = f.name
        try:
            cmd = [
                "nuclei", "-l", targets_file,
                "-tags", "exposure,misconfig,cve,tech",
                "-severity", "medium,high,critical",
                "-silent", "-jsonl",
                "-rate-limit", "10", "-c", "5", "-timeout", "8", "-disable-redirects",
            ]
            _, stdout, _ = await run_tool(
                cmd, timeout=300,
                tracker=getattr(self, "command_tracker", None),
                description="nuclei template scan",
                target=targets_file,
            )
            sev_map = {
                "critical": Severity.CRITICAL, "high": Severity.HIGH,
                "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO,
            }
            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    info = item.get("info", {})
                    severity_str = str(info.get("severity", "info")).lower()
                    self.add_finding(result, Finding(
                        title=info.get("name", item.get("template-id", "nuclei")),
                        description=str(info.get("description", ""))[:300],
                        severity=sev_map.get(severity_str, Severity.INFO),
                        confidence=0.8, module=self.name,
                        asset=item.get("host") or item.get("matched-at", ""),
                        evidence=item.get("matched-at") or item.get("url"),
                        references=info.get("reference") or [],
                        tags=["nuclei", severity_str] + list(info.get("tags") or []),
                        raw=item,
                    ))
                except json.JSONDecodeError:
                    continue
        except Exception as e:
            result.errors.append(f"nuclei: {e}")
        finally:
            Path(targets_file).unlink(missing_ok=True)

    def _extract_title(self, html: str) -> Optional[str]:
        try:
            start = html.lower().find("<title")
            if start == -1:
                return None
            start = html.find(">", start) + 1
            end = html.lower().find("</title>", start)
            return html[start:end].strip()[:120] if end != -1 else None
        except Exception:
            return None

    def _safe(self, name: str) -> str:
        return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:80]
