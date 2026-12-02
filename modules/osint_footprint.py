# Uras AKAS | urasakas.com
"""
Faedra Pro - OSINT & Footprint Module
Author: Uras AKAS | urasakas.com

- WAF/CDN detection (built-in signatures + optional wafw00f)
- Security header analysis
- Technology fingerprint (headers + optional whatweb)
- Basic TLS / cookie observation
"""

from __future__ import annotations
from typing import Dict, List, Optional, Set

import httpx

from core.plugin_base import BaseModule
from core.models import ModuleResult, Asset, Finding, AssetType, Severity
from utils.tools import is_available
from utils.proc import run_tool


WAF_SIGNATURES = {
    "cloudflare": ["cf-ray", "cloudflare", "__cfduid", "cf-cache-status"],
    "akamai": ["akamai", "x-akamai", "akamaighost"],
    "aws-waf": ["x-amzn-requestid", "awselb", "x-amz-cf-id"],
    "sucuri": ["sucuri", "x-sucuri"],
    "incapsula": ["incap_ses", "visid_incap", "incapsula", "x-iinfo"],
    "modsecurity": ["mod_security", "modsecurity"],
    "f5-bigip": ["bigipserver", "f5", "bigip"],
    "imperva": ["imperva", "x-imperva"],
    "fastly": ["fastly", "x-served-by", "x-fastly"],
    "azure": ["x-azure-ref", "x-msedge-ref"],
    "google-cloud": ["via: 1.1 google", "gws"],
    "wordfence": ["wordfence"],
    "barracuda": ["barracuda"],
}

SECURITY_HEADERS = {
    "strict-transport-security": {
        "severity": Severity.MEDIUM,
        "desc": "HSTS missing — browsers will not enforce HTTPS on subsequent visits",
    },
    "content-security-policy": {
        "severity": Severity.INFO,
        "desc": "CSP missing — informational hardening observation; requires a demonstrated impact chain for higher severity",
    },
    "x-content-type-options": {
        "severity": Severity.LOW,
        "desc": "X-Content-Type-Options missing — MIME sniffing possible",
    },
    "x-frame-options": {
        "severity": Severity.LOW,
        "desc": "X-Frame-Options missing — clickjacking risk (or use CSP frame-ancestors)",
    },
    "referrer-policy": {
        "severity": Severity.INFO,
        "desc": "Referrer-Policy missing",
    },
    "permissions-policy": {
        "severity": Severity.INFO,
        "desc": "Permissions-Policy missing",
    },
    "cross-origin-opener-policy": {
        "severity": Severity.INFO,
        "desc": "COOP missing",
    },
}


class OSINTFootprintModule(BaseModule):
    name = "osint_footprint"
    description = "OSINT & Footprint (WAF, CDN, headers, whatweb, wafw00f)"
    version = "1.5.0"
    categories = ["recon", "osint"]
    is_active = True


    def self_test(self):
        try:
            headers = {
                "server": "nginx/1.24",
                "x-powered-by": "PHP/8.2",
            }
            tech = self._extract_tech(headers)
            assert tech is not None and len(tech) > 0, "Technology extraction returned no result"

            waf = self._detect_waf({"cf-ray": "test-ray-id"}, "")
            assert "cloudflare" in str(waf).lower(), f"Cloudflare detection failed: {waf!r}"

            return {"status": "pass", "message": "Technology and WAF detection passed"}
        except Exception as exc:
            return {"status": "fail", "message": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        context = context or {}
        assets: List[Asset] = list(context.get("assets", []))

        hosts: Set[str] = {target}
        for a in assets:
            if a.type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
                if a.alive is not False:
                    hosts.add(a.value)

        hosts = set(self.filter_in_scope(hosts))
        host_list = list(hosts)[:30]
        self.log(f"Fingerprinting {len(host_list)} hosts...")

        # Target requests go through the scoped, rate-limited client (honest UA);
        # the stealth module only contributes its inter-request delay.
        stealth = (context or {}).get("stealth")

        async with self.http_client(12.0) as client:
            for host in host_list:
                await self._analyze_host(client, host, result)
                if stealth and stealth.get("delay"):
                    await stealth["delay"]()

        await self._run_wafw00f(host_list[:10], result)
        await self._run_whatweb(host_list[:8], result)

        waf_count = sum(1 for f in result.findings if "waf" in (f.tags or []))
        header_issues = sum(1 for f in result.findings if "headers" in (f.tags or []))
        result.stats = {
            "hosts_analyzed": len(host_list),
            "waf_detections": waf_count,
            "header_findings": header_issues,
            "total_findings": len(result.findings),
        }
        self.log(
            f"OSINT footprint complete — {len(host_list)} hosts, "
            f"{len(result.findings)} findings",
            "success",
        )
        return result

    async def _analyze_host(self, client: httpx.AsyncClient, host: str, result: ModuleResult):
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            if not self.is_in_scope(url) and not self.is_in_scope(host):
                continue
            try:
                resp = await client.get(url)
                headers = {k.lower(): v for k, v in resp.headers.items()}

                # Mark live asset
                self.add_asset(result, Asset(
                    value=host,
                    type=AssetType.DOMAIN,
                    source=self.name,
                    alive=True,
                    headers=dict(list(headers.items())[:40]),
                    technologies=self._extract_tech(headers),
                ))

                detected = self._detect_waf(headers, resp.text[:3000] if resp.text else "")
                if detected:
                    self.add_finding(result, Finding(
                        title=f"WAF/CDN detected: {detected}",
                        description=f"{host} appears behind {detected}",
                        severity=Severity.INFO,
                        confidence=0.85,
                        module=self.name,
                        asset=host,
                        tags=["waf", "cdn", detected, "osint"],
                    ))

                # Per-header findings with nuanced severity
                for hdr, meta in SECURITY_HEADERS.items():
                    if hdr not in headers:
                        # HSTS only matters on HTTPS
                        if hdr == "strict-transport-security" and scheme != "https":
                            continue
                        self.add_finding(result, Finding(
                            title=f"Missing security header: {hdr}",
                            description=meta["desc"],
                            severity=meta["severity"],
                            confidence=0.9,
                            module=self.name,
                            asset=host,
                            tags=["headers", "security", "hardening"],
                            evidence=f"Checked {url}",
                        ))

                # Cookie flags (Set-Cookie)
                set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
                if not set_cookies and "set-cookie" in headers:
                    set_cookies = [headers["set-cookie"]]
                from core.false_positive import COOKIE_ALLOWLIST
                for sc in set_cookies[:5]:
                    cookie_name = sc.split("=", 1)[0].strip().casefold()
                    if cookie_name in COOKIE_ALLOWLIST:
                        continue
                    issues = []
                    low = sc.lower()
                    if "secure" not in low and scheme == "https":
                        issues.append("Missing Secure")
                    if "httponly" not in low:
                        issues.append("Missing HttpOnly")
                    if "samesite" not in low:
                        issues.append("Missing SameSite")
                    if issues:
                        self.add_finding(result, Finding(
                            title="Cookie security flags incomplete",
                            description=f"{'; '.join(issues)} — {sc[:120]}",
                            severity=Severity.MEDIUM if "Secure" in issues else Severity.LOW,
                            module=self.name,
                            asset=host,
                            tags=["cookie", "session", "hardening"],
                            evidence=sc[:200],
                        ))

                server = headers.get("server")
                powered = headers.get("x-powered-by")
                if server or powered:
                    tech = []
                    if server:
                        tech.append(f"Server: {server}")
                    if powered:
                        tech.append(f"X-Powered-By: {powered}")
                    self.add_finding(result, Finding(
                        title="Technology disclosure via headers",
                        description="; ".join(tech),
                        severity=Severity.INFO,
                        module=self.name,
                        asset=host,
                        tags=["fingerprint", "headers", "disclosure"],
                    ))

                # Interesting info headers
                for interesting in ("x-debug", "x-runtime", "x-aspnet-version", "x-generator"):
                    if interesting in headers:
                        self.add_finding(result, Finding(
                            title=f"Informative header present: {interesting}",
                            description=headers[interesting][:200],
                            severity=Severity.LOW,
                            module=self.name,
                            asset=host,
                            tags=["disclosure", "headers"],
                        ))

                return  # success for this host
            except Exception:
                continue

    def _extract_tech(self, headers: Dict[str, str]) -> List[str]:
        tech = []
        if "server" in headers:
            tech.append(headers["server"].split("/")[0].strip())
        if "x-powered-by" in headers:
            tech.append(headers["x-powered-by"].split()[0].strip())
        return tech

    def _detect_waf(self, headers: Dict[str, str], body: str) -> Optional[str]:
        combined = (
            " ".join(headers.keys()) + " " + " ".join(str(v) for v in headers.values()) + " " + body
        ).lower()
        for name, sigs in WAF_SIGNATURES.items():
            for sig in sigs:
                if sig.lower() in combined:
                    return name
        return None

    async def _run_wafw00f(self, hosts: List[str], result: ModuleResult):
        if not is_available("wafw00f"):
            return
        for host in hosts:
            try:
                _, text, _ = await run_tool(
                    ["wafw00f", f"https://{host}"], timeout=25,
                    tracker=getattr(self, "command_tracker", None),
                    description="wafw00f WAF detection",
                    target=host)
                if "is behind" in text.lower() or "waf" in text.lower():
                    self.add_finding(result, Finding(
                        title="wafw00f detection result",
                        description=text.strip()[:400],
                        severity=Severity.INFO,
                        module=self.name,
                        asset=host,
                        tags=["waf", "wafw00f", "osint"],
                    ))
            except Exception as e:
                self.log(f"wafw00f {host}: {e}", "debug")

    async def _run_whatweb(self, hosts: List[str], result: ModuleResult):
        if not is_available("whatweb"):
            return
        for host in hosts:
            try:
                _, text, _ = await run_tool(
                    ["whatweb", "--color=never", "-a", "1", f"https://{host}"], timeout=30,
                    tracker=getattr(self, "command_tracker", None),
                    description="whatweb technology fingerprint",
                    target=host)
                text = text.strip()
                if text:
                    self.add_finding(result, Finding(
                        title="whatweb technology fingerprint",
                        description=text[:500],
                        severity=Severity.INFO,
                        module=self.name,
                        asset=host,
                        tags=["fingerprint", "whatweb", "osint"],
                    ))
            except Exception as e:
                self.log(f"whatweb {host}: {e}", "debug")
