# Uras AKAS | urasakas.com
"""
Faedra Pro - Cloud & Secrets Automation
Author: Uras AKAS | urasakas.com

Capabilities:
- Gitleaks integration (if installed)
- High-signal regex based secret detection on discovered content
- Common cloud metadata / credential exposure patterns
- Safe-by-default: only analyzes content already obtained by previous modules
"""

from __future__ import annotations
import re
import shutil
from pathlib import Path
from typing import List, Optional, Pattern, Tuple

import httpx

from core.plugin_base import BaseModule
from core.models import ModuleResult, Asset, Finding, Severity
from utils.proc import run_tool


SECRET_PATTERNS: List[Tuple[str, Pattern, Severity]] = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), Severity.CRITICAL),
    ("AWS Secret Key", re.compile(r"(?i)aws(.{0,20})?(secret|access).{0,20}?['\"][0-9a-zA-Z\/+]{40}['\"]"), Severity.CRITICAL),
    ("AWS Session Token", re.compile(r"(?i)(aws)?_?(session)?_?token['\"\s:=]+['\"]?[A-Za-z0-9/+=]{100,}['\"]?"), Severity.CRITICAL),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"), Severity.CRITICAL),
    ("GitHub Fine-grained", re.compile(r"github_pat_[A-Za-z0-9_]{22,}"), Severity.CRITICAL),
    ("GitLab Token", re.compile(r"glpat-[A-Za-z0-9\-_]{20,}"), Severity.CRITICAL),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"), Severity.HIGH),
    ("Discord Token", re.compile(r"[MN][A-Za-z\d]{23,}\.[\w-]{6,}\.[\w-]{27,}"), Severity.HIGH),
    ("Generic API Key", re.compile(r"(?i)(api[_-]?key|apikey|api[_-]?secret)['\"\s:=]+['\"]?([a-zA-Z0-9_\-]{20,})['\"]?"), Severity.HIGH),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), Severity.CRITICAL),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), Severity.HIGH),
    ("Google OAuth", re.compile(r"ya29\.[0-9A-Za-z\-_]+"), Severity.HIGH),
    ("Stripe Live Key", re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), Severity.CRITICAL),
    ("Stripe Test Key", re.compile(r"sk_test_[0-9a-zA-Z]{24,}"), Severity.MEDIUM),
    ("Twilio API Key", re.compile(r"SK[0-9a-fA-F]{32}"), Severity.HIGH),
    ("SendGrid Key", re.compile(r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}"), Severity.HIGH),
    ("Mailgun Key", re.compile(r"key-[0-9a-zA-Z]{32}"), Severity.HIGH),
    ("Heroku API Key", re.compile(r"(?i)heroku.{0,20}[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), Severity.HIGH),
    ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), Severity.MEDIUM),
    ("Password in URL", re.compile(r"[a-zA-Z]{3,10}://[^/\s:]+:[^/\s@]+@"), Severity.HIGH),
    ("Azure Storage Key", re.compile(r"(?i)DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}"), Severity.CRITICAL),
    ("NPM Token", re.compile(r"npm_[A-Za-z0-9]{36}"), Severity.HIGH),
]

CLOUD_METADATA_PATHS = [
    "/latest/meta-data/",
    "/latest/user-data",
    "/metadata/v1/",
    "/computeMetadata/v1/",
]


class CloudSecretsModule(BaseModule):
    name = "cloud_secrets"
    description = "Cloud & Secrets Automation (Gitleaks + expanded pattern detection)"
    version = "1.4.0"
    categories = ["secrets", "cloud"]
    is_active = True


    def self_test(self):
        try:
            masked = self._mask("abcdefghijklmnop")
            assert masked == "abcd...op", f"Unexpected secret masking: {masked!r}"
            assert self._mask("") == "", "Empty secret masking failed"

            cloud_target = self._looks_like_cloud_target("192.0.2.1", [])
            assert isinstance(cloud_target, bool), "Cloud target detection must return bool"

            return {"status": "pass", "message": "Secret masking and cloud target checks passed"}
        except Exception as exc:
            return {"status": "fail", "message": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        context = context or {}
        assets: List[Asset] = [a for a in context.get("assets", []) if self.is_in_scope(a.value)]

        self.log("Starting secrets & cloud exposure analysis")

        await self._scan_collected_content(assets, result)
        await self._run_gitleaks(context, result)

        if self._looks_like_cloud_target(target, assets) and self.is_in_scope(f"http://{target}"):
            await self._check_cloud_metadata(target, result)

        live_hosts = self.filter_in_scope([a.value for a in assets if a.alive])
        if live_hosts and not self.safe_mode:
            await self._probe_secret_paths(live_hosts[:10], result)
        elif self.safe_mode:
            self.log("Safe mode ON — skipping active secret path probing", "warning")

        result.stats = {
            "secrets_found": len([f for f in result.findings if "secret" in f.tags or "credential" in f.tags]),
            "gitleaks_ran": result.raw.get("gitleaks_ran", False),
        }
        self.log(f"Secrets module finished — {result.stats['secrets_found']} potential secrets", "success")
        return result

    async def _scan_collected_content(self, assets: List[Asset], result: ModuleResult):
        texts_to_scan: List[Tuple[str, str]] = []
        for asset in assets:
            if asset.headers:
                header_blob = "\n".join(f"{k}: {v}" for k, v in asset.headers.items())
                texts_to_scan.append((asset.value, header_blob))
            if asset.metadata:
                texts_to_scan.append((asset.value, str(asset.metadata)))

        for source, text in texts_to_scan:
            self._apply_patterns(source, text, result)

    def _apply_patterns(self, source: str, text: str, result: ModuleResult):
        if not text:
            return
        for name, pattern, severity in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                snippet = match.group(0)
                evidence = snippet[:6] + "..." + snippet[-4:] if len(snippet) > 12 else snippet[:4] + "..."
                self.add_finding(result, Finding(
                    title=f"Potential {name} detected",
                    description=f"Pattern match for {name} near asset {source}",
                    severity=severity,
                    confidence=0.75,
                    module=self.name,
                    asset=source,
                    evidence=evidence,
                    tags=["secret", "credential", name.lower().replace(" ", "-")],
                ))

    async def _run_gitleaks(self, context: dict, result: ModuleResult):
        if not shutil.which("gitleaks"):
            self.log("gitleaks not found in PATH — skipping", "debug")
            result.raw["gitleaks_ran"] = False
            return

        local_paths = context.get("local_paths", [])
        if not local_paths:
            self.log("No local paths provided for gitleaks", "debug")
            result.raw["gitleaks_ran"] = False
            return

        result.raw["gitleaks_ran"] = True
        for path in local_paths[:3]:
            path = Path(path)
            if not path.exists():
                continue
            self.log(f"Running gitleaks on {path}")
            try:
                import json
                import tempfile
                with tempfile.TemporaryDirectory() as tmp:
                    report = Path(tmp) / "report.json"
                    await run_tool(
                        ["gitleaks", "detect", "--source", str(path), "--no-git",
                         "--report-format", "json", "--report-path", str(report)],
                        timeout=120,
                        tracker=getattr(self, "command_tracker", None),
                        description="gitleaks secret detection",
                        target=str(path),
                    )
                    data = json.loads(report.read_text(encoding="utf-8") or "[]") if report.exists() else []
                if isinstance(data, list):
                    for item in data[:50]:
                        self.add_finding(result, Finding(
                            title=f"Gitleaks: {item.get('RuleID', 'secret')}",
                            description=f"Rule {item.get('RuleID', 'secret')} matched in {item.get('File', path)}:{item.get('StartLine', '?')}",
                            severity=Severity.HIGH,
                            confidence=0.9,
                            module=self.name,
                            asset=item.get("File", str(path)),
                            evidence=self._mask(str(item.get("Secret", ""))),
                            tags=["secret", "gitleaks"],
                            # Never persist the plaintext secret in reports/API history.
                            raw={k: v for k, v in item.items() if k not in ("Secret", "Match", "Line")},
                        ))
            except Exception as e:
                result.errors.append(f"gitleaks: {e}")

    @staticmethod
    def _looks_like_real_file(path: str, resp: "httpx.Response") -> bool:
        """Reject SPA / soft-404 catch-all pages that answer 200 with HTML for every path."""
        body = resp.text[:4000]
        if len(body.strip()) <= 20:
            return False
        ctype = resp.headers.get("content-type", "").lower()
        head = body.lstrip()[:200].lower()
        if "html" in ctype or head.startswith(("<!doctype html", "<html")):
            return False
        if path.startswith("/.env"):
            return bool(re.search(r"(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\s*=", body))
        if path == "/.git/config":
            return "[core]" in body or "[remote" in body
        if path.endswith(".json"):
            return body.lstrip()[:1] in "{["
        if path == "/.aws/credentials":
            return "aws_access_key_id" in body.lower() or "[default]" in body.lower()
        return True

    @staticmethod
    def _mask(secret: str) -> str:
        if len(secret) > 12:
            return secret[:4] + "..." + secret[-2:]
        return secret[:2] + "..." if secret else ""

    def _looks_like_cloud_target(self, target: str, assets: List[Asset]) -> bool:
        import re as _re
        if _re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target):
            return True
        for a in assets:
            techs = " ".join(a.technologies).lower()
            if any(x in techs for x in ("amazon", "aws", "google", "azure", "digitalocean")):
                return True
        return False

    async def _check_cloud_metadata(self, target: str, result: ModuleResult):
        self.log("Checking for exposed cloud metadata endpoints (conservative)")
        async with self.http_client(4.0) as client:
            for path in CLOUD_METADATA_PATHS:
                url = f"http://{target}{path}"
                try:
                    resp = await client.get(url)
                    if resp.status_code == 200 and len(resp.text) > 10:
                        self.add_finding(result, Finding(
                            title="Possible cloud metadata service exposure",
                            description=f"{url} returned HTTP 200",
                            severity=Severity.HIGH,
                            confidence=0.6,
                            module=self.name,
                            asset=target,
                            evidence=url,
                            tags=["cloud", "metadata", "ssrf"],
                        ))
                except Exception:
                    continue

    async def _probe_secret_paths(self, hosts: List[str], result: ModuleResult):
        paths = [
            "/.env",
            "/.env.local",
            "/.env.production",
            "/config.json",
            "/credentials.json",
            "/.git/config",
            "/.aws/credentials",
        ]

        async with self.http_client(6.0) as client:
            for host in hosts:
                for path in paths:
                    for scheme in ("https", "http"):
                        if not self.is_in_scope(f"{scheme}://{host}"):
                            continue
                        url = f"{scheme}://{host}{path}"
                        try:
                            resp = await client.get(url)
                            if resp.status_code == 200 and self._looks_like_real_file(path, resp):
                                self._apply_patterns(url, resp.text, result)
                                self.add_finding(result, Finding(
                                    title=f"Sensitive path accessible: {path}",
                                    description=f"{url} returned 200 with content",
                                    severity=Severity.HIGH,
                                    confidence=0.8,
                                    module=self.name,
                                    asset=host,
                                    evidence=url,
                                    tags=["secret", "exposure", "path"],
                                ))
                                break
                        except Exception:
                            continue
