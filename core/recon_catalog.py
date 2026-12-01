# Uras AKAS | urasakas.com
"""Scope-aware external tool catalog and safe recon report helpers."""
from __future__ import annotations

import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.scope import ScopePolicy, ScopeError

# Curated catalog based on common recon tools. Entries describe capability, not
# permission: policy and scope checks are always applied separately.
TOOL_CATALOG: dict[str, list[dict[str, Any]]] = {
    "1. Recon / Subdomain Enumeration": [
        {"name": "subfinder", "binary": "subfinder", "mode": "passive", "description": "Passive subdomain discovery"},
        {"name": "Amass (passive)", "binary": "amass", "mode": "passive", "description": "Passive attack-surface discovery"},
        {"name": "assetfinder", "binary": "assetfinder", "mode": "passive", "description": "Related domains and subdomains"},
        {"name": "Findomain", "binary": "findomain", "mode": "passive", "description": "Subdomain discovery"},
        {"name": "Sublist3r", "binary": "sublist3r", "mode": "passive", "description": "Subdomain enumeration"},
        {"name": "dnsx", "binary": "dnsx", "mode": "active", "description": "DNS resolution of supplied names"},
    ],
    "2. Technology / HTTP Fingerprinting": [
        {"name": "WhatWeb", "binary": "whatweb", "mode": "active-low", "description": "HTTP technology fingerprinting"},
        {"name": "httpx (ProjectDiscovery)", "binary": "httpx", "mode": "active-low", "description": "HTTP service probe (verify binary identity)"},
        {"name": "Wappalyzer CLI", "binary": "wappalyzer", "mode": "active-low", "description": "Technology identification"},
        {"name": "Retire.js", "binary": "retire", "mode": "active-low", "description": "Known vulnerable JS library detection"},
    ],
    "3. Port / Service Discovery": [
        {"name": "Nmap", "binary": "nmap", "mode": "active", "description": "TCP service scan; only scope-allowed ports"},
        {"name": "Naabu", "binary": "naabu", "mode": "active", "description": "TCP port discovery"},
        {"name": "RustScan", "binary": "rustscan", "mode": "active", "description": "TCP port discovery"},
        {"name": "Masscan", "binary": "masscan", "mode": "active-high", "description": "High-rate port scanner; not auto-run"},
    ],
    "4. Web / Content Discovery": [
        {"name": "Gobuster", "binary": "gobuster", "mode": "active", "description": "Directory/content discovery"},
        {"name": "Feroxbuster", "binary": "feroxbuster", "mode": "active", "description": "Recursive content discovery"},
        {"name": "Dirsearch", "binary": "dirsearch", "mode": "active", "description": "Web path discovery"},
        {"name": "ffuf", "binary": "ffuf", "mode": "active", "description": "Web fuzzing / content discovery"},
        {"name": "Gospider", "binary": "gospider", "mode": "active-low", "description": "Web crawling"},
    ],
    "5. Vulnerability Assessment": [
        {"name": "Nuclei", "binary": "nuclei", "mode": "automated-scanner", "description": "Template-based vulnerability checks"},
        {"name": "OWASP ZAP", "binary": "zap", "mode": "automated-scanner", "description": "Web application scanner"},
        {"name": "Nikto", "binary": "nikto", "mode": "automated-scanner", "description": "Web server checks"},
        {"name": "WPScan", "binary": "wpscan", "mode": "automated-scanner", "description": "WordPress security checks"},
    ],
    "6. Screenshots / Visual Recon": [
        {"name": "gowitness", "binary": "gowitness", "mode": "active-low", "description": "Web screenshots and visual inventory"},
        {"name": "Aquatone", "binary": "aquatone", "mode": "active-low", "description": "HTTP surface visual review"},
        {"name": "EyeWitness", "binary": "eyewitness", "mode": "active-low", "description": "Screenshots and response metadata"},
        {"name": "HTTP Screenshot", "binary": "httpscreenshot", "mode": "active-low", "description": "Screenshots and HTML snapshots"},
    ],
    "7. Links / JavaScript / URL Discovery": [
        {"name": "gau", "binary": "gau", "mode": "passive", "description": "Archived URLs from public sources"},
        {"name": "waybackurls", "binary": "waybackurls", "mode": "passive", "description": "Wayback URL discovery"},
        {"name": "LinkFinder", "binary": "linkfinder", "mode": "active-low", "description": "Endpoint extraction from JavaScript"},
        {"name": "getJS", "binary": "getJS", "mode": "active-low", "description": "JavaScript source discovery"},
        {"name": "hakrawler", "binary": "hakrawler", "mode": "active-low", "description": "Web link crawler"},
        {"name": "Crawley", "binary": "crawley", "mode": "active-low", "description": "Web crawler / URL extraction"},
    ],
    "8. Parameters / API Discovery": [
        {"name": "Arjun", "binary": "arjun", "mode": "active", "description": "HTTP parameter discovery"},
        {"name": "ParamSpider", "binary": "paramspider", "mode": "passive", "description": "Archived parameter extraction"},
        {"name": "x8", "binary": "x8", "mode": "active", "description": "Hidden parameter discovery"},
        {"name": "Param Miner (Burp extension)", "binary": "burpsuite", "mode": "manual", "description": "Manual hidden parameter analysis in Burp"},
        {"name": "InQL (Burp extension)", "binary": "burpsuite", "mode": "manual", "description": "GraphQL request/schema review"},
    ],
    "9. Specialized Vulnerability Checks": [
        {"name": "Corsy", "binary": "corsy", "mode": "automated-scanner", "description": "CORS configuration checks"},
        {"name": "crlfuzz", "binary": "crlfuzz", "mode": "automated-scanner", "description": "CRLF injection checks"},
        {"name": "SSRFmap", "binary": "ssrfmap", "mode": "automated-scanner", "description": "SSRF testing; callback/impact requires manual control"},
        {"name": "sqlmap", "binary": "sqlmap", "mode": "automated-scanner", "description": "SQL injection testing; no automatic execution"},
        {"name": "Dalfox", "binary": "dalfox", "mode": "automated-scanner", "description": "XSS parameter analysis"},
        {"name": "XSStrike", "binary": "xsstrike", "mode": "automated-scanner", "description": "XSS testing"},
        {"name": "jwt_tool", "binary": "jwt_tool", "mode": "manual", "description": "JWT inspection and controlled testing"},
        {"name": "GraphQLmap", "binary": "graphqlmap", "mode": "automated-scanner", "description": "GraphQL security testing"},
        {"name": "Commix", "binary": "commix", "mode": "automated-scanner", "description": "Command injection testing; no auto-run"},
        {"name": "dotdotpwn", "binary": "dotdotpwn", "mode": "automated-scanner", "description": "Path traversal testing"},
        {"name": "Oralyzer", "binary": "oralyzer", "mode": "automated-scanner", "description": "Open redirect checks"},
        {"name": "Autorize (Burp extension)", "binary": "burpsuite", "mode": "manual", "description": "Authorization matrix review with test accounts"},
        {"name": "Turbo Intruder (Burp extension)", "binary": "burpsuite", "mode": "manual", "description": "Controlled concurrency/race testing; policy approval required"},
        {"name": "Subjack", "binary": "subjack", "mode": "automated-scanner", "description": "Subdomain takeover signal checks; never claim takeover from signature alone"},
    ],
    "10. Secrets / Git / Cloud Exposure": [
        {"name": "Gitleaks", "binary": "gitleaks", "mode": "local-only", "description": "Secret scanning in authorized local repositories"},
        {"name": "TruffleHog", "binary": "trufflehog", "mode": "local-only", "description": "Secret scanning in authorized repositories"},
        {"name": "GitTools / git-dumper", "binary": "git-dumper", "mode": "active", "description": "Check exposed Git metadata only where permitted"},
        {"name": "S3Scanner", "binary": "s3scanner", "mode": "automated-scanner", "description": "Cloud bucket exposure checks"},
        {"name": "CloudBrute", "binary": "cloudbrute", "mode": "automated-scanner", "description": "Cloud asset discovery; scope review required"},
        {"name": "GitHub Secret Search", "binary": "gitgraber", "mode": "passive", "description": "Public repository secret indicators; verify ownership and impact"},
    ],
    "11. CMS / Platform Checks": [
        {"name": "WPScan", "binary": "wpscan", "mode": "automated-scanner", "description": "WordPress version/plugin checks"},
        {"name": "JoomScan", "binary": "joomscan", "mode": "automated-scanner", "description": "Joomla CMS checks"},
        {"name": "CMSmap", "binary": "cmsmap", "mode": "automated-scanner", "description": "CMS security checks"},
    ],
    "12. Manual Validation / Proxy": [
        {"name": "Burp Suite", "binary": "burpsuite", "mode": "manual", "description": "Manual HTTP inspection and controlled validation"},
        {"name": "OWASP ZAP (manual)", "binary": "zap", "mode": "manual", "description": "Manual proxy/testing workflow"},
        {"name": "Browser DevTools", "binary": "firefox", "mode": "manual", "description": "Manual client-side behavior and request review"},
    ],
}


def _is_pd_httpx() -> bool:
    path = shutil.which("httpx")
    if not path:
        return False
    try:
        import subprocess
        p = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=5)
        return "projectdiscovery" in (p.stdout + p.stderr).lower()
    except Exception:
        return False


def tool_status(binary: str) -> bool:
    if binary == "httpx":
        return _is_pd_httpx()
    return shutil.which(binary) is not None


def scope_targets(policy: ScopePolicy) -> list[str]:
    """Return only explicit concrete host/url entries; never expand wildcard scope."""
    targets: list[str] = []
    for host in policy.hosts + policy.ips:
        if host not in targets:
            targets.append(host)
    for url in policy.urls:
        if url not in targets:
            targets.append(url)
    for domain in policy.domains:
        if domain.startswith("*."):
            continue
        if domain not in targets:
            targets.append(domain)
    return targets


def technology_signals(response_headers: dict[str, str], body: str = "") -> list[str]:
    headers = {k.lower(): v.lower() for k, v in response_headers.items()}
    text = body.lower()
    signals: set[str] = set()
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if "nginx" in server: signals.add("Nginx")
    if "apache" in server: signals.add("Apache")
    if "cloudflare" in server or "cf-ray" in headers: signals.add("Cloudflare")
    if "iis" in server or "microsoft-iis" in server: signals.add("Microsoft IIS")
    if "express" in powered or re.search(r"express(?:\.js)?(?:/|@|[\"'])", text[:100000]): signals.add("Express.js")
    if "asp.net" in powered or "__viewstate" in text[:100000]: signals.add("ASP.NET")
    if "wp-content" in text[:100000] or "wp-includes" in text[:100000]: signals.add("WordPress")
    if "next.js" in text[:100000] or "__next_data__" in text[:100000]: signals.add("Next.js")
    if re.search(r"react(?:-dom)?(?:\.production|\.development|/|@)|data-reactroot|reactroot", text[:100000]): signals.add("React")
    if re.search(r"vue(?:\.runtime|\.min|/|@)|data-v-", text[:100000]): signals.add("Vue.js")
    if re.search(r"angular(?:\.|/|@)|ng-version", text[:100000]): signals.add("Angular")
    if "shopify" in text[:100000]: signals.add("Shopify")
    if powered: signals.add(f"X-Powered-By: {powered[:80]}")
    if server: signals.add(f"Server: {server[:80]}")
    return sorted(signals)


def build_recon_report(scope_file: str | Path, probe: bool = False,
                       headers: dict[str, str] | None = None,
                       output_dir: str | Path = "data/reports") -> dict[str, Any]:
    policy = ScopePolicy.from_file(scope_file)
    headers = dict(headers or {})
    targets = scope_targets(policy)
    if not targets:
        raise ScopeError("Scope has no explicit concrete host/URL entries. Add exact allow.hosts or allow.urls.")
    report: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": policy.summary(),
        "targets": [],
        "tool_plan": [],
        "technologies": [],
        "commands_used": [],
        "observations": [],
        "findings": [],
        "notes": [
            "Tool availability is not permission to run it.",
            "Severity is assigned only to evidence-backed security findings; recon observations remain informational.",
            "Wildcard scope entries are not expanded into targets.",
        ],
    }
    automation_blocked = bool(policy.policy.get("automated_testing_prohibited", False))
    for category, tools in TOOL_CATALOG.items():
        planned = []
        for tool in tools:
            installed = tool_status(tool["binary"])
            if tool["mode"] == "manual":
                policy_status = "manual_workflow"
            elif automation_blocked:
                policy_status = "blocked_by_policy"
            elif tool["mode"] in {"active", "active-high", "automated-scanner"}:
                policy_status = "requires_manual_approval"
            else:
                policy_status = "available" if installed else "not_installed"
            planned.append({**tool, "installed": installed, "policy_status": policy_status,
                           "usable": installed and policy_status == "available"})
        report["tool_plan"].append({"category": category, "tools": planned})
    for target in targets:
        policy.assert_target(target)
        item: dict[str, Any] = {"target": target, "in_scope": True, "technology_detection": "not_requested"}
        report["targets"].append(item)
        if probe:
            if policy.policy.get("automated_testing_prohibited", False):
                item["technology_detection"] = "blocked_by_program_policy"
                report["observations"].append({"target": target, "type": "policy_block", "severity": "info", "detail": "Automatic HTTP technology probing is blocked by scope policy."})
                continue
            required = policy.policy.get("required_headers", [])
            missing = [name for name in required if not any(k.lower() == name.lower() and v.strip() for k, v in headers.items())]
            if missing:
                item["technology_detection"] = "blocked_missing_required_headers"
                item["missing_headers"] = missing
                continue
            invalid_headers = []
            for required_name in required:
                value = next((v for k, v in headers.items() if k.lower() == required_name.lower()), "")
                if required_name.lower() == "x-bug-bounty" and not value.startswith("hackerone-"):
                    invalid_headers.append(required_name)
            if invalid_headers:
                item["technology_detection"] = "blocked_invalid_required_headers"
                item["invalid_headers"] = invalid_headers
                continue
            if "://" in target:
                url = target
            else:
                allowed_ports = policy.ports
                if allowed_ports is not None and 443 not in allowed_ports and 80 not in allowed_ports:
                    item["technology_detection"] = "blocked_no_http_port_in_scope"
                    report["observations"].append({"target": target, "type": "scope_port_block", "severity": "info", "detail": "HTTP fingerprint skipped because scope allows neither port 80 nor 443."})
                    continue
                scheme = "https" if allowed_ports is None or 443 in allowed_ports else "http"
                url = f"{scheme}://{target}/"
            try:
                import httpx
                with httpx.Client(timeout=8.0, follow_redirects=False, headers=headers) as client:
                    response = client.get(url)
                body = response.text[:150000]
                technologies = technology_signals(dict(response.headers), body)
                item.update({
                    "technology_detection": "completed_single_request",
                    "url": url,
                    "status_code": response.status_code,
                    "response_headers": {k: v for k, v in response.headers.items() if k.lower() in {
                        "server", "x-powered-by", "content-type", "via", "cf-ray", "x-cache"
                    }},
                    "technologies": technologies,
                })
                report["technologies"].append({"target": target, "technologies": technologies, "confidence": "fingerprint_signal_only"})
                report["commands_used"].append({
                    "tool": "Faedra built-in HTTP fingerprint",
                    "command": f"GET {url} (one request; redirects not followed; required scope headers applied)",
                    "status": response.status_code,
                    "request_count": 1,
                    "headers_applied": sorted(headers.keys()),
                })
                report["observations"].append({"target": target, "type": "technology_fingerprint", "severity": "info", "detail": "Technology/header fingerprints are informational and do not establish a vulnerability."})
            except Exception as exc:
                item["technology_detection"] = "failed"
                item["error"] = f"{type(exc).__name__}: {str(exc)[:180]}"
                report["observations"].append({"target": target, "type": "probe_error", "severity": "info", "detail": item["error"]})
    return report


def save_recon_report(report: dict[str, Any], output_dir: str | Path = "data/reports") -> Path:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    first = (report.get("targets") or [{}])[0].get("target", "scope")
    host = urlsplit(first if "://" in first else f"//{first}").hostname or "scope"
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", host)[:60]
    path = output / f"faedra_recon_{safe}_{stamp}.json"
    md = path.with_suffix(".md")
    lines = [f"# Faedra Scope Recon Plan — {host}", "", f"Generated: {report.get('generated_at')}", "", "## Targets"]
    lines.extend(f"- {t['target']} — {'in scope' if t.get('in_scope') else 'blocked'}" for t in report.get("targets", []))
    lines += ["", "## Scope-Based Tool Plan"]
    for cat in report.get("tool_plan", []):
        lines += [f"### {cat['category']}"]
        for tool in cat["tools"]:
            lines.append(f"- [{'x' if tool['installed'] else ' '}] {tool['name']} (`{tool['binary']}`) — {tool['mode']}; policy: {tool.get('policy_status', 'not_evaluated')}; {tool['description']}")
    lines += ["", "## Technologies"]
    if report.get("technologies"):
        for entry in report["technologies"]:
            lines.append(f"- {entry['target']}: {', '.join(entry.get('technologies') or []) or 'No technology signatures'} (fingerprint only)")
    else:
        lines.append("No technology fingerprint results were collected.")
    lines += ["", "## Findings", "No security findings are generated from tool availability or technology fingerprints.", "", "## Used Commands"]
    if report.get("commands_used"):
        for command in report["commands_used"]:
            lines.append(f"- {command['tool']}: `{command['command']}` — status {command.get('status', 'n/a')}")
    else:
        lines.append("No commands executed; this is a plan-only report.")
    if report.get("observations"):
        lines += ["", "## Observations"]
        for observation in report["observations"]:
            lines.append(f"- [{observation.get('severity', 'info').upper()}] {observation['target']}: {observation['detail']}")
    md.write_text("\n".join(lines), encoding="utf-8")
    report["markdown_report"] = str(md)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
