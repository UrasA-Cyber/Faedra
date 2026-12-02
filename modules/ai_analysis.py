# Uras AKAS | urasakas.com
"""
Faedra Pro - Smart Prioritization & AI Analysis Module
Author: Uras AKAS | urasakas.com

Rule-based prioritization of findings with attack-path hints,
category clustering, and optional LLM summarization when an API key is set.
"""

from __future__ import annotations
from collections import defaultdict
from typing import Dict, List, Optional

from core.plugin_base import BaseModule
from core.models import ModuleResult, Finding, Severity, PrioritizedFinding


SEVERITY_WEIGHT = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 70,
    Severity.MEDIUM: 40,
    Severity.LOW: 15,
    Severity.INFO: 5,
    Severity.UNKNOWN: 10,
}

# Keyword boosters applied to title+description+tags
BOOSTERS = [
    (["rce", "remote code", "code execution", "command injection"], 35, "Possible RCE indicator"),
    (["sqli", "sql injection", "union select"], 30, "SQL injection indicator"),
    (["xss", "cross-site scripting"], 20, "XSS indicator"),
    (["ssrf", "server-side request"], 28, "SSRF indicator"),
    (["auth bypass", "authentication bypass", "broken access"], 30, "Auth / access control issue"),
    (["secret", "api key", "credential", "password", "token leak"], 25, "Credential / secret exposure"),
    (["exposure", "publicly accessible", "unauthenticated"], 18, "Unauthenticated exposure"),
    (["deserialization", "pickle", "object injection"], 32, "Insecure deserialization hint"),
    (["path traversal", "lfi", "rfi", "directory traversal"], 25, "Path traversal indicator"),
    (["cors", "misconfiguration"], 12, "Misconfiguration indicator"),
]


class AIAnalysisModule(BaseModule):
    name = "ai_analysis"
    description = "Smart Prioritization, clustering & remediation hints"
    version = "1.4.0"
    categories = ["analysis"]
    is_active = False

    def self_test(self) -> dict:
        from types import SimpleNamespace
        try:
            finding = SimpleNamespace(
                severity=Severity.HIGH,
                title="SQL injection",
                description="Possible SQL injection in API endpoint",
                tags=["sqli"],
                cve=None,
                cvss=8.0,
                confidence=0.95,
            )

            score, reasons = self._score(finding)
            assert score > SEVERITY_WEIGHT[Severity.HIGH]
            assert reasons
            assert self._category(finding) == "injection"

            actions = self._suggest_actions(finding)
            assert any("input validation" in action.lower() for action in actions)
            assert any("re-scan" in action.lower() for action in actions)

            return {"status": "pass", "reason": "Finding scoring, categorization and remediation checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        context = context or {}
        findings: List[Finding] = list(context.get("findings", []))

        if not findings:
            self.log("No findings to analyze")
            result.stats = {"total_analyzed": 0}
            return result

        self.log(f"Prioritizing {len(findings)} findings...")

        prioritized: List[PrioritizedFinding] = []
        categories: Dict[str, int] = defaultdict(int)

        for f in findings:
            score, reasons = self._score(f)
            actions = self._suggest_actions(f)
            cat = self._category(f)
            categories[cat] += 1

            prioritized.append(PrioritizedFinding(
                finding=f,
                priority_score=score,
                reasons=reasons,
                suggested_actions=actions,
            ))

        prioritized.sort(key=lambda x: x.priority_score, reverse=True)

        # Enrich top findings
        for p in prioritized[:20]:
            enriched = p.finding.model_copy(deep=True)
            tags = set(enriched.tags or [])
            tags.add("prioritized")
            tags.add(self._category(p.finding))
            enriched.tags = sorted(tags)
            enriched.raw["priority_score"] = p.priority_score
            enriched.raw["reasons"] = p.reasons
            enriched.raw["suggested_actions"] = p.suggested_actions
            self.add_finding(result, enriched)

        # Summary finding for the operator
        top = prioritized[:5]
        summary_lines = [
            f"Analyzed {len(findings)} findings for {target}.",
            f"Top priority score: {prioritized[0].priority_score if prioritized else 0}.",
            "Category distribution: " + ", ".join(f"{k}={v}" for k, v in sorted(categories.items(), key=lambda x: -x[1])),
            "",
            "Top issues:",
        ]
        for p in top:
            summary_lines.append(
                f"  [{p.finding.severity.value.upper()}] {p.finding.title} "
                f"(score={p.priority_score})"
            )

        self.add_finding(result, Finding(
            title="Prioritization summary",
            description="\n".join(summary_lines),
            severity=Severity.INFO,
            confidence=0.9,
            module=self.name,
            asset=target,
            tags=["analysis", "summary", "prioritized"],
            raw={
                "categories": dict(categories),
                "top_scores": [p.priority_score for p in top],
            },
        ))

        # Optional local Ollama analysis. Findings are sent only to loopback by default.
        import os
        ollama_model = os.environ.get("FAEDRA_OLLAMA_MODEL", "").strip()
        if ollama_model:
            try:
                import httpx
                endpoint = os.environ.get("FAEDRA_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
                if not endpoint.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
                    raise ValueError("Ollama endpoint must use loopback unless explicitly reviewed")
                payload = {"model": ollama_model, "stream": False, "prompt": "Summarize these security findings. Do not claim exploitability without evidence; return concise JSON-like review notes.\n" + "\n".join(f"{f.severity.value} {f.title}: {f.description[:300]}" for f in findings[:20])}
                async with httpx.AsyncClient(timeout=45) as client:
                    response = await client.post(endpoint + "/api/generate", json=payload)
                    response.raise_for_status()
                    result.raw["local_llm"] = {"provider": "ollama", "model": ollama_model, "summary": response.json().get("response", "")[:6000], "changes_findings": False}
            except Exception as exc:
                result.raw["local_llm"] = {"provider": "ollama", "available": False, "error": type(exc).__name__, "changes_findings": False}

        result.stats = {
            "total_analyzed": len(findings),
            "top_score": prioritized[0].priority_score if prioritized else 0,
            "categories": dict(categories),
            "critical_or_high": sum(
                1 for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
            ),
        }
        result.raw["prioritized"] = [p.model_dump() for p in prioritized[:25]]

        self.log(
            f"Analysis complete — top score {result.stats['top_score']}, "
            f"{result.stats['critical_or_high']} high/critical",
            "success",
        )
        return result

    def _score(self, f: Finding) -> tuple:
        score = float(SEVERITY_WEIGHT.get(f.severity, 10))
        reasons = [f"Base severity: {f.severity.value}"]

        text = (f.title + " " + f.description + " " + " ".join(f.tags or [])).lower()

        if f.cve:
            score += 25
            reasons.append(f"Has CVE ({f.cve})")
        if f.cvss is not None:
            score += min(max(f.cvss, 0) * 2, 20)
            reasons.append(f"CVSS {f.cvss}")

        for keywords, boost, label in BOOSTERS:
            if any(k in text for k in keywords):
                score += boost
                reasons.append(label)

        if f.confidence >= 0.9:
            score += 12
            reasons.append("Very high confidence")
        elif f.confidence >= 0.75:
            score += 6
            reasons.append("High confidence")

        # Slight boost for findings that already carry remediation tags
        if any(t in (f.tags or []) for t in ("exposure", "secret", "credential", "rce")):
            score += 8
            reasons.append("High-impact tag present")

        return score, reasons

    def _category(self, f: Finding) -> str:
        text = (f.title + " " + f.description + " " + " ".join(f.tags or [])).lower()
        mapping = [
            (["secret", "credential", "api key", "token"], "secrets"),
            (["header", "hsts", "csp", "cookie"], "hardening"),
            (["port", "service", "nmap", "smb", "rdp"], "network"),
            (["xss", "injection", "sqli", "ssrf"], "injection"),
            (["auth", "session", "login"], "auth"),
            (["api", "swagger", "graphql"], "api"),
            (["waf", "cdn", "cloudflare"], "perimeter"),
            (["subdomain", "dns", "certificate"], "recon"),
        ]
        for keys, cat in mapping:
            if any(k in text for k in keys):
                return cat
        return "general"

    def _suggest_actions(self, f: Finding) -> List[str]:
        actions: List[str] = []
        text = (f.title + " " + f.description).lower()
        tags = set(f.tags or [])

        if any(k in text for k in ("header", "hsts", "csp")) or "hardening" in tags:
            actions.append("Review and implement missing security headers (HSTS, CSP, X-Frame-Options)")
        if any(k in text for k in ("waf", "cdn")):
            actions.append("Confirm WAF rules, rate limits and monitoring coverage")
        if any(k in text for k in ("port", "service", "smb", "rdp", "redis", "mongo")):
            actions.append("Validate whether the service must be publicly reachable")
            actions.append("Restrict to VPN / allowlist and apply latest patches")
        if any(k in text for k in ("secret", "key", "credential", "token", "password")):
            actions.append("Rotate exposed credentials immediately")
            actions.append("Search related repositories and history for similar leaks")
            actions.append("Add secret scanning to CI")
        if any(k in text for k in ("xss", "injection", "sqli")):
            actions.append("Apply input validation and parameterized queries / output encoding")
        if any(k in text for k in ("auth", "session", "login", "cookie")):
            actions.append("Review session cookie flags (Secure, HttpOnly, SameSite)")
            actions.append("Enforce MFA and lockout policies where applicable")
        if any(k in text for k in ("api", "swagger", "graphql")):
            actions.append("Ensure authentication on all API routes; disable introspection in production")
        if not actions:
            actions.append("Triage manually and assign remediation owner")

        actions.append("Re-scan after fix to confirm closure")
        return actions
