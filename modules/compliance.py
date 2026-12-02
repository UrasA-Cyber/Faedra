# Uras AKAS | urasakas.com
"""
Faedra Pro - Compliance Mapping Module
Author: Uras AKAS | urasakas.com

Maps findings to high-level control frameworks (OWASP Top 10 2021 + common CWE).
Produces a compliance summary without modifying the target.
"""

from __future__ import annotations
from collections import defaultdict
from typing import List, Optional, Dict, Set

from core.plugin_base import BaseModule
from core.models import ModuleResult, Finding, Severity


# Keyword / tag → OWASP Top 10:2021
OWASP_MAP: Dict[str, str] = {
    "injection": "A03:2021 – Injection",
    "sql": "A03:2021 – Injection",
    "xss": "A03:2021 – Injection",
    "cross-site": "A03:2021 – Injection",
    "command injection": "A03:2021 – Injection",
    "broken access": "A01:2021 – Broken Access Control",
    "idor": "A01:2021 – Broken Access Control",
    "privilege": "A01:2021 – Broken Access Control",
    "authorization": "A01:2021 – Broken Access Control",
    "auth": "A07:2021 – Identification and Authentication Failures",
    "session": "A07:2021 – Identification and Authentication Failures",
    "cookie": "A07:2021 – Identification and Authentication Failures",
    "login": "A07:2021 – Identification and Authentication Failures",
    "password": "A07:2021 – Identification and Authentication Failures",
    "header": "A05:2021 – Security Misconfiguration",
    "misconfig": "A05:2021 – Security Misconfiguration",
    "hsts": "A05:2021 – Security Misconfiguration",
    "csp": "A05:2021 – Security Misconfiguration",
    "cors": "A05:2021 – Security Misconfiguration",
    "server": "A05:2021 – Security Misconfiguration",
    "sensitive": "A02:2021 – Cryptographic Failures",
    "secret": "A02:2021 – Cryptographic Failures",
    "credential": "A02:2021 – Cryptographic Failures",
    "token": "A02:2021 – Cryptographic Failures",
    "api key": "A02:2021 – Cryptographic Failures",
    "ssrf": "A10:2021 – Server-Side Request Forgery",
    "design": "A04:2021 – Insecure Design",
    "component": "A06:2021 – Vulnerable and Outdated Components",
    "outdated": "A06:2021 – Vulnerable and Outdated Components",
    "cve": "A06:2021 – Vulnerable and Outdated Components",
    "integrity": "A08:2021 – Software and Data Integrity Failures",
    "logging": "A09:2021 – Security Logging and Monitoring Failures",
    "monitor": "A09:2021 – Security Logging and Monitoring Failures",
}

# Lightweight CWE hints
CWE_MAP: Dict[str, str] = {
    "xss": "CWE-79",
    "sql": "CWE-89",
    "injection": "CWE-74",
    "ssrf": "CWE-918",
    "idor": "CWE-639",
    "path traversal": "CWE-22",
    "open redirect": "CWE-601",
    "csrf": "CWE-352",
    "secret": "CWE-798",
    "hardcoded": "CWE-798",
    "weak crypto": "CWE-327",
    "insecure cookie": "CWE-614",
    "missing hsts": "CWE-319",
}


class ComplianceModule(BaseModule):
    name = "compliance"
    description = "Compliance & framework mapping (OWASP Top 10 2021 + CWE hints)"
    version = "1.2.0"
    categories = ["analysis", "compliance"]
    is_active = False

    def self_test(self) -> dict:
        from types import SimpleNamespace
        try:
            finding = SimpleNamespace(
                title="SQL injection vulnerability",
                description="User input reaches a database query",
                tags=["sqli"],
            )

            owasp = self._map_owasp(finding)
            cwe = self._map_cwe(finding)

            assert "A03:2021 – Injection" in owasp
            assert "CWE-89" in cwe
            assert "CWE-74" in cwe

            unrelated = SimpleNamespace(
                title="Informational observation",
                description="No security weakness identified",
                tags=[],
            )
            assert self._map_owasp(unrelated) == []
            assert self._map_cwe(unrelated) == []

            return {"status": "pass", "reason": "OWASP and CWE mapping checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        context = context or {}
        findings: List[Finding] = list(context.get("findings", []))

        if not findings:
            self.log("No upstream findings to map — compliance summary empty", "warning")
            result.stats = {"findings_mapped": 0, "controls_hit": 0}
            return result

        control_hits: Dict[str, int] = defaultdict(int)
        cwe_hits: Dict[str, int] = defaultdict(int)
        severity_by_control: Dict[str, Set[str]] = defaultdict(set)
        mapped = 0

        for f in findings:
            controls = self._map_owasp(f)
            cwes = self._map_cwe(f)
            if controls or cwes:
                mapped += 1
                enriched = f.model_copy(deep=True)
                tags = set(enriched.tags or [])
                tags.add("compliance")
                if controls:
                    tags.add("owasp")
                    enriched.raw["compliance_controls"] = controls
                    for c in controls:
                        control_hits[c] += 1
                        severity_by_control[c].add(f.severity.value)
                if cwes:
                    tags.add("cwe")
                    enriched.raw["cwe"] = cwes
                    for c in cwes:
                        cwe_hits[c] += 1
                enriched.tags = sorted(tags)
                self.add_finding(result, enriched)

        # Summary finding for the operator
        summary_lines = []
        if control_hits:
            summary_lines.append("OWASP Top 10 coverage from this scan:")
            for control, count in sorted(control_hits.items(), key=lambda x: -x[1]):
                sevs = ", ".join(sorted(severity_by_control[control]))
                summary_lines.append(f"  • {control}  ({count} finding(s), severities: {sevs})")
        if cwe_hits:
            summary_lines.append("CWE hints:")
            for cwe, count in sorted(cwe_hits.items(), key=lambda x: -x[1])[:8]:
                summary_lines.append(f"  • {cwe}  ({count})")

        if summary_lines:
            self.add_finding(result, Finding(
                title="Compliance mapping summary",
                description="\n".join(summary_lines),
                severity=Severity.INFO,
                confidence=0.85,
                module=self.name,
                asset=target,
                tags=["compliance", "summary", "owasp"],
                raw={
                    "owasp_counts": dict(control_hits),
                    "cwe_counts": dict(cwe_hits),
                },
            ))

        result.stats = {
            "findings_mapped": mapped,
            "controls_hit": len(control_hits),
            "cwe_hit": len(cwe_hits),
            "total_input_findings": len(findings),
        }
        self.log(
            f"Mapped {mapped}/{len(findings)} findings → {len(control_hits)} OWASP controls, "
            f"{len(cwe_hits)} CWE hints",
            "success",
        )
        return result

    def _map_owasp(self, f: Finding) -> List[str]:
        text = (f.title + " " + f.description + " " + " ".join(f.tags or [])).lower()
        hits: List[str] = []
        for keyword, control in OWASP_MAP.items():
            if keyword in text:
                hits.append(control)
        return sorted(set(hits))

    def _map_cwe(self, f: Finding) -> List[str]:
        text = (f.title + " " + f.description + " " + " ".join(f.tags or [])).lower()
        hits: List[str] = []
        for keyword, cwe in CWE_MAP.items():
            if keyword in text:
                hits.append(cwe)
        return sorted(set(hits))
