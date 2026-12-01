# Uras AKAS | urasakas.com
"""Deterministic, evidence-preserving correlation of security findings.

Correlation groups repeated observations; it never deletes the source findings.
The representative is selected conservatively for prioritization while all
source IDs, modules, statuses, and evidence remain available in the result.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

from core.models import Finding, Severity

_ENGINE_VERSION = "1.0"
_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
    Severity.UNKNOWN: -1,
}
_STATUS_RANK = {
    "false_positive": 0,
    "access_restricted": 1,
    "informational": 2,
    "unverified": 3,
    "potential": 4,
    "confirmed": 5,
}


def normalize_asset(value: str) -> str:
    """Normalize an asset identifier without merging distinct URL paths."""
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        return raw.rstrip(".").casefold()
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.casefold()
        hostname = (parsed.hostname or "").encode("idna").decode("ascii").casefold()
        if not hostname:
            return raw.casefold()
        port = parsed.port
        netloc = hostname
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc = f"{hostname}:{port}"
        path = parsed.path or "/"
        if path != "/":
            path = path.rstrip("/") or "/"
        return urlunsplit((scheme, netloc, path, parsed.query, ""))
    except (UnicodeError, ValueError):
        return raw.casefold()


def _fingerprint(finding: Finding) -> str:
    asset = normalize_asset(finding.asset)
    title = re.sub(r"\s+", " ", finding.title).strip().casefold()
    cve = (finding.cve or "").strip().casefold()
    raw = finding.raw if isinstance(finding.raw, dict) else {}
    parameter = str(raw.get("parameter") or raw.get("param") or "").strip().casefold()

    # SADECE başlık yoksa vuln_type'a düş.
    # Böylece farklı modüller (osint, container_config) aynı başlığı üretirse tek grupta birleşir.
    identity = "\x1f".join((asset, cve or title, parameter))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _representative(items: list[Finding]) -> Finding:
    """Choose the strongest non-FP observation, without mutating inputs."""
    return max(
        items,
        key=lambda item: (
            _STATUS_RANK.get(item.status.value, 0),
            _SEVERITY_RANK.get(item.severity, -1),
            item.confidence,
            bool(item.evidence),
            item.created_at,
            item.id,
        ),
    )


def correlate_findings(findings: Iterable[Finding]) -> list[dict[str, Any]]:
    """Group same-asset, same-issue observations and retain their provenance."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        groups[_fingerprint(finding)].append(finding)

    correlated: list[dict[str, Any]] = []
    for fingerprint, items in sorted(groups.items(), key=lambda pair: pair[0]):
        representative = _representative(items)
        statuses = sorted({item.status.value for item in items})
        modules = sorted({item.module for item in items})
        evidence_records = []
        seen_evidence: set[tuple[str, str, str]] = set()
        for item in sorted(items, key=lambda value: (value.module, value.id)):
            evidence = (item.evidence or "").strip()
            refs = tuple(sorted(set(item.references)))
            key = (item.id, evidence, "|".join(refs))
            if key in seen_evidence:
                continue
            seen_evidence.add(key)
            evidence_records.append({
                "finding_id": item.id,
                "module": item.module,
                "status": item.status.value,
                "evidence": evidence or None,
                "references": list(refs),
            })
        correlated.append({
            "correlation_id": fingerprint[:20],
            "representative": representative,
            "source_finding_ids": sorted({item.id for item in items}),
            "source_modules": modules,
            "observed_statuses": statuses,
            "status_conflict": len(statuses) > 1,
            "evidence_records": evidence_records,
            "observation_count": len(items),
            "correlation_engine_version": _ENGINE_VERSION,
        })
    return correlated
