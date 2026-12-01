# Uras AKAS | urasakas.com
"""Passive asset inventory enrichment from persisted Faedra observations only."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any, Iterable
from urllib.parse import urlsplit


def normalize_asset_key(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            host = (parsed.hostname or "").encode("idna").decode("ascii").lower()
            if not host:
                return raw.casefold()
            port = parsed.port
            default = (parsed.scheme.lower() == "http" and port == 80) or (parsed.scheme.lower() == "https" and port == 443)
            netloc = host if not port or default else f"{host}:{port}"
            return f"{parsed.scheme.lower()}://{netloc}{parsed.path or '/'}".rstrip("/") or f"{parsed.scheme.lower()}://{netloc}/"
        except (UnicodeError, ValueError):
            return raw.casefold()
    return raw.rstrip(".").casefold()


def build_asset_intelligence(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    assets: dict[str, dict[str, Any]] = {}
    findings_by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for scan in records:
        result = scan.get("result") if isinstance(scan.get("result"), dict) else {}
        for module in result.get("results", []) or []:
            if not isinstance(module, dict):
                continue
            module_name = str(module.get("module_name", "unknown"))
            for item in module.get("assets", []) or []:
                if not isinstance(item, dict):
                    continue
                key = normalize_asset_key(item.get("value", ""))
                if not key:
                    continue
                node = assets.setdefault(key, {
                    "asset_id": hashlib.sha256(key.encode()).hexdigest()[:20],
                    "key": key, "value": item.get("value"), "type": item.get("type", "other"),
                    "sources": [], "scan_ids": [], "technologies": [], "ports": [],
                    "tags": [], "first_seen": item.get("first_seen"), "last_seen": item.get("last_seen"),
                    "criticality": item.get("metadata", {}).get("criticality", "unknown") if isinstance(item.get("metadata"), dict) else "unknown",
                })
                for field, value in (("sources", module_name), ("scan_ids", scan.get("id"))):
                    if value and value not in node[field]: node[field].append(value)
                for field in ("technologies", "ports", "tags"):
                    for value in item.get(field, []) or []:
                        if value not in node[field]: node[field].append(value)
            for finding in module.get("findings", []) or []:
                if isinstance(finding, dict):
                    key = normalize_asset_key(finding.get("asset", ""))
                    if key: findings_by_asset[key].append(finding)
    rows = []
    for key, node in sorted(assets.items()):
        findings = findings_by_asset.get(key, [])
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        max_severity = max((str(f.get("severity", "info")).lower() for f in findings), key=lambda s: severity_order.get(s, -1), default="none")
        node["finding_count"] = len(findings)
        node["highest_observed_severity"] = max_severity
        node["observed_cves"] = sorted({str(f.get("cve")).upper() for f in findings if f.get("cve")})
        node["sources"].sort(); node["scan_ids"].sort()
        rows.append(node)
    return {"engine_version": "1.0", "assets": rows, "summary": {"assets": len(rows), "assets_with_findings": sum(bool(x["finding_count"]) for x in rows), "findings_observed": sum(len(v) for v in findings_by_asset.values())}, "source": "persisted_scan_observations_only", "active_discovery_performed": False}
