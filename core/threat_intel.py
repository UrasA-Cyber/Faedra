# Uras AKAS | urasakas.com
"""Offline threat-intelligence correlation for stored Faedra findings.

No network requests are made. Feeds must be explicitly supplied by the operator.
"""
from __future__ import annotations
from typing import Any, Iterable
import re

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)

def normalize_feed(payload: Any) -> list[dict[str, Any]]:
    rows = payload.get("vulnerabilities", payload.get("items", [])) if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        raise ValueError("Feed must be a list or contain a vulnerabilities/items list")
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        cve = str(row.get("cve", row.get("cveID", ""))).upper().strip()
        if not CVE_RE.match(cve):
            continue
        def bounded_number(value, low, high):
            try:
                number = float(value) if value is not None else None
                return number if number is not None and low <= number <= high else None
            except (TypeError, ValueError):
                return None
        normalized.append({
            "cve": cve, "kev": bool(row.get("kev", row.get("known_exploited", False))),
            "epss": bounded_number(row.get("epss"), 0, 1),
            "cvss": bounded_number(row.get("cvss"), 0, 10),
            "vendor": str(row.get("vendor", ""))[:160],
            "product": str(row.get("product", ""))[:160],
            "summary": str(row.get("summary", row.get("description", "")))[:1200],
            "source": str(row.get("source", "operator_supplied"))[:120],
            "date_added": str(row.get("date_added", ""))[:40],
        })
    return normalized

def correlate_findings(records: Iterable[dict[str, Any]], feed: list[dict[str, Any]]) -> dict[str, Any]:
    index = {row["cve"]: row for row in feed}
    matches = []
    for record in records:
        result = record.get("result") or {}
        modules = result.get("results", []) if isinstance(result, dict) else []
        for module in modules:
            if not isinstance(module, dict): continue
            for finding in module.get("findings", []) or []:
                if not isinstance(finding, dict): continue
                cve = str(finding.get("cve") or "").upper().strip()
                intel = index.get(cve)
                if intel:
                    matches.append({"finding_title": finding.get("title", "Untitled"),
                        "asset": finding.get("asset"), "scan_id": record.get("id"),
                        "cve": cve, "kev": intel["kev"], "epss": intel["epss"],
                        "cvss": intel["cvss"] if intel["cvss"] is not None else finding.get("cvss"),
                        "threat_summary": intel["summary"], "source": intel["source"],
                        "priority_hint": "urgent" if intel["kev"] else ("elevated" if (intel["epss"] or 0) >= 0.5 else "standard")})
    return {"feed_entries": len(index), "matches": matches, "match_count": len(matches),
            "source_policy": "operator_supplied_feed_only", "network_access": False}


# Product Intelligence: local, operator-supplied indicator utilities.
# No network feed is fetched implicitly.
import csv as _csv
import io as _io
import ipaddress as _ipaddress

_INDICATOR_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)

def normalize_indicator(value: str, kind: str | None = None):
    raw = (value or "").strip()
    if not raw:
        return None
    kind = (kind or "").lower().strip()
    try:
        return {"type": "ip", "value": str(_ipaddress.ip_address(raw))}
    except ValueError:
        pass
    if _INDICATOR_CVE_RE.match(raw):
        return {"type": "cve", "value": raw.upper()}
    if kind in {"domain", "hostname"} or ("." in raw and "/" not in raw and " " not in raw):
        host = raw.lower().rstrip(".")
        labels = host.split(".")
        valid = len(host) <= 253 and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        )
        if valid:
            return {"type": "domain", "value": host}
    return {"type": kind or "text", "value": raw}

def parse_csv_feed(content: str) -> dict[str, Any]:
    rows, errors = [], []
    for line, row in enumerate(_csv.DictReader(_io.StringIO(content)), start=2):
        value = row.get("value") or row.get("indicator") or row.get("cve") or ""
        item = normalize_indicator(value, row.get("type"))
        if not item:
            errors.append({"line": line, "error": "missing or invalid indicator"})
            continue
        rows.append({
            **item,
            "source": row.get("source", "user_import"),
            "description": row.get("description", ""),
        })
    return {
        "indicators": rows, "count": len(rows), "errors": errors,
        "source_mode": "user_supplied_csv",
    }

def match_indicators(values: Iterable[str], indicators: Iterable[dict[str, Any]]):
    index = {
        (str(item.get("type", "")).lower(), str(item.get("value", "")).lower()): item
        for item in indicators
    }
    matches = []
    for value in values:
        item = normalize_indicator(value)
        if item and (item["type"], item["value"].lower()) in index:
            hit = index[(item["type"], item["value"].lower())]
            matches.append({
                "observed": value,
                "indicator_type": item["type"],
                "matched_value": item["value"],
                "source": str(hit.get("source", "unknown")),
            })
    return matches
