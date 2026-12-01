# Uras AKAS | urasakas.com
"""Deterministic, evidence-preserving intelligence helpers for Faedra.

These functions summarize stored scan output only. They never initiate network activity.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Any, Iterable


def _scan_result(record: dict[str, Any]) -> dict[str, Any]:
    result = record.get("result")
    return result if isinstance(result, dict) else {}


def _modules(record: dict[str, Any]) -> list[dict[str, Any]]:
    rows = _scan_result(record).get("results", [])
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def finding_fingerprint(finding: dict[str, Any]) -> str:
    """Stable identity for cross-scan comparison; intentionally excludes timestamps/evidence."""
    parts = [
        str(finding.get("module", "")).strip().lower(),
        re.sub(r"\s+", " ", str(finding.get("title", "")).strip().lower()),
        str(finding.get("asset", "")).strip().lower(),
        str(finding.get("cve", "")).strip().lower(),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:20]


def collect_findings(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for module in _modules(record):
        for finding in module.get("findings", []) or []:
            if isinstance(finding, dict):
                key = finding_fingerprint(finding)
                found.setdefault(key, {**finding, "fingerprint": key})
    return found


def compare_scans(older: dict[str, Any], newer: dict[str, Any]) -> dict[str, Any]:
    """Compare findings deterministically. 'Resolved' means absent from the newer scan,
    not proof that a vulnerability was remediated.
    """
    old = collect_findings(older)
    new = collect_findings(newer)
    old_keys, new_keys = set(old), set(new)
    return {
        "older_scan_id": older.get("id"),
        "newer_scan_id": newer.get("id"),
        "added": [new[k] for k in sorted(new_keys - old_keys)],
        "not_observed_in_newer_scan": [old[k] for k in sorted(old_keys - new_keys)],
        "unchanged": [new[k] for k in sorted(old_keys & new_keys)],
        "counts": {
            "added": len(new_keys - old_keys),
            "not_observed_in_newer_scan": len(old_keys - new_keys),
            "unchanged": len(old_keys & new_keys),
        },
        "interpretation": "Absence in a later scan is not proof of remediation; compare scope, coverage and evidence.",
    }


def build_asset_graph(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Build a read-only graph from assets already present in persisted scan results."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: set[tuple[str, str]] = set()
    for record in records:
        for module in _modules(record):
            for asset in module.get("assets", []) or []:
                if not isinstance(asset, dict):
                    continue
                value = str(asset.get("value", "")).strip()
                if not value:
                    continue
                key = value.lower()
                node = nodes.setdefault(key, {
                    "id": key,
                    "value": value,
                    "type": asset.get("type", "other"),
                    "sources": [],
                    "scan_ids": [],
                    "technologies": [],
                    "ports": [],
                    "tags": [],
                })
                for field, source in (("sources", module.get("module_name")), ("scan_ids", record.get("id"))):
                    if source and source not in node[field]:
                        node[field].append(source)
                for field in ("technologies", "ports", "tags"):
                    for item in asset.get(field, []) or []:
                        if item not in node[field]:
                            node[field].append(item)
                parent = str(asset.get("parent") or "").strip().lower()
                if parent:
                    edges.add((parent, key))
    return {
        "nodes": sorted(nodes.values(), key=lambda item: item["value"].lower()),
        "edges": [{"source": a, "target": b} for a, b in sorted(edges)],
        "summary": {"nodes": len(nodes), "edges": len(edges)},
        "source": "persisted_scan_results",
    }


def diagnostics(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(records)
    statuses = Counter(str(row.get("status", "unknown")) for row in rows)
    completed = [row for row in rows if row.get("status") == "completed"]
    module_errors = 0
    finding_count = 0
    asset_count = 0
    for record in completed:
        for module in _modules(record):
            module_errors += len(module.get("errors", []) or [])
            finding_count += len(module.get("findings", []) or [])
            asset_count += len(module.get("assets", []) or [])
    return {
        "service": "faedra-intelligence",
        "status": "ok",
        "scan_records": len(rows),
        "scan_statuses": dict(statuses),
        "completed_scans_analyzed": len(completed),
        "module_errors_in_completed_scans": module_errors,
        "stored_findings": finding_count,
        "stored_asset_observations": asset_count,
        "limitations": [
            "Diagnostics summarize stored records; they do not validate target security.",
            "Finding disappearance is not proof of remediation.",
        ],
    }
