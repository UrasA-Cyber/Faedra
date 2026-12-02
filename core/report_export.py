"""Interoperable, deterministic report exports for Faedra findings."""
from __future__ import annotations
import csv
import hashlib
import io
import json
from pathlib import Path
from typing import Any, Iterable


def _plain(value: Any) -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "dict"):
        return value.dict()
    if isinstance(value, dict):
        return value
    raise TypeError("Finding must be a mapping or Pydantic model")


def _severity(value: Any) -> str:
    return str(getattr(value, "value", value or "unknown")).lower()


def findings_json(findings: Iterable[Any], *, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    rows = [_plain(item) for item in findings]
    return {"schema": "https://urasakas.com/faedra/schemas/findings-1.0.json", "schema_version": "1.0",
            "metadata": metadata or {}, "finding_count": len(rows), "findings": rows}


def _csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def findings_csv(findings: Iterable[Any]) -> str:
    rows = [_plain(item) for item in findings]
    fields = ["id", "title", "severity", "confidence", "status", "module", "asset", "cve", "cvss_score", "description"]
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        clean = dict(row)
        clean["severity"] = _severity(clean.get("severity"))
        clean["status"] = str(getattr(clean.get("status"), "value", clean.get("status", "")))
        writer.writerow({key: _csv_safe(value) for key, value in clean.items()})
    return out.getvalue()


def findings_sarif(findings: Iterable[Any], *, tool_version: str = "10.0.0") -> dict[str, Any]:
    rows = [_plain(item) for item in findings]
    rules: dict[str, dict[str, Any]] = {}
    results = []
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "unknown": "none"}
    for row in rows:
        rule_id = str(row.get("cve") or row.get("rule_id") or row.get("module") or "FAEDRA-GENERIC")
        rules.setdefault(rule_id, {"id": rule_id, "shortDescription": {"text": str(row.get("title", rule_id))}})
        asset = str(row.get("asset", ""))
        result = {"ruleId": rule_id, "level": level_map.get(_severity(row.get("severity")), "warning"),
                  "message": {"text": str(row.get("description") or row.get("title") or "Security observation")}}
        if asset:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": asset}}}]
        results.append(result)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Faedra", "version": tool_version, "rules": list(rules.values())}},
                      "results": results}]}


def write_report(path: str | Path, payload: dict[str, Any] | str) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    content = payload if isinstance(payload, str) else json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    destination.write_text(content, encoding="utf-8")
    return destination


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
