"""Scope-limited SAST adapter for Semgrep Community Edition.

Rules are supplied locally by the operator. The engine never downloads rules,
executes project code, or invokes a shell. Language/interprocedural coverage is
bounded by the installed Semgrep build and selected ruleset.
"""
from __future__ import annotations
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any


class SASTError(RuntimeError):
    pass


def run_semgrep(project_root: str | Path, ruleset: str | Path, *, timeout: int = 180,
                max_findings: int = 5000) -> dict[str, Any]:
    root = Path(project_root).resolve()
    rules = Path(ruleset).resolve()
    if not root.is_dir():
        raise ValueError("project_root must be an existing directory")
    if not rules.is_file():
        raise ValueError("ruleset must be a local file")
    if shutil.which("semgrep") is None:
        return {"engine": "Semgrep adapter", "status": "unavailable", "findings": [],
                "error": "semgrep executable not found", "coverage": {"status": "none"}}
    bundled_rules = (Path(__file__).resolve().parent.parent / "rules" / "sast").resolve()
    try:
        rules.relative_to(root)
    except ValueError:
        try:
            rules.relative_to(bundled_rules)
        except ValueError as exc:
            raise ValueError("ruleset must be inside project_root or Faedra's bundled rules directory") from exc
    finding_limit = min(max(int(max_findings), 1), 20000)
    command = ["semgrep", "scan", "--json", "--metrics=off", "--config", str(rules), str(root)]
    try:
        proc = subprocess.run(command, cwd=root, capture_output=True, text=True,
                              timeout=min(max(int(timeout), 10), 600), check=False)
    except subprocess.TimeoutExpired:
        return {"engine": "Semgrep adapter", "status": "timeout", "findings": [],
                "coverage": {"status": "incomplete", "reason": "time budget exceeded"}}
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise SASTError("Semgrep returned invalid JSON") from exc
    rows = data.get("results", [])
    if not isinstance(rows, list):
        raise SASTError("Semgrep results schema is invalid")
    findings = []
    for row in rows[:finding_limit]:
        if not isinstance(row, dict):
            continue
        extra = row.get("extra") or {}
        findings.append({"rule_id": row.get("check_id", "UNKNOWN"),
                         "severity": str(extra.get("severity", "warning")).lower(),
                         "message": str(extra.get("message", "")),
                         "path": str(row.get("path", "")), "start": row.get("start", {}),
                         "end": row.get("end", {}), "metadata": extra.get("metadata", {}),
                         "confidence": "rule-based; requires analyst review"})
    errors = data.get("errors", [])
    status = "completed" if proc.returncode in (0, 1) and not errors else "partial"
    return {"engine": "Semgrep adapter", "status": status, "findings": findings,
            "finding_count": len(findings), "truncated": len(rows) > finding_limit,
            "errors": [{"type": str(e.get("type", "error")), "message": str(e.get("message", ""))[:500]}
                       for e in errors if isinstance(e, dict)],
            "coverage": {"status": "ruleset_bounded", "ruleset": rules.name,
                         "languages": "determined by installed Semgrep ruleset",
                         "interprocedural": "not guaranteed by Community Edition"},
            "return_code": proc.returncode}
