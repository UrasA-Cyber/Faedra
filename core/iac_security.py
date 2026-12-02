"""Local Infrastructure-as-Code assessment adapter for Checkov."""
from __future__ import annotations
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any


def scan_iac(project_root: str | Path, *, framework: str = "all", timeout: int = 180) -> dict[str, Any]:
    root = Path(project_root).resolve()
    if not root.is_dir():
        raise ValueError("project_root must be an existing directory")
    if framework not in {"all", "terraform", "cloudformation", "kubernetes", "dockerfile", "github_actions"}:
        raise ValueError("Unsupported Checkov framework")
    executable = shutil.which("checkov")
    if not executable:
        return {"engine": "Faedra IaC Assessment", "status": "unavailable", "findings": [],
                "error": "checkov executable not found"}
    command = [executable, "-d", str(root), "-o", "json", "--quiet", "--compact"]
    if framework != "all":
        command.extend(["--framework", framework])
    try:
        proc = subprocess.run(command, cwd=root, capture_output=True, text=True,
                              timeout=min(max(int(timeout), 10), 600), check=False)
    except subprocess.TimeoutExpired:
        return {"engine": "Faedra IaC Assessment", "status": "timeout", "findings": []}
    try:
        payload = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return {"engine": "Faedra IaC Assessment", "status": "partial", "findings": [],
                "error": "Checkov returned invalid JSON", "stderr": proc.stderr[-1000:]}
    reports = payload if isinstance(payload, list) else [payload]
    findings = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        for result in report.get("results", {}).get("failed_checks", []) or []:
            if not isinstance(result, dict):
                continue
            findings.append({"rule_id": result.get("check_id"), "title": result.get("check_name"),
                             "severity": str(result.get("severity") or "medium").lower(),
                             "file": result.get("file_path"), "resource": result.get("resource"),
                             "guideline": result.get("guideline"), "evidence": result.get("code_block"),
                             "status": "unverified_configuration_finding"})
    return {"engine": "Faedra IaC Assessment", "status": "completed" if proc.returncode in (0, 1) else "partial",
            "framework": framework, "findings": findings, "finding_count": len(findings),
            "limitations": ["Coverage depends on Checkov version and enabled policies.",
                            "Configuration findings require deployment-context validation.",
                            "No cloud provider API is called and no infrastructure is changed."]}
