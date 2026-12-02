"""Offline defensive source/configuration audit for user-supplied project files.

This module never opens network connections, executes project code, or invokes
external scanners. It analyses bounded text supplied by the caller.
"""
from __future__ import annotations

import re
import hashlib
import ast
from typing import Any, Iterable

MAX_FILES = 500
MAX_FILE_BYTES = 512_000
MAX_TOTAL_BYTES = 8_000_000

# Rules are deliberately conservative: findings are review prompts, not proof
# of exploitability. Patterns avoid returning matched secret values.
_RULES = [
    ("PY001", "high", "Subprocess with shell=True", re.compile(r"subprocess\.(?:run|Popen|call|check_output)\s*\([\s\S]{0,500}?shell\s*=\s*True"), "Avoid shell=True; pass an argument list and validate inputs."),
    ("PY002", "high", "Unsafe pickle deserialization", re.compile(r"\bpickle\.(?:load|loads)\s*\("), "Do not deserialize untrusted pickle data; use a safe data format."),
    ("PY003", "high", "TLS certificate verification disabled", re.compile(r"\bverify\s*=\s*False\b"), "Keep TLS certificate verification enabled."),
    ("PY004", "medium", "Weak hash algorithm", re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("), "Use SHA-256 or a modern password-hashing scheme as appropriate."),
    ("PY005", "medium", "Potential hard-coded credential", re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|secret|token)\b\s*[:=]\s*['\"][^'\"]{6,}['\"]"), "Move credentials to a secret manager or environment configuration."),
    ("PY006", "medium", "Potential SQL string interpolation", re.compile(r"(?i)(?:execute|executemany)\s*\(\s*(?:f['\"]|['\"][^'\"]*%s)"), "Use parameterized SQL queries."),
    ("PY007", "medium", "Unsafe YAML loader", re.compile(r"yaml\.load\s*\([^\n]*\)(?![\s\S]{0,80}Loader\s*=)"), "Use yaml.safe_load for untrusted YAML."),
    ("WEB001", "medium", "Wildcard CORS origin", re.compile(r"(?i)allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]"), "Restrict CORS origins to explicitly trusted application origins."),
    ("WEB002", "low", "Debug mode enabled", re.compile(r"(?i)\bdebug\s*=\s*True\b"), "Disable debug mode in deployed environments."),
]
_TEXT_SUFFIXES = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".sh", ".sql", ".xml", ".html", ".properties"}


def _scan_one(path: str, content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()
    for rule_id, severity, title, pattern, remediation in _RULES:
        for line_no, line in enumerate(lines, 1):
            if pattern.search(line):
                findings.append({
                    "id": f"{rule_id}-{hashlib.sha256(f'{path}:{line_no}:{title}'.encode()).hexdigest()[:8]}",
                    "rule_id": rule_id, "severity": severity, "title": title,
                    "path": path, "line": line_no, "confidence": "review-required",
                    "remediation": remediation,
                    "disclaimer": "Heuristic indicator; manually verify before treating as a vulnerability.",
                })
    return findings


def _scan_python_ast(path: str, content: str) -> list[dict[str, Any]]:
    """Add syntax-aware Python security indicators without executing code."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return []
    findings: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = ""
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            name = f"{owner}.{node.func.attr}"
        rule = None
        remediation = "Review the call and ensure untrusted input cannot reach it."
        if name in {"eval", "exec"}:
            rule = ("PY009", "high", "Dynamic code execution primitive")
            remediation = "Avoid evaluating dynamically constructed code; use explicit parsers or dispatch tables."
        elif name in {"yaml.load", "yaml.unsafe_load"}:
            has_safe_loader = any(k.arg == "Loader" and isinstance(k.value, ast.Attribute) and k.value.attr == "SafeLoader" for k in node.keywords)
            if not has_safe_loader:
                rule = ("PY010", "high", "YAML deserialization without SafeLoader")
                remediation = "Use yaml.safe_load or yaml.SafeLoader for untrusted YAML."
        elif name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"}:
            if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                rule = ("PY011", "high", "AST-confirmed subprocess shell=True")
                remediation = "Pass an argument list with shell=False and validate every argument."
        if rule:
            rule_id, severity, title = rule
            line_no = getattr(node, "lineno", 1)
            findings.append({
                "id": f"{rule_id}-{hashlib.sha256(f'{path}:{line_no}:{title}'.encode()).hexdigest()[:8]}",
                "rule_id": rule_id, "severity": severity, "title": title, "path": path,
                "line": line_no, "confidence": "syntax-confirmed-indicator", "remediation": remediation,
                "disclaimer": "Static syntax indicator; reachability, data flow and runtime impact require review.",
            })
    return findings


def audit_files(files: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Audit caller-supplied text files in memory; no filesystem/network access."""
    records = list(files)
    if len(records) > MAX_FILES:
        raise ValueError(f"At most {MAX_FILES} files can be audited per request")
    total = 0
    findings: list[dict[str, Any]] = []
    scanned = 0
    skipped = []
    for record in records:
        path = str(record.get("path", "unnamed"))[:300].replace("\\", "/")
        # Treat paths as labels only; prevent confusing absolute/traversal paths.
        path = path.lstrip("/")
        if ".." in path.split("/"):
            skipped.append({"path": path, "reason": "unsafe path label"})
            continue
        content = record.get("content", "")
        if not isinstance(content, str):
            skipped.append({"path": path, "reason": "content must be text"})
            continue
        size = len(content.encode("utf-8", errors="replace"))
        if size > MAX_FILE_BYTES:
            skipped.append({"path": path, "reason": "file exceeds size limit"})
            continue
        total += size
        if total > MAX_TOTAL_BYTES:
            raise ValueError("Total audit input exceeds 8 MB limit")
        if path.rsplit(".", 1)[-1] and ("." + path.rsplit(".", 1)[-1].lower()) not in _TEXT_SUFFIXES:
            skipped.append({"path": path, "reason": "unsupported text file type"})
            continue
        scanned += 1
        findings.extend(_scan_one(path, content))
        if path.lower().endswith(".py"):
            findings.extend(_scan_python_ast(path, content))
    counts = {level: sum(1 for f in findings if f["severity"] == level) for level in ("critical", "high", "medium", "low")}
    return {
        "engine": "Faedra Project Audit", "engine_version": "10.0.0",
        "mode": "offline-static-analysis", "files_scanned": scanned,
        "files_skipped": skipped, "finding_count": len(findings),
        "severity_counts": counts, "findings": findings,
        "limitations": [
            "No network requests are made and no code is executed.",
            "This is a heuristic source/configuration review, not a penetration test.",
            "No CVE database lookup is performed; use the offline supply-chain advisory matcher with a trusted feed.",
            "Python AST checks are syntax-aware indicators, not inter-procedural taint analysis or proof of exploitability.",
            "Absence of findings does not prove that a project is secure.",
        ],
    }
