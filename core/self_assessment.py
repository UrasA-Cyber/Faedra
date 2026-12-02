"""Runtime self-assessment for Faedra's own modules and security controls.

Checks are deliberately bounded and local: no target network traffic is sent.
A registered module is considered healthy only after instantiation and a small
contract probe, not merely because its name appears in a registry.
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
import platform
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Iterable

REQUIRED_FILES = (
    "api_server.py", "core/orchestrator.py", "core/scope.py",
    "core/validation_engine.py", "core/supply_chain.py", "core/report.py",
    "core/cloud_connectors.py", "core/active_directory.py", "core/iast_runtime.py",
    "core/authenticated_dast.py", "core/intel_scheduler.py", "rules/sast/faedra-polyglot.yml",
)
OPTIONAL_TOOLS = ("semgrep", "gitleaks", "trivy", "checkov", "nmap", "nuclei")


def _check_file(root: Path, relative: str) -> dict[str, Any]:
    path = root / relative
    return {"check": f"file:{relative}", "status": "pass" if path.is_file() and path.stat().st_size else "fail",
            "detail": "present" if path.is_file() else "missing"}


def _module_probe(module: Any) -> dict[str, Any]:
    name = getattr(module, "name", module.__class__.__name__)
    issues: list[str] = []
    if not callable(getattr(module, "run", None)):
        issues.append("run() contract missing")
    if not getattr(module, "description", None):
        issues.append("description missing")
    if not hasattr(module, "is_active"):
        issues.append("is_active state missing")
    self_test = getattr(module, "self_test", None)
    test_status = "unverified"
    test_detail = "no isolated self-test available"
    if callable(self_test):
        try:
            result = self_test()
            if isinstance(result, dict):
                test_status = str(result.get("status", "unverified")).lower()
                test_detail = str(
    result.get("message")
    or result.get("detail")
    or result.get("reason")
    or ""
)[:300]
            else:
                test_status = "fail"
                test_detail = "self_test() must return a status mapping"
        except Exception as exc:
            test_status = "fail"
            test_detail = f"{type(exc).__name__}: {exc}"[:300]
    if issues:
        status = "fail"
    elif test_status in {"pass", "passed", "healthy"}:
        status = "pass"
    elif test_status == "fail":
        status = "fail"
    else:
        status = "unverified"
    return {"name": str(name), "status": status, "issues": issues, "self_test": test_detail,
            "probe": "isolated self-test when implemented; external target execution intentionally not performed"}


def run_self_assessment(*, root: str | Path = ".", modules: Iterable[Any] = (),
                        dependency_names: Iterable[str] = ("fastapi", "pydantic", "httpx", "yaml"),
                        orchestrator_health: dict[str, Any] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    base = Path(root).resolve()
    checks = [_check_file(base, item) for item in REQUIRED_FILES]
    deps = []
    for name in dependency_names:
        available = importlib.util.find_spec(name) is not None
        deps.append({"name": name, "status": "pass" if available else "fail"})
    module_results = [_module_probe(item) for item in modules]
    checks.append({"check": "module_registry", "status": "pass" if module_results else "fail",
                   "detail": f"{len(module_results)} modules supplied for assessment" if module_results
                             else "No module instances supplied; functional module health cannot be assessed"})
    tools = [{"name": name, "path": shutil.which(name), "status": "available" if shutil.which(name) else "optional_missing"}
             for name in OPTIONAL_TOOLS]
    # Integration entry points receive import/contract probes; credentials and live tenants are not touched.
    integration_contracts = {
        "cloud_inventory": ("core.cloud_connectors", "inventory_aws"),
        "active_directory": ("core.active_directory", "inventory_active_directory"),
        "python_iast": ("core.iast_runtime", "observe_sink"),
        "authenticated_dast": ("core.authenticated_dast", "authenticated_browser_assessment"),
        "intel_scheduler": ("core.intel_scheduler", "ThreatIntelScheduler"),
    }
    integration_results = []
    for label, (module_name, symbol) in integration_contracts.items():
        try:
            module = importlib.import_module(module_name)
            present = callable(getattr(module, symbol, None))
            integration_results.append({"check": f"integration:{label}",
                                        "status": "pass" if present else "fail",
                                        "detail": "entry point importable; external configuration not tested"})
        except Exception as exc:
            integration_results.append({"check": f"integration:{label}", "status": "fail",
                                        "detail": type(exc).__name__})
    checks.extend(integration_results)
    # Config parsing and security-critical policy primitives receive smoke probes.
    try:
        from core.scope import ScopePolicy
        policy = ScopePolicy.for_target("https://example.invalid")
        policy.assert_target("https://example.invalid")
        checks.append({"check": "scope_policy_smoke", "status": "pass", "detail": "single-target allowlist accepted"})
    except Exception as exc:
        checks.append({"check": "scope_policy_smoke", "status": "fail", "detail": type(exc).__name__})
    try:
        from core.validation_engine import STATUSES
        checks.append({"check": "finding_status_registry", "status": "pass" if "confirmed" in STATUSES else "fail",
                       "detail": f"{len(STATUSES)} lifecycle states"})
    except Exception as exc:
        checks.append({"check": "finding_status_registry", "status": "fail", "detail": type(exc).__name__})
    failed = sum(x["status"] == "fail" for x in checks)
    failed += sum(x["status"] == "fail" for x in deps)
    failed += sum(x["status"] == "fail" for x in module_results)
    unverified_modules = sum(x["status"] == "unverified" for x in module_results)
    verified_modules = sum(x["status"] == "pass" for x in module_results)
    # A missing module registry is not 100% coverage. It is an unmeasured state.
    module_coverage = (round(100 * verified_modules / len(module_results), 2)
                       if module_results else None)
    load_failures = 0
    if orchestrator_health is not None:
        try:
            load_failures = max(0, int(orchestrator_health.get("load_failures", 0) or 0))
        except (TypeError, ValueError):
            load_failures = 1
        failed += load_failures
    total = len(checks) + len(deps) + len(module_results) + load_failures
    score = max(0.0, round(100 * (total - failed - unverified_modules) / total, 2)) if total else 0.0
    return {
        "engine": "Faedra Self-Assessment", "schema_version": "1.0",
        "status": "healthy" if failed == 0 and unverified_modules == 0 else "degraded",
        "score_percent": score,
        "module_test_coverage_percent": module_coverage,
        "module_test_coverage_status": "measured" if module_results else "not_measured",
        "unverified_module_count": unverified_modules,
        "module_load_failure_count": load_failures,
        "orchestrator_module_health": orchestrator_health,
        "checks": checks, "dependencies": deps, "modules": module_results,
        "optional_tools": tools,
        "runtime": {"python": platform.python_version(), "platform": platform.platform(),
                    "executable": os.path.basename(sys.executable)},
        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        "limitations": ["This is a local health and contract assessment, not a penetration test.",
                        "Optional tool availability does not prove tool correctness.",
                        "Module run() methods are not invoked against external targets.",
                        "A module without an isolated self_test() remains unverified.",
                        "An empty module registry has null coverage, never 100 percent."],
    }


def write_self_assessment(path: str | Path, **kwargs: Any) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(run_self_assessment(**kwargs), indent=2, ensure_ascii=False), encoding="utf-8")
    return destination
