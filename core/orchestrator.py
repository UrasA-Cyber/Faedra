# Uras AKAS | urasakas.com
"""
Faedra Pro - Main Orchestrator
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations
import asyncio
import logging
from typing import Dict, List, Optional

from core.config import FaedraConfig, get_profile_modules, load_config
from core.models import ScanJob, ModuleResult, utc_now
from core.risk_engine import assess_finding_risk
from core.finding_correlation import correlate_findings
from core.evidence_quality import summarize_evidence_quality
from core.false_positive import summarize_false_positive_risk
from core.plugin_base import BaseModule
from core.scope import ScopePolicy, ScopeError
from core.command_tracker import CommandTracker
from core.policy_parser import parse_policy, filter_modules, policy_summary


class Orchestrator:
    """
    Coordinates module execution, asset inventory, and result aggregation.
    """

    def __init__(self, config: Optional[FaedraConfig] = None, request_limiter=None,
                 command_tracker: Optional[CommandTracker] = None):
        self.config = config or load_config()
        self.logger = logging.getLogger("faedra.orchestrator")
        self.modules: Dict[str, BaseModule] = {}
        self.module_load_errors: Dict[str, str] = {}
        self.module_health: Dict[str, dict] = {}
        self.scope = None  # set during run_job / run_module
        self.command_tracker = command_tracker or CommandTracker()
        if request_limiter is None:
            from utils.http import RateLimiter, request_interval
            request_limiter = RateLimiter(request_interval(self.config), jitter_ratio=0.15)
        self.request_limiter = request_limiter
        self._register_builtin_modules()
        # Program policy parser integration
        from core.policy_parser import parse_policy
        policy_text = getattr(self.scope, "policy_text", "") if self.scope else ""
        self.program_policy = parse_policy(
            policy_text,
            username=__import__("os").environ.get("HACKERONE_USERNAME", ""),
        )
        if self.program_policy.banned_activities:
            self.logger.info("%s", policy_summary(self.program_policy))

    def _register_builtin_modules(self):
        """Load built-ins independently so one broken optional module cannot hide others."""
        candidates = {
            "modules.passive_recon": "PassiveReconModule",
            "modules.asset_inventory": "AssetInventoryModule",
            "modules.bug_bounty": "BugBountyModule",
            "modules.osint_footprint": "OSINTFootprintModule",
            "modules.pentest": "PentestModule",
            "modules.ai_analysis": "AIAnalysisModule",
            "modules.notification": "NotificationModule",
            "modules.compliance": "ComplianceModule",
            "modules.cloud_secrets": "CloudSecretsModule",
            "modules.api_security": "APISecurityModule",
            "modules.auth_session": "AuthSessionModule",
            "modules.stealth": "StealthModule",
            "modules.container_config": "ContainerConfigModule",
            "modules.js_analyzer": "JSAnalyzerModule",
            "modules.param_miner": "ParamMinerModule",
            "modules.headless_browser": "HeadlessBrowserModule",
            "modules.takeover_checker": "TakeoverCheckerModule",
            "modules.oast_listener": "OASTListenerModule",
            "modules.race_condition": "RaceConditionModule",
            "modules.diff_engine": "DiffEngineModule",
        }
        for module_path, class_name in candidates.items():
            key = f"{module_path}.{class_name}"
            try:
                module = __import__(module_path, fromlist=[class_name])
                cls = getattr(module, class_name)
                instance = cls(self.config)
                instance.command_tracker = self.command_tracker
                instance.scope = self.scope
                instance.request_limiter = self.request_limiter
                self.modules[instance.name] = instance
                self.module_health[instance.name] = {"status": "loaded", "class": key}
            except Exception as exc:
                reason = f"{type(exc).__name__}: {exc}"[:500]
                self.module_load_errors[key] = reason
                self.module_health[key] = {"status": "load_failed", "error": reason}
                self.logger.exception("module_load_failed module=%s reason=%s", key, reason)

    def get_module_health(self) -> dict:
        return {
            "registered": len(self.modules),
            "load_failures": len(self.module_load_errors),
            "modules": {name: dict(state) for name, state in self.module_health.items()},
            "status": "loaded_unverified" if not self.module_load_errors else "degraded",
            "verification": "module constructors and registry only; isolated self-tests are reported separately",
        }

    def list_modules(self) -> List[str]:
        return sorted(self.modules.keys())

    def get_module(self, name: str) -> Optional[BaseModule]:
        return self.modules.get(name)

    async def run_job(
        self,
        target: str,
        profile: str = "quick",
        module_names: Optional[List[str]] = None,
        operator: Optional[str] = None,
        scope_file: Optional[str] = None,
        scope_policy: Optional[ScopePolicy] = None,
    ) -> ScanJob:
        """
        Execute a full scan job using the selected profile or explicit module list.
        """
        if module_names is None:
            module_names = get_profile_modules(self.config, profile)
            if not module_names:
                # fallback to enabled modules in config
                module_names = [k for k, v in self.config.modules.items() if v]

        if scope_policy is not None and scope_file is not None:
            raise ScopeError("Pass either scope_policy or scope_file, not both")
        scope = scope_policy or (ScopePolicy.from_file(scope_file) if scope_file else ScopePolicy.for_target(target))
        self.scope = scope
        scope.assert_target(target)
        # Program-specific policy is enforced centrally, including explicit module overrides.
        program_policy = getattr(scope, "policy", {}) or {}
        allowed_modules = program_policy.get("allowed_modules") or []
        if allowed_modules:
            blocked = sorted(set(module_names) - set(allowed_modules))
            if blocked:
                raise ScopeError(
                    f"Program policy for '{scope.name}' permits only these modules: "
                    f"{', '.join(allowed_modules)}; blocked: {', '.join(blocked)}"
                )
        if program_policy.get("safe_mode_only") and not self.config.app.safe_mode:
            raise ScopeError(f"Program policy for '{scope.name}' requires safe mode; --no-safe is blocked")
        for header_name in program_policy.get("required_headers", []):
            header_value = next((v for k, v in self.config.scan.extra_headers.items()
                                 if k.lower() == header_name.lower()), "")
            if not header_value.strip():
                raise ScopeError(f"Program policy requires HTTP header '{header_name}'. Configure FAEDRA_H1_USERNAME first.")
            if header_name.lower() == "x-bug-bounty" and not header_value.startswith("hackerone-"):
                raise ScopeError("X-Bug-Bounty must use the required format: hackerone-{username}")
        operator = operator or self.config.app.operator
        for module in self.modules.values():
            module.scope_policy = scope

        job = ScanJob(
            target=target,
            profile=profile,
            modules=module_names,
            operator=operator,
            scope_summary=scope.summary(),
            status="running",
            started_at=utc_now(),
        )

        for module in self.modules.values():
            module.job_id = job.id
        skipped: List[str] = []

        print(f"\n{'='*70}")
        print(f"  FAEDRA PRO  |  {self.config.app.version}")
        print(f"  Author     : {self.config.app.author}")
        print(f"  Target     : {target}")
        print(f"  Profile    : {profile}")
        print(f"  Modules    : {', '.join(module_names)}")
        print(f"  Teaching Mode  : {self.config.app.teaching_mode}")
        print(f"  Scope      : {scope.name} ({scope.source})")
        print(f"{'='*70}\n")

        context: dict = {
            "assets": [],
            "findings": [],
            "job_id": job.id,
            "scope": scope,
            "scope_summary": scope.summary(),
        }

        for name in module_names:
            mod = self.modules.get(name)
            if not mod:
                print(f"[!] Module not found: {name}")
                skipped.append(name)
                continue

            # Program policy: skip banned modules
            if self.program_policy.banned_modules and mod.name in self.program_policy.banned_modules:
                self.logger.info("policy_skip module=%s", mod.name)
                continue

            if mod.is_active and self.config.app.teaching_mode:
                # Teaching mode: show intent, then execute normally (scope guard still applies).
                print(f"    [teaching] {mod.name} — {mod.description}")

            print(f"\n>>> Running module: {mod.name} — {mod.description}")
            try:
                # Only pass in-scope discovered assets to subsequent modules.
                context["assets"] = [a for a in context["assets"] if scope.allows(a.value)]
                result = await asyncio.wait_for(
                    mod.run(target, context=context),
                    timeout=self.config.scan.module_timeout,
                )
                # Defense in depth: discard out-of-scope output before aggregation/reporting.
                result.assets = [a for a in result.assets if scope.allows(a.value)]
                result.findings = [f for f in result.findings if scope.allows(f.asset)]
                result.raw.setdefault("scope", scope.summary())
                result.finish()
                job.results.append(result)

                # Merge discovered assets into context for downstream modules
                context["assets"].extend(result.assets)
                context["findings"].extend(result.findings)
                js_data = result.raw.get("js_analysis", {}) if isinstance(result.raw, dict) else {}
                if js_data:
                    context.setdefault("js_routes", []).extend(js_data.get("routes", []))
                    context.setdefault("urls", []).extend(js_data.get("urls", []))
                    context.setdefault("endpoints", []).extend(js_data.get("routes", []))

                print(f"[✓] {mod.name} finished — "
                      f"{len(result.assets)} assets, {len(result.findings)} findings "
                      f"({result.duration_seconds:.1f}s)")
            except asyncio.TimeoutError:
                msg = f"Module exceeded the {self.config.scan.module_timeout}s time budget and was stopped"
                print(f"[✗] Module {name}: {msg}")
                err_result = ModuleResult(module_name=name, target=target, success=False, errors=[msg])
                err_result.finish()
                job.results.append(err_result)
            except Exception as e:
                print(f"[✗] Module {name} failed: {e}")
                err_result = ModuleResult(
                    module_name=name,
                    target=target,
                    success=False,
                    errors=[str(e)],
                )
                err_result.finish()
                job.results.append(err_result)

        failed_modules = sum(1 for result in job.results if not result.success)
        if not job.results:
            job.status = "failed"
        elif failed_modules or skipped:
            job.status = "partial"
        else:
            job.status = "completed"
        job.finished_at = utc_now()
        job.summary = self._build_summary(job)
        job.summary["skipped_modules"] = skipped
        job.summary["failed_modules"] = failed_modules
        job.summary["module_health"] = self.get_module_health()
        job.summary["module_load_failures"] = dict(self.module_load_errors)

        return job

    def run_module(self, module, target: str):
        """
        Scope-guard wrapper: runs a module only if the target is in scope.
        Safe mode is removed; the only rule is: is the target in scope?
        """
        if self.scope is None:
            raise RuntimeError("Orchestrator.scope is not set. Call run_job first or set scope manually.")
        if not self.scope.is_in_scope(target):
            print(f"[SCOPE-GUARD] {target} kapsam DIŞINDA — atlandı")
            return None
        # Kapsam içindeyse kısıtlama yok — modül tam gücüyle çalışır
        return module.execute(target)

    async def _execute_with_teaching(self, module, target):
        if self.config.teaching_mode:
            explain = getattr(module, "explain", None)
            if explain:
                print(explain())
            print(f"  → Hedef: {target}")
            if not self.scope.is_in_scope(target):
                print("  ✗ Kapsam dışı, atlandı.")
                return
            print("  ✓ Kapsam içi, çalıştırılıyor...\n")
        await module.run(target)

    def _build_summary(self, job: ScanJob) -> dict:
        total_assets = sum(len(r.assets) for r in job.results)
        total_findings = sum(len(r.findings) for r in job.results)
        by_severity = {}
        risk_assessments = []
        risk_bands: dict[str, int] = {}
        risk_score_total = 0.0
        all_findings = [finding for result in job.results for finding in result.findings]
        for finding in all_findings:
            by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1

        correlated = correlate_findings(all_findings)
        for group in correlated:
            assessment = assess_finding_risk(group["representative"])
            assessment["correlation_id"] = group["correlation_id"]
            assessment["source_finding_ids"] = group["source_finding_ids"]
            assessment["source_modules"] = group["source_modules"]
            assessment["observed_statuses"] = group["observed_statuses"]
            assessment["status_conflict"] = group["status_conflict"]
            risk_assessments.append(assessment)
            risk_bands[assessment["band"]] = risk_bands.get(assessment["band"], 0) + 1
            risk_score_total += assessment["score"]

        return {
            "total_assets": total_assets,
            "total_findings": total_findings,
            "correlated_findings": len(correlated),
            "duplicate_observations_suppressed": total_findings - len(correlated),
            "findings_by_severity": by_severity,
            "correlation_engine_version": "1.0",
            "risk_model_version": "1.1",
            "evidence_quality": summarize_evidence_quality([group["representative"] for group in correlated]),
            "false_positive_triage": summarize_false_positive_risk([group["representative"] for group in correlated]),
            "finding_status_counts": {
                status: sum(group["representative"].status.value == status for group in correlated)
                for status in sorted({group["representative"].status.value for group in correlated})
            },
            "risk_assessments": risk_assessments,
            "findings_by_risk_band": risk_bands,
            "average_risk_score": round(risk_score_total / len(risk_assessments), 2) if risk_assessments else 0.0,
            "modules_run": len(job.results),
            "successful_modules": sum(1 for r in job.results if r.success),
            "scope": getattr(job, "scope_summary", None),
        }
