# Uras AKAS | urasakas.com
"""Batch target loading, safe scope expansion, routing and campaign summaries."""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

from core.scope import ScopeError, ScopePolicy, _host_port


def _clean_target(value: str) -> str:
    target = value.strip()
    if not target or target.startswith("#"):
        return ""
    if "*" in target:
        raise ScopeError(f"Wildcard targets cannot be scanned directly: {target}")
    _host_port(target)  # strict syntax validation
    if "://" in target:
        parsed = urlsplit(target)
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ScopeError(f"Batch targets must be hostnames, IPs, or URL origins without paths: {target}")
    return target


def targets_from_scope(policy: ScopePolicy) -> list[str]:
    """Return only concrete allowlist entries; never expand wildcard domains."""
    values: list[str] = []
    values.extend(policy.hosts)
    values.extend(policy.ips)
    values.extend(policy.urls)
    values.extend(item for item in policy.domains if not item.startswith("*."))
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        target = _clean_target(value)
        if target and policy.allows(target) and target not in seen:
            seen.add(target)
            unique.append(target)
    if not unique:
        raise ScopeError(
            "Scope file contains no concrete targets. Add allow.hosts/ips, exact allow.domains, "
            "or allow.urls; wildcard entries are not expanded automatically."
        )
    return unique


def targets_from_file(path: str | Path, policy: ScopePolicy) -> list[str]:
    file_path = Path(path)
    if not file_path.is_file():
        raise ScopeError(f"Targets file not found: {file_path}")
    targets: list[str] = []
    seen: set[str] = set()
    for line_no, raw in enumerate(file_path.read_text(encoding="utf-8").splitlines(), 1):
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        try:
            target = _clean_target(value)
            policy.assert_target(target)
        except ScopeError as exc:
            raise ScopeError(f"{file_path}:{line_no}: {exc}") from exc
        if target not in seen:
            seen.add(target)
            targets.append(target)
    if not targets:
        raise ScopeError(f"Targets file is empty: {file_path}")
    return targets


def classify_target(target: str) -> str:
    host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].casefold()
    labels = set(host.split("."))
    if labels & {"api", "graphql", "gateway", "service", "np"}:
        return "api"
    if labels & {"checkout", "transact", "wallet", "payment", "billing", "account", "auth", "identity", "session", "login"}:
        return "critical"
    if labels & {"www", "store", "web", "portal", "app", "static"}:
        return "portal"
    return "general"


_ROUTING = {
    "api": ["api_security", "param_miner", "auth_session", "js_analyzer", "diff_engine"],
    "critical": ["auth_session", "api_security", "param_miner", "diff_engine", "race_condition"],
    "portal": ["js_analyzer", "headless_browser", "api_security", "param_miner", "diff_engine"],
    "general": ["passive_recon", "asset_inventory", "diff_engine"],
}


def prioritize_modules(target: str, module_names: Iterable[str], enabled_modules: dict | None = None) -> list[str]:
    """Prioritize modules already selected by profile; never silently enable modules."""
    names = list(dict.fromkeys(module_names))
    preferred = _ROUTING[classify_target(target)]
    if enabled_modules is not None:
        preferred = [name for name in preferred if enabled_modules.get(name, False)]
        # Optional modules may join a batch only when explicitly enabled in config.
        names.extend(name for name in preferred if name not in names)
    rank = {name: index for index, name in enumerate(preferred)}
    return sorted(names, key=lambda name: (rank.get(name, len(rank)), names.index(name)))


def build_campaign_clusters(jobs) -> list[dict]:
    """Group cross-target observations without collapsing per-host findings."""
    groups: dict[tuple[str, str, str, str], list[dict]] = defaultdict(list)
    for job in jobs:
        for result in job.results:
            for finding in result.findings:
                raw = finding.raw if isinstance(finding.raw, dict) else {}
                key = (
                    str(finding.title).strip().casefold(),
                    str(finding.module).strip().casefold(),
                    str(raw.get("vulnerability_type") or raw.get("type") or "").strip().casefold(),
                    str(raw.get("parameter") or raw.get("param") or "").strip().casefold(),
                )
                groups[key].append({
                    "target": job.target,
                    "finding_id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity),
                    "status": finding.status.value if hasattr(finding.status, "value") else str(finding.status),
                    "asset": finding.asset,
                })
    clusters = []
    for key, observations in groups.items():
        if len({item["target"] for item in observations}) < 2:
            continue
        clusters.append({
            "cluster_key": " | ".join(key),
            "target_count": len({item["target"] for item in observations}),
            "observation_count": len(observations),
            "observations": observations,
            "note": "Campaign-level similarity only; findings remain separate and require individual validation.",
        })
    return sorted(clusters, key=lambda item: (-item["target_count"], item["cluster_key"]))
