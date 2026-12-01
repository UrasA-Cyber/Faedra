from pathlib import Path

import pytest

from core.batch import (
    build_campaign_clusters,
    classify_target,
    prioritize_modules,
    targets_from_file,
    targets_from_scope,
)
from core.scope import ScopeError, ScopePolicy
from utils.http import RateLimiter
from core.config import load_config
from core.orchestrator import Orchestrator


def test_targets_from_scope_uses_only_concrete_allowlist_entries():
    policy = ScopePolicy({
        "allow": {
            "hosts": ["api.example.com", "store.example.com"],
            "domains": ["example.org", "*.wild.example.net"],
            "ips": ["192.0.2.10"],
        }
    })
    targets = targets_from_scope(policy)
    assert targets == ["api.example.com", "store.example.com", "192.0.2.10", "example.org"]
    assert not any("*" in target for target in targets)


def test_wildcard_only_scope_requires_concrete_targets():
    policy = ScopePolicy({"allow": {"domains": ["*.example.com"]}})
    with pytest.raises(ScopeError, match="no concrete targets"):
        targets_from_scope(policy)


def test_targets_file_is_scope_checked_and_deduplicated(tmp_path: Path):
    policy = ScopePolicy({"allow": {"domains": ["example.com", "*.example.com"]}})
    path = tmp_path / "targets.txt"
    path.write_text("# authorized\napi.example.com\napi.example.com\nwww.example.com\n", encoding="utf-8")
    assert targets_from_file(path, policy) == ["api.example.com", "www.example.com"]
    path.write_text("outside.invalid\n", encoding="utf-8")
    with pytest.raises(ScopeError, match="outside scope"):
        targets_from_file(path, policy)


def test_batch_target_router_prioritizes_without_adding_modules():
    names = ["stealth", "passive_recon", "asset_inventory", "api_security", "param_miner", "auth_session"]
    api = prioritize_modules("wallets.api.example.com", names)
    assert api[:3] == ["api_security", "param_miner", "auth_session"]
    assert set(api) == set(names)
    portal = prioritize_modules("www.example.com", names)
    assert portal[0] == "api_security"  # js_analyzer was not selected in this fixture
    optional = prioritize_modules("www.example.com", names, {"headless_browser": True})
    assert optional[0] == "headless_browser"
    assert classify_target("ps5.np.example.com") == "api"
    assert classify_target("checkout.example.com") == "critical"
    assert classify_target("www.example.com") == "portal"


def test_batch_campaign_clusters_keep_each_target_observation():
    from core.models import Finding, ModuleResult, ScanJob, Severity
    jobs = []
    for target in ("api-a.example.com", "api-b.example.com"):
        finding = Finding(title="Missing security header", description="Review", severity=Severity.INFO,
                          module="api_security", asset=target, raw={"vulnerability_type": "header", "parameter": "csp"})
        result = ModuleResult(module_name="api_security", target=target, findings=[finding])
        job = ScanJob(target=target, results=[result])
        jobs.append(job)
    clusters = build_campaign_clusters(jobs)
    assert len(clusters) == 1
    assert clusters[0]["target_count"] == 2
    assert len(clusters[0]["observations"]) == 2


def test_orchestrators_can_share_one_batch_rate_limiter():
    config = load_config()
    limiter = RateLimiter(0.4, jitter_ratio=0.15)
    first = Orchestrator(config, request_limiter=limiter)
    second = Orchestrator(config, request_limiter=limiter)
    assert first.request_limiter is second.request_limiter
    assert all(module.request_limiter is limiter for module in first.modules.values())


def test_cli_from_scope_dispatches_batch_without_network(monkeypatch, tmp_path: Path):
    import asyncio
    import faedra
    from typer.testing import CliRunner

    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text("name: test\nallow:\n  hosts: [api.example.test, www.example.test]\n", encoding="utf-8")
    captured = {}

    async def fake_batch(targets, **kwargs):
        captured["targets"] = targets
        captured.update(kwargs)

    monkeypatch.setattr(faedra, "_run_batch", fake_batch)
    result = CliRunner().invoke(
        faedra.app,
        ["full", "--from-scope", str(scope_file), "--profile", "deep", "--safe", "--concurrency", "2"],
    )
    assert result.exit_code == 0, result.output
    assert captured["targets"] == ["api.example.test", "www.example.test"]
    assert captured["concurrency"] == 2
    assert captured["safe"] is True


def test_targets_file_rejects_url_paths_and_wildcards(tmp_path: Path):
    policy = ScopePolicy({"allow": {"domains": ["example.com", "*.example.com"]}})
    path = tmp_path / "targets.txt"
    for value, message in (("https://api.example.com/private", "URL origins"), ("*.example.com", "Wildcard")):
        path.write_text(value + "\n", encoding="utf-8")
        with pytest.raises(ScopeError, match=message):
            targets_from_file(path, policy)


def test_cli_targets_file_dispatches_batch_without_network(monkeypatch, tmp_path: Path):
    import faedra
    from typer.testing import CliRunner

    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text("name: test\nallow:\n  domains: [example.test, '*.example.test']\n", encoding="utf-8")
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("api.example.test\nwww.example.test\n", encoding="utf-8")
    captured = {}

    async def fake_batch(targets, **kwargs):
        captured["targets"] = targets
        captured.update(kwargs)

    monkeypatch.setattr(faedra, "_run_batch", fake_batch)
    result = CliRunner().invoke(
        faedra.app,
        ["full", "--targets-file", str(targets_file), "--scope-file", str(scope_file), "--safe", "--concurrency", "3"],
    )
    assert result.exit_code == 0, result.output
    assert captured["targets"] == ["api.example.test", "www.example.test"]
    assert captured["concurrency"] == 3


def test_api_discovery_skips_graphql_post_introspection_by_default():
    import asyncio
    from modules.api_security import APISecurityModule
    from core.models import ModuleResult

    config = load_config()
    config.app.teaching_mode = False   # ← EKLE: introspection sadece teaching_mode açıkken çalışır
    module = APISecurityModule(config)
    module.scope_policy = ScopePolicy.for_target("api.example.test")
    calls = {"introspection": 0}

    class Response:
        def __init__(self, url):
            self.status_code = 200 if url.endswith("/graphql") else 404
            self.headers = {"content-type": "application/json"}
            self.text = '{"errors":[]}'
            self.url = url

    class Client:
        async def get(self, url):
            return Response(url)

    async def should_not_introspect(*args, **kwargs):
        calls["introspection"] += 1

    module._check_graphql_introspection = should_not_introspect
    result = ModuleResult(module_name="api_security", target="api.example.test")
    asyncio.run(module._discover_api(Client(), "api.example.test", result))
    assert calls["introspection"] == 0
    assert result.raw["teaching_mode_skips"][0]["operation"] == "graphql_introspection"
