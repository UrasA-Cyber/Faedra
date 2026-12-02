import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.cloud_connectors import inventory_azure, inventory_gcp
from core.active_directory import inventory_active_directory
from core.iast_runtime import (begin_request_context, end_request_context, observe_sink,
                              sanitize_for_sink, taint_source)
from core.intel_scheduler import ThreatIntelScheduler


def test_cloud_connectors_fail_closed_without_project_or_subscription(monkeypatch):
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    assert inventory_azure()["status"] == "not_configured"
    assert inventory_gcp()["status"] == "not_configured"


def test_azure_inventory_is_read_only_and_bounded():
    class Resources:
        def list(self):
            return [SimpleNamespace(id=f"/r/{i}", name=f"r{i}", type="test", location="west") for i in range(5)]
    fake = SimpleNamespace(resources=Resources())
    result = inventory_azure(client=fake, subscription_id="sub", max_resources=3)
    assert result["status"] == "connected"
    assert result["read_only"] is True
    assert len(result["resources"]) == 3
    assert result["truncated"] is True


def test_gcp_inventory_is_read_only():
    class Client:
        def search_all_resources(self, request):
            assert request["scope"] == "projects/demo"
            return [SimpleNamespace(name="resource-1", asset_type="compute", location="us")]
    result = inventory_gcp(project_id="demo", client=Client())
    assert result["status"] == "connected"
    assert result["read_only"] is True
    assert result["resources"][0]["name"] == "resource-1"


def test_ad_connector_requires_ldaps_and_missing_config_is_safe(monkeypatch):
    for key in ("FAEDRA_AD_LDAPS_URI", "FAEDRA_AD_BIND_USER",
                "FAEDRA_AD_BIND_PASSWORD", "FAEDRA_AD_SEARCH_BASE"):
        monkeypatch.delenv(key, raising=False)
    assert inventory_active_directory()["status"] == "not_configured"
    with pytest.raises(ValueError, match="LDAPS"):
        inventory_active_directory(server_uri="ldap://dc.example.test", bind_user="u",
                                   bind_password="p", search_base="dc=example,dc=test")


def test_ad_inventory_does_not_return_credentials():
    class Entry:
        sAMAccountName = SimpleNamespace(value="alice")
        displayName = SimpleNamespace(value="Alice")
        userAccountControl = SimpleNamespace(value=512)
        memberOf = SimpleNamespace(value=["CN=Users,DC=example,DC=test"])
        whenCreated = SimpleNamespace(value="20260101000000Z")
        lastLogonTimestamp = SimpleNamespace(value=None)
    class Conn:
        entries = [Entry()]
        result = {"result": 0}
        def search(self, *args, **kwargs): return True
        def unbind(self): pass
    result = inventory_active_directory(server_uri="ldaps://dc.example.test", bind_user="u",
        bind_password="secret", search_base="dc=example,dc=test",
        connection_factory=lambda *args: Conn())
    assert result["status"] == "connected"
    assert result["entries"][0]["enabled"] is True
    assert "secret" not in json.dumps(result)


def test_iast_taint_source_to_sink_records_metadata_not_value():
    tokens = begin_request_context(method="GET", path="/search", source_names=["query"])
    value = taint_source("private-user-input", "query.parameter")
    value = "SELECT * FROM users WHERE name = '" + value
    event = observe_sink(value, "sql", location="app.py:42")
    assert event["requires_review"] is True
    assert "private-user-input" not in json.dumps(event)
    end_request_context(tokens)


def test_iast_sanitizers_are_context_specific():
    assert sanitize_for_sink("<script>", "html_escape") == "&lt;script&gt;"
    with pytest.raises(ValueError):
        sanitize_for_sink("x", "parameterized_sql")
    with pytest.raises(ValueError):
        sanitize_for_sink("../etc/passwd", "path_allowlist", allowed_root="/tmp/faedra")


def test_intel_scheduler_persists_refresh_summary(tmp_path):
    class Intel:
        async def cisa_kev(self, offline=False):
            return {"source": "CISA KEV", "status": "live",
                    "catalog": {"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}}
        async def epss(self, cves, offline=False):
            return {"source": "FIRST EPSS", "status": "live", "data": []}
        async def nvd_cve(self, cve, offline=False):
            return {"source": "NVD", "status": "live", "data": {"vulnerabilities": []}}
    scheduler = ThreatIntelScheduler(state_file=tmp_path/"state.json", intel=Intel())
    result = asyncio.run(scheduler.refresh_once(cve_ids=["CVE-2026-0001"]))
    assert (tmp_path/"state.json").is_file()
    assert result["results"][0]["record_count"] == 1


def test_polyglot_sast_rules_cover_requested_languages():
    import yaml
    rules = yaml.safe_load((Path(__file__).parents[1] / "rules/sast/faedra-polyglot.yml").read_text())
    languages = {language for rule in rules["rules"] for language in rule["languages"]}
    assert {"python", "javascript", "typescript", "java", "csharp", "go", "php", "rust"}.issubset(languages)


def test_authenticated_dast_rejects_missing_storage_state_and_cross_origin(tmp_path):
    from core.authenticated_dast import authenticated_browser_assessment
    from core.scope import ScopePolicy
    state = tmp_path / "state.json"
    state.write_text('{"cookies": [], "origins": []}')
    scope = ScopePolicy.for_target("https://app.example.test")
    with pytest.raises(ValueError, match="one exact origin"):
        asyncio.run(authenticated_browser_assessment(
            ["https://app.example.test/", "https://other.example.test/"],
            scope, storage_state_path=state))
    with pytest.raises(ValueError, match="required"):
        asyncio.run(authenticated_browser_assessment(
            ["https://app.example.test/"], scope, storage_state_path=tmp_path/"missing.json"))


def test_aws_inventory_calls_only_read_operations():
    class Paginator:
        def paginate(self):
            return [{"Reservations": [{"Instances": [{"InstanceId": "i-1",
                "State": {"Name": "running"}, "SecurityGroups": [], "Tags": []}]}]}]
    class EC2:
        def get_paginator(self, name):
            assert name == "describe_instances"
            return Paginator()
    class IAM:
        def get_account_authorization_details(self):
            return {"UserDetailList": [], "RoleDetailList": [], "GroupDetailList": []}
    class STS:
        def get_caller_identity(self):
            return {"Account": "123", "Arn": "arn:aws:iam::123:user/read-only", "UserId": "u"}
    class Session:
        def client(self, name):
            return {"sts": STS(), "ec2": EC2(), "iam": IAM()}[name]
    from core.cloud_connectors import inventory_aws
    result = inventory_aws(session=Session())
    assert result["status"] == "connected"
    assert result["read_only"] is True
    assert result["instances"][0]["id"] == "i-1"
    assert "iam:GetAccountAuthorizationDetails" in result["api_calls"]


def test_iast_middleware_exports_only_explicit_events():
    import asyncio
    from core.iast_runtime import IASTASGIMiddleware
    exported = []
    async def app(scope, receive, send):
        marked = taint_source("secret-input", "query")
        observe_sink(marked, "html", location="demo.py:1")
    middleware = IASTASGIMiddleware(app, on_event=exported.append)
    async def run():
        await middleware({"type": "http", "method": "GET", "path": "/"},
                         lambda: None, lambda message: None)
    asyncio.run(run())
    assert exported and exported[0]["requires_review"] is True
    assert "secret-input" not in json.dumps(exported)


def test_scheduler_environment_is_opt_in(monkeypatch):
    from core.intel_scheduler import scheduler_config_from_env
    monkeypatch.delenv("FAEDRA_INTEL_SCHEDULER_ENABLED", raising=False)
    assert scheduler_config_from_env()["enabled"] is False
    monkeypatch.setenv("FAEDRA_INTEL_SCHEDULER_ENABLED", "1")
    monkeypatch.setenv("FAEDRA_INTEL_REFRESH_SECONDS", "1")
    cfg = scheduler_config_from_env()
    assert cfg["enabled"] is True
    assert cfg["interval_seconds"] == 300


def test_new_api_integration_status_endpoints(monkeypatch):
    from fastapi.testclient import TestClient
    from api_server import app
    monkeypatch.delenv("FAEDRA_INTEL_SCHEDULER_ENABLED", raising=False)
    with TestClient(app) as client:
        cloud = client.get("/api/integrations/cloud/status")
        iast = client.get("/api/iast/status")
        scheduler = client.get("/api/intel/scheduler/status")
    assert cloud.status_code == 200
    assert {x["provider"] for x in cloud.json()["connectors"]} == {"aws", "azure", "gcp"}
    assert iast.status_code == 200 and iast.json()["automatic_coverage"] is False
    assert scheduler.status_code == 200 and scheduler.json()["enabled"] is False


def test_self_assessment_without_module_registry_is_not_healthy(tmp_path):
    from core.self_assessment import run_self_assessment
    result = run_self_assessment(root=Path(__file__).parents[1], modules=[])
    assert result["status"] == "degraded"
    assert result["score_percent"] < 100
    assert any(item["check"] == "module_registry" and item["status"] == "fail"
               for item in result["checks"])


def test_iast_taint_survives_common_string_transformations():
    marked = taint_source("/users?name=alice", "query")
    template = taint_source("value={}", "template")
    values = [marked[1:], marked.upper(), marked.strip(), marked.replace("alice", "bob"),
              template.format(marked)]
    assert all(getattr(value, "faedra_sources", ()) for value in values)
    assert all(observe_sink(value, "html")["requires_review"] for value in values)
    # Python f-string assembly returns a plain str; this boundary must be instrumented explicitly.
    assert not getattr(f"value={marked}", "faedra_sources", ())


def test_ad_posture_analyzer_flags_high_value_configuration_observations():
    from core.active_directory import analyze_active_directory_snapshot
    report = analyze_active_directory_snapshot([{
        "sam_account_name": "svc_backup", "enabled": True,
        "user_account_control": 0x80000 | 0x10000,
        "admin_count": 1,
        "service_principal_names": ["HTTP/backup.example.test"],
        "member_of": ["CN=Domain Admins,CN=Users,DC=example,DC=test"],
    }])
    ids = {item["id"] for item in report["findings"]}
    assert {"AD-UNCONSTRAINED-DELEGATION", "AD-PASSWORD-NEVER-EXPIRES",
            "AD-PROTECTED-ACCOUNT-MARKER", "AD-SERVICE-PRINCIPAL-NAME",
            "AD-PRIVILEGED-GROUP-MEMBERSHIP"}.issubset(ids)


def test_ad_connector_clamps_entry_limit_and_returns_analysis():
    class Entry:
        sAMAccountName = SimpleNamespace(value="svc")
        displayName = SimpleNamespace(value="Service")
        userAccountControl = SimpleNamespace(value=0x10000)
        memberOf = SimpleNamespace(value=[])
        whenCreated = SimpleNamespace(value="")
        lastLogonTimestamp = SimpleNamespace(value=None)
        adminCount = SimpleNamespace(value=0)
        servicePrincipalName = SimpleNamespace(value=["HTTP/svc.example.test"])
    class Conn:
        entries = [Entry(), Entry(), Entry()]
        result = {"result": 0}
        def search(self, base, query, attributes, size_limit):
            assert size_limit == 1
            return True
        def unbind(self): pass
    report = inventory_active_directory(server_uri="ldaps://dc.example.test", bind_user="u",
        bind_password="secret", search_base="dc=example,dc=test", max_entries=0,
        connection_factory=lambda *args: Conn())
    assert report["count"] == 1
    assert report["truncated"] is True
    assert report["analysis"]["finding_count"] == 2


def test_self_assessment_never_claims_100_percent_when_registry_is_empty():
    from core.self_assessment import run_self_assessment
    report = run_self_assessment(root=Path(__file__).parents[1], modules=[])
    assert report["module_test_coverage_percent"] is None
    assert report["module_test_coverage_status"] == "not_measured"
    assert report["status"] == "degraded"


def test_intel_scheduler_refreshes_all_configured_provider_inputs(tmp_path):
    class Intel:
        def __init__(self): self.calls = []
        async def cisa_kev(self, offline=False):
            self.calls.append("kev")
            return {"source": "CISA KEV", "status": "live", "catalog": {"vulnerabilities": []}}
        async def epss(self, cves, offline=False):
            self.calls.append("epss")
            return {"source": "FIRST EPSS", "status": "live", "data": []}
        async def nvd_cve(self, cve, offline=False):
            self.calls.append("nvd:" + cve)
            return {"source": "NVD", "status": "live", "data": {"vulnerabilities": []}}
        async def osv_batch(self, components, offline=False):
            self.calls.append("osv")
            return {"source": "OSV", "status": "live", "results": []}
        async def github_advisory(self, advisory, offline=False):
            self.calls.append("github:" + advisory)
            return {"source": "GitHub Advisory Database", "status": "live", "data": {"advisories": []}}
    intel = Intel()
    scheduler = ThreatIntelScheduler(state_file=tmp_path / "state.json", intel=intel)
    result = asyncio.run(scheduler.refresh_once(
        cve_ids=["CVE-2026-1234", "invalid"],
        components=[{"name": "requests", "version": "2.31.0", "ecosystem": "pypi"}, "invalid"],
        advisory_ids=["GHSA-2345-2345-2345", "not-an-id"],
    ))
    assert intel.calls == ["kev", "epss", "nvd:CVE-2026-1234", "osv", "github:GHSA-2345-2345-2345"]
    assert len(result["results"]) == 5


def test_github_advisory_cve_search_accepts_json_array_and_validates_id(tmp_path):
    from core.live_intel import LiveVulnerabilityIntelligence
    intel = LiveVulnerabilityIntelligence(cache_dir=tmp_path)
    async def fake_get(url, **kwargs):
        return [{"ghsa_id": "GHSA-2345-2345-2345", "cve_id": "CVE-2026-1234"}]
    intel._get_json = fake_get
    result = asyncio.run(intel.github_advisory("CVE-2026-1234"))
    assert result["status"] == "live"
    assert len(result["data"]["advisories"]) == 1
    with pytest.raises(ValueError, match="valid GHSA or CVE"):
        asyncio.run(intel.github_advisory("GHSA-evil/path"))
