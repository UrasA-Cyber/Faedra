import asyncio
from pathlib import Path

from core.diff_engine import diff_snapshots, SnapshotStore
from modules.diff_engine import SnapshotStore as ModuleSnapshotStore
from core.false_positive import assess_soft404, calibrate_header_finding, cookie_review
from modules.js_analyzer import analyze_javascript
from modules.param_miner import mine_parameters
from modules.takeover_checker import classify_cname
from modules.stealth import LatencyCircuitBreaker, identify_waf
from modules.auth_session import compare_role_responses
from modules.oast_listener import OASTRegistry


def test_diff_engine_reports_asset_and_endpoint_changes(tmp_path):
    diff = diff_snapshots({"assets": ["a.example"], "endpoints": ["/old"]},
                          {"assets": ["a.example", "b.example"], "endpoints": ["/new"]})
    assert diff["has_changes"]
    assert diff["changes"]["assets"]["added"] == ["b.example"]
    assert diff["changes"]["endpoints"]["removed"] == ["/old"]
    store = SnapshotStore(tmp_path / "snap.db")
    first = store.compare_and_save("example", {"assets": ["a"]})
    second = store.compare_and_save("example", {"assets": ["a", "b"]})
    assert not first["previous_fingerprint"]
    assert second["has_changes"]


def test_diff_module_is_adapter_to_canonical_core_store():
    # The module-level file is an Orchestrator adapter, not a second diff engine.
    assert ModuleSnapshotStore is SnapshotStore

def test_js_analyzer_extracts_routes_and_redacts_secrets():
    result = analyze_javascript('const x="/api/v1/profile?id=2"; const api_key="abcdefghijklmnop1234"; //# sourceMappingURL=app.js.map')
    assert "/api/v1/profile?id=2" in result["routes"]
    assert result["source_maps"] == ["app.js.map"]
    assert result["secret_indicators"][0]["redacted"] is True


def test_parameter_miner_and_takeover_signatures():
    assert mine_parameters(["https://a.example/items?id=1&sort=x"]) == {"/items": ["id", "sort"]}
    assert classify_cname("tenant.github.io.") == ["GitHub Pages"]


def test_false_positive_triage_helpers():
    assert cookie_review("_abck")["allowlisted"]
    assert calibrate_header_finding("Missing Content-Security-Policy")["severity"] == "info"
    assert assess_soft404("page not found error", "page not found error")["soft_404_suspected"]


def test_latency_breaker_and_waf_signatures():
    breaker = LatencyCircuitBreaker(consecutive_limit=2)
    assert breaker.observe(403, .2)
    assert not breaker.observe(429, .2)
    assert "cloudflare" in identify_waf({"cf-ray": "abc"})


def test_authorization_matrix_is_only_review_signal():
    result = compare_role_responses({"status": 200, "body": {"id": 1}}, {"status": 200, "body": {"id": 1}})
    assert result["review_signal"]
    assert not result["confirmed_idor"]


def test_oast_registry_correlates_only_known_tokens(tmp_path):
    registry = OASTRegistry(tmp_path / "oast.jsonl")
    token = registry.create_token("scan-1", "finding-1")
    assert registry.ingest({"token": "unknown"}) is None
    event = registry.ingest({"token": token, "protocol": "dns", "source": "example"})
    assert event["finding_id"] == "finding-1"
    assert event["interaction_confirmed"]
