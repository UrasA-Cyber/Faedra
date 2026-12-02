from datetime import datetime, timezone
from core.knowledge_graph import KnowledgeGraph
from core.data_trust import score_record
from core.risk_forecast import project_trend
from core.scenario_lab import simulate_status_changes
from core.workflow_policy import validate_workflow
from core.case_store import CaseStore
from core.report_studio import render_html_report
from core.privacy_guard import redact_text


def test_knowledge_graph_build_and_neighbors():
    graph = KnowledgeGraph().build_from_records(
        assets=[{"id": "asset-1", "value": "owned.example"}],
        findings=[{"id": "f-1", "title": "Example", "severity": "high", "asset_id": "asset-1"}],
        evidence=[{"id": "e-1", "finding_id": "f-1"}],
    )
    assert len(graph.nodes) == 3
    assert graph.neighbors("asset-1", max_depth=2)[0]["node"]["id"] == "f-1"
    assert len(graph.export()["edges"]) == 2


def test_graph_rejects_unknown_types_and_orphan_edges():
    graph = KnowledgeGraph()
    try:
        graph.add_node("x", "unknown")
    except ValueError:
        pass
    else:
        assert False, "invalid node type should be rejected"
    graph.add_node("a", "asset")
    try:
        graph.add_edge("a", "has_finding", "missing")
    except KeyError:
        pass
    else:
        assert False, "missing endpoint should be rejected"


def test_data_trust_score_is_explainable_and_bounded():
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    result = score_record({"source": "unit-test", "verified": True, "required_fields_complete": True,
                          "consistent": True, "observed_at": now.isoformat()}, observed_at=now)
    assert result["score"] == 100
    assert result["grade"] == "high"
    assert "checks" in result and "fresh" in result["checks"]


def test_trend_forecast_requires_history_and_clamps():
    result = project_trend([10, 20, 30, 40], horizon=2)
    assert result["direction"] == "increasing"
    assert result["projected"] == [50.0, 60.0]
    try:
        project_trend([1, 2], horizon=1)
    except ValueError:
        pass
    else:
        assert False, "insufficient history should fail"


def test_scenario_lab_does_not_mutate_original_records():
    original = [{"id": "x", "severity": "critical", "status": "open"}]
    result = simulate_status_changes(original, mark_resolved_ids=["x"])
    assert result["is_simulation"] is True
    assert result["simulated_risk_proxy"] < result["baseline_risk_proxy"]
    assert original[0]["status"] == "open"


def test_workflow_validation_allows_safe_action_and_rejects_unsafe():
    good = validate_workflow({"name": "review new findings", "trigger": "finding_created",
                             "actions": [{"type": "create_review_task"}]})
    bad = validate_workflow({"name": "unsafe", "trigger": "finding_created",
                             "actions": [{"type": "run_command"}]})
    assert good["valid"] is True and good["execution_enabled"] is False
    assert bad["valid"] is False


def test_case_store_scopes_data_by_tenant(tmp_path):
    store = CaseStore(tmp_path / "cases.db")
    case = store.create_case("tenant-a", "Case A", ["finding-1"])
    assert store.get_case("tenant-a", case["id"])["title"] == "Case A"
    assert store.get_case("tenant-b", case["id"]) is None
    assert store.list_cases("tenant-b") == []
    assert store.update_status("tenant-a", case["id"], "in_review")["status"] == "in_review"


def test_report_studio_escapes_untrusted_text():
    html = render_html_report("<script>alert(1)</script>", {}, [{"title": "<img src=x onerror=alert(1)>", "asset": "a&b"}])
    assert "&lt;script&gt;" in html and "&lt;img" in html
    assert "<img" not in html and "<script>" not in html


def test_privacy_guard_redacts_common_secret_patterns():
    result = redact_text("api_key=abc123 contact test@example.com host 192.168.1.2")
    assert result["redacted"] is True
    assert "abc123" not in result["text"]
    assert "test@example.com" not in result["text"]
    assert "192.168.1.2" not in result["text"]


def test_enterprise_api_innovation_endpoints():
    from fastapi.testclient import TestClient
    from enterprise_console import app
    client = TestClient(app)
    graph = client.post("/api/knowledge-graph", json={"assets": [{"id": "a", "value": "demo.local"}],
        "findings": [{"id": "f", "asset": "demo.local", "severity": "high"}], "evidence": [], "cases": []})
    assert graph.status_code == 200 and len(graph.json()["edges"]) == 1
    trust = client.post("/api/data-trust", json={"records": [{"source": "local", "verified": True}]})
    assert trust.status_code == 200 and trust.json()["count"] == 1
    trend = client.post("/api/forecast", json={"values": [20, 30, 40], "horizon": 1})
    assert trend.status_code == 200 and trend.json()["direction"] == "increasing"
    sim = client.post("/api/scenario", json={"findings": [{"id": "f", "severity": "critical"}], "mark_resolved_ids": ["f"]})
    assert sim.status_code == 200 and sim.json()["is_simulation"] is True
    workflow = client.post("/api/workflow/validate", json={"workflow": {"name": "triage", "trigger": "finding_created", "actions": [{"type": "create_review_task"}]}})
    assert workflow.status_code == 200 and workflow.json()["valid"] is True
    report = client.post("/api/report-studio", json={"title": "QA report", "findings": [{"title": "test finding"}]})
    assert report.status_code == 200 and "test finding" in report.text
    redaction = client.post("/api/privacy/redact-text", json={"text": "user@example.com"})
    assert redaction.status_code == 200 and "[EMAIL REDACTED]" in redaction.json()["text"]
