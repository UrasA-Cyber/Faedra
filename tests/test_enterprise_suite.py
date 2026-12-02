from core.compliance_mapping import suggest_controls
from core.copilot import analyst_summary
from core.digital_twin import build_asset_model
from core.integration_registry import integration_health
from core.privacy import redact_text, redact_value


def test_compliance_suggestions_are_review_labeled():
    data = suggest_controls([{"id":"F-1", "title":"vulnerability patch issue"}])
    assert data["findings_mapped"] == 1
    assert data["control_coverage_suggestions"]["cis"]
    assert "not a compliance assessment" in data["disclaimer"]


def test_offline_copilot_has_limitations_and_triage_lists():
    result = analyst_summary([{"id":"F-1", "severity":"critical", "evidence":[]}])
    assert "Critical/high records: 1" in result["text"]
    assert result["evidence_gap_record_ids"] == ["F-1"]
    assert result["mode"] == "deterministic_offline_assistant"


def test_digital_twin_dedupes_nodes_and_builds_owner_relations():
    model = build_asset_model([{"id":"root"}, {"id":"app", "parent_id":"root"}, {"id":"app", "parent_id":"root"}])
    assert model["summary"] == {"nodes":2, "edges":1}
    assert model["edges"][0]["relation"] == "owner_supplied_dependency"


def test_integration_catalog_does_not_claim_connected():
    status = integration_health()
    assert status["connected"] == 0
    assert status["needs_setup"] >= 1


def test_privacy_redaction_recursively_handles_text_and_dicts():
    raw = "API_KEY=abcdef12345678 user@example.com 192.168.1.1"
    redacted = redact_text(raw)
    assert "abcdef12345678" not in redacted
    assert "user@example.com" not in redacted
    assert "192.168.1.1" not in redacted
    assert redact_value({"nested":[raw]})["nested"][0] == redacted
