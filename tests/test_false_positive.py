from core.evidence import FindingStatus
from core.false_positive import assess_false_positive_risk, summarize_false_positive_risk
from core.models import Finding, Severity


def test_header_only_signal_is_flagged_for_review_not_auto_dismissed():
    finding = Finding(title="Missing HSTS header", module="api_security", asset="https://lab.example",
                      severity=Severity.MEDIUM, status=FindingStatus.UNVERIFIED,
                      evidence="Strict-Transport-Security absent")
    before = finding.model_dump()
    result = assess_false_positive_risk(finding)
    assert "missing_security_header" in result["matched_signals"]
    assert result["requires_human_review"] is True
    assert result["auto_dismissed"] is False
    assert finding.model_dump() == before


def test_actuator_claim_without_proof_is_high_review_priority():
    finding = Finding(title="Spring Actuator exposed", module="api_security", asset="https://lab.example")
    result = assess_false_positive_risk(finding)
    assert "actuator_unproven" in result["matched_signals"]
    assert result["review_band"] == "high_review_priority"
    assert "url" in result["evidence_gaps"]


def test_impact_evidence_reduces_weak_signal_score_without_confirming():
    finding = Finding(title="Missing CSP", module="api_security", asset="https://lab.example",
                      raw={"url": "https://lab.example", "status_code": 200, "captured_at": "2026-11-20T00:00:00Z", "impact_demonstrated": True})
    result = assess_false_positive_risk(finding)
    assert result["review_score"] < 65
    assert result["status_changed"] is False


def test_summary_handles_empty_input():
    assert summarize_false_positive_risk([])["findings_assessed"] == 0
