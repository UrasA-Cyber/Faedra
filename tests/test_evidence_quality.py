from core.evidence import FindingStatus
from core.evidence_quality import assess_evidence_quality, summarize_evidence_quality
from core.models import Finding, Severity


def test_quality_assessment_is_explainable_and_does_not_promote_finding():
    finding = Finding(
        title="Potential API exposure", module="api_security", asset="https://lab.example/api",
        severity=Severity.MEDIUM, confidence=0.6, status=FindingStatus.UNVERIFIED,
        evidence="HTTP 200 observed", references=["local-observation"],
        raw={"url": "https://lab.example/api", "method": "GET", "status_code": 200,
                 "captured_at": "2026-11-20T10:00:00Z"},
    )
    before = finding.model_dump()
    result = assess_evidence_quality(finding)
    assert result["score"] > 50
    assert result["grade"] == "reviewable"
    assert result["exploitability_verified"] is False
    assert result["status_changed"] is False
    assert result["severity_changed"] is False
    assert finding.model_dump() == before
    assert finding.status == FindingStatus.UNVERIFIED


def test_empty_finding_has_gaps_and_low_quality():
    finding = Finding(title="Observation", module="", asset="")
    result = assess_evidence_quality(finding)
    assert result["grade"] == "incomplete"
    assert "evidence_missing" in result["gaps"]
    assert "structured_observation_metadata_missing" in result["gaps"]


def test_quality_summary_handles_empty_input():
    result = summarize_evidence_quality([])
    assert result["findings_assessed"] == 0
    assert result["average_score"] == 0.0
    assert result["by_grade"]["incomplete"] == 0
