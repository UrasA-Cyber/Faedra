from core.evidence import FindingStatus
from core.models import Finding, Severity
from core.risk_engine import assess_finding_risk


def make_finding(**kwargs):
    values = {
        "title": "Test finding",
        "module": "test",
        "asset": "lab.example",
        "severity": Severity.HIGH,
        "confidence": 0.9,
        "status": FindingStatus.CONFIRMED,
    }
    values.update(kwargs)
    return Finding(**values)


def test_confirmed_high_confidence_finding_gets_high_triage_score():
    result = assess_finding_risk(make_finding(cvss=8.0))
    assert result["score"] >= 50
    assert result["band"] == "high"
    assert result["basis"] == "cvss_and_severity"


def test_unverified_evidence_reduces_score():
    confirmed = assess_finding_risk(make_finding(status=FindingStatus.CONFIRMED))
    unverified = assess_finding_risk(make_finding(status=FindingStatus.UNVERIFIED))
    assert unverified["score"] < confirmed["score"]


def test_false_positive_is_not_ranked_as_risk():
    result = assess_finding_risk(make_finding(status=FindingStatus.FALSE_POSITIVE))
    assert result["score"] == 0
    assert result["band"] == "informational"


def test_missing_cvss_is_explicitly_severity_only():
    result = assess_finding_risk(make_finding(cvss=None))
    assert result["basis"] == "severity_only"
    assert result["factors"]["cvss"] is None


def test_cvss_is_clamped_to_supported_range():
    low = assess_finding_risk(make_finding(cvss=-2))
    high = assess_finding_risk(make_finding(cvss=99))
    assert low["factors"]["cvss"] == 0
    assert high["factors"]["cvss"] == 10


def test_non_finite_cvss_is_ignored_with_explicit_warning():
    result = assess_finding_risk(make_finding(cvss=float("nan")))
    assert result["factors"]["cvss"] is None
    assert result["basis"] == "severity_only"
    assert result["input_warnings"]


def test_infinite_cvss_is_ignored_with_explicit_warning():
    result = assess_finding_risk(make_finding(cvss=float("inf")))
    assert result["factors"]["cvss"] is None
    assert result["basis"] == "severity_only"
    assert result["input_warnings"]


def test_out_of_range_cvss_clamp_is_disclosed():
    result = assess_finding_risk(make_finding(cvss=12.0))
    assert result["factors"]["cvss"] == 10.0
    assert "clamped" in result["input_warnings"][0]
