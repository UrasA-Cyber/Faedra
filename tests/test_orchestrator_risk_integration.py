from core.evidence import FindingStatus
from core.models import Finding, ModuleResult, ScanJob, Severity
from core.orchestrator import Orchestrator


def test_job_summary_contains_risk_assessments_for_actual_findings():
    finding = Finding(
        title="Missing security header",
        module="web_security",
        asset="https://lab.example",
        severity=Severity.HIGH,
        confidence=0.9,
        status=FindingStatus.CONFIRMED,
        cvss=7.5,
    )
    job = ScanJob(
        target="lab.example",
        results=[ModuleResult(module_name="web_security", target="lab.example", findings=[finding])],
    )

    summary = Orchestrator.__new__(Orchestrator)._build_summary(job)

    assert summary["total_findings"] == 1
    assert summary["risk_model_version"] == "1.1"
    assert len(summary["risk_assessments"]) == 1
    assert summary["risk_assessments"][0]["finding_id"] == finding.id
    assert summary["findings_by_risk_band"]
    assert summary["average_risk_score"] > 0


def test_job_summary_keeps_false_positive_visible_but_zero_risk():
    finding = Finding(
        title="Not exposed",
        module="web_security",
        asset="https://lab.example",
        severity=Severity.HIGH,
        confidence=0.9,
        status=FindingStatus.FALSE_POSITIVE,
    )
    job = ScanJob(
        target="lab.example",
        results=[ModuleResult(module_name="web_security", target="lab.example", findings=[finding])],
    )

    summary = Orchestrator.__new__(Orchestrator)._build_summary(job)

    assert summary["total_findings"] == 1
    assert summary["risk_assessments"][0]["score"] == 0.0
    assert summary["average_risk_score"] == 0.0


def test_job_summary_correlates_duplicate_observations_but_preserves_raw_count():
    first = Finding(
        title="Missing security header", module="web_security", asset="https://lab.example/",
        severity=Severity.MEDIUM, confidence=0.7, status=FindingStatus.UNVERIFIED,
        evidence="CSP missing",
    )
    second = Finding(
        title="Missing security header", module="compliance", asset="https://LAB.example:443",
        severity=Severity.HIGH, confidence=0.95, status=FindingStatus.CONFIRMED,
        evidence="Policy header absent",
    )
    job = ScanJob(
        target="lab.example",
        results=[
            ModuleResult(module_name="web_security", target="lab.example", findings=[first]),
            ModuleResult(module_name="compliance", target="lab.example", findings=[second]),
        ],
    )

    summary = Orchestrator.__new__(Orchestrator)._build_summary(job)

    assert summary["total_findings"] == 2
    assert summary["correlated_findings"] == 1
    assert summary["duplicate_observations_suppressed"] == 1
    assert len(summary["risk_assessments"]) == 1
    assert summary["risk_assessments"][0]["source_modules"] == ["compliance", "web_security"]
    assert summary["risk_assessments"][0]["status_conflict"] is True


def test_job_summary_includes_evidence_quality_and_status_counts():
    finding = Finding(
        title="Observed endpoint", module="api_security", asset="https://lab.example/api",
        status=FindingStatus.UNVERIFIED, evidence="HTTP 200", severity=Severity.INFO,
    )
    job = ScanJob(target="lab.example", results=[ModuleResult(module_name="api_security", target="lab.example", findings=[finding])])
    summary = Orchestrator.__new__(Orchestrator)._build_summary(job)
    assert summary["evidence_quality"]["findings_assessed"] == 1
    assert summary["finding_status_counts"] == {"unverified": 1}
