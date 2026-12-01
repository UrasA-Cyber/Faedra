from core.models import Finding, ModuleResult, ScanJob
from core.report import generate_html_report


def test_html_report_discloses_evidence_quality_limitations(tmp_path):
    finding = Finding(title="Observation", module="unit_test", asset="lab.example", evidence="metadata")
    job = ScanJob(target="lab.example", results=[ModuleResult(module_name="unit_test", target="lab.example", findings=[finding])])
    report = generate_html_report(job, tmp_path)
    content = report.read_text(encoding="utf-8")
    assert "Evidence Quality" in content
    assert "not exploitability" in content
    assert "Incomplete records" in content
