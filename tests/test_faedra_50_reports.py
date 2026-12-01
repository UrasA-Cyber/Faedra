from pathlib import Path
from core.evidence import build_curl_reproduction, render_hackerone_markdown
from core.finding_correlation import correlate_findings
from core.models import Finding, ScanJob, ModuleResult, Severity
from core.report import generate_markdown_report, generate_pdf_report
from core.evidence import FindingStatus


def test_curl_reproduction_redacts_credentials():
    finding = Finding(title="Test", module="test", asset="https://example.test", severity=Severity.INFO,
                      raw={"request": {"url": "https://example.test/path", "method": "GET",
                                       "headers": {"Authorization": "Bearer secret", "X-Test": "ok"}}})
    command = build_curl_reproduction(finding)
    assert "https://example.test/path" in command
    assert "secret" not in command
    assert "X-Test: ok" in command
    sensitive = Finding(title="Test", module="test", asset="https://example.test", raw={"request": {"url": "https://example.test/path?access_token=abc123&sort=asc"}})
    safe_command = build_curl_reproduction(sensitive)
    assert "abc123" not in safe_command and "sort=asc" in safe_command


def test_correlation_separates_parameters():
    a = Finding(title="Reflected input", module="a", asset="https://example.test", raw={"parameter": "q"})
    b = Finding(title="Reflected input", module="b", asset="https://example.test", raw={"parameter": "id"})
    assert len(correlate_findings([a, b])) == 2


def test_markdown_and_pdf_report_exports(tmp_path):
    finding = Finding(title="Example finding", description="Needs manual validation", module="test",
                      asset="https://example.test", severity=Severity.HIGH, status=FindingStatus.UNVERIFIED)
    result = ModuleResult(module_name="test", target="https://example.test", findings=[finding])
    job = ScanJob(target="https://example.test", results=[result])
    md = generate_markdown_report(job, tmp_path)
    assert md.exists() and "Example finding" in md.read_text()
    pdf = generate_pdf_report(job, tmp_path)
    assert pdf is not None and pdf.exists() and pdf.stat().st_size > 100


def test_authenticated_oast_event_ingestion(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from fastapi.testclient import TestClient
    import api_server
    from modules.oast_listener import OASTRegistry
    monkeypatch.setattr(api_server, "load_config", lambda: SimpleNamespace(paths=SimpleNamespace(data_dir=str(tmp_path))))
    monkeypatch.setattr(api_server, "_audit", lambda *args, **kwargs: None)
    token = OASTRegistry(tmp_path / "oast" / "registry.jsonl").create_token("scan", "finding")
    response = TestClient(api_server.app).post("/api/oast/events", json={"token": token, "protocol": "dns", "source": "test"})
    assert response.status_code == 200
    assert response.json()["finding_id"] == "finding"
    unknown = TestClient(api_server.app).post("/api/oast/events", json={"token": "not-a-known-token", "protocol": "dns"})
    assert unknown.status_code == 404
