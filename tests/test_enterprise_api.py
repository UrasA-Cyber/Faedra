from enterprise_console import health, integrations, posture, compliance, copilot, digital_twin, compare, redact
from enterprise_console import Records, CompareRecords


def test_api_offline_health_and_catalog():
    assert health()["mode"] == "offline-analytics"
    assert integrations()["connected"] == 0


def test_api_analytics_endpoints_accept_local_records():
    payload = Records(findings=[{"id":"f1","severity":"high","title":"access policy issue","evidence":[]}], assets=[{"id":"a1","name":"app"}])
    assert posture(payload)["total_findings"] == 1
    assert compliance(payload)["findings_mapped"] == 1
    assert "high" in copilot(payload)["text"]
    assert digital_twin(payload)["summary"]["nodes"] == 1
    assert compare(CompareRecords(older=[], newer=[{"id":"f1"}]))["added"] == ["f1"]
    assert redact({"email":"hello user@example.com"})["email"] != "hello user@example.com"
