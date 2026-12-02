import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.dast_engine import normalize_http_url, normalize_headers, _dns_preflight
from core.live_intel import LiveVulnerabilityIntelligence
from core.report_export import findings_csv


def test_url_and_header_normalization_rejects_unsafe_input():
    assert normalize_http_url("HTTPS://EXAMPLE.COM:443/a/../b") == "https://example.com/b"
    with pytest.raises(ValueError):
        normalize_http_url("https://user:pass@example.com")
    with pytest.raises(ValueError):
        normalize_headers({"X-Test": "ok\r\nInjected: yes"})


def test_dast_dns_preflight_blocks_private_addresses_unless_explicitly_scoped():
    blocked_scope = SimpleNamespace(ips=[], cidrs=[])
    with pytest.raises(PermissionError):
        asyncio.run(_dns_preflight("http://127.0.0.1/", blocked_scope))
    allowed_scope = SimpleNamespace(ips=["127.0.0.1"], cidrs=[])
    assert asyncio.run(_dns_preflight("http://127.0.0.1/", allowed_scope)) == ["127.0.0.1"]


def test_live_intel_cache_is_available_offline(tmp_path):
    intel = LiveVulnerabilityIntelligence(cache_dir=tmp_path)
    key = "epss:CVE-2026-1234"
    intel._write_cache(key, [{"cve": "CVE-2026-1234", "epss": "0.5"}])
    payload, fresh = intel._read_cache(key)
    assert fresh is True
    assert payload[0]["cve"] == "CVE-2026-1234"


def test_csv_export_neutralizes_spreadsheet_formulas():
    csv_data = findings_csv([{"id": "=HYPERLINK(1)", "title": "+cmd", "severity": "high"}])
    assert "'=HYPERLINK(1)" in csv_data
    assert "'+cmd" in csv_data


def test_attack_path_limits_and_bad_confidence_are_safe():
    from core.attack_paths import analyze_attack_paths
    nodes = [
        {"id": "ext", "type": "external_exposure", "confidence": "not-a-number", "evidence_ref": "e1"},
        {"id": "crown", "type": "crown_jewel", "evidence_ref": "e2"},
    ]
    result = analyze_attack_paths(nodes, [{"source": "ext", "target": "crown", "relation": "exposes"}], max_depth=100)
    assert result["paths"][0]["confidence"] == 0.5
    assert result["input_limits"]["max_depth"] == 10


def test_report_json_schema_has_metadata():
    from core.report_export import findings_json
    result = findings_json([], metadata={"scan_id": "test"})
    assert result["finding_count"] == 0
    assert result["metadata"]["scan_id"] == "test"


def test_iam_analysis_detects_wildcards_and_public_principals():
    from core.iam_analysis import analyze_iam_documents
    result = analyze_iam_documents(
        aws={"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"},
                            {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]},
        gcp={"bindings": [{"role": "roles/owner", "members": ["allUsers"]}]})
    rule_ids = {item["rule_id"] for item in result["findings"]}
    assert {"AWS-IAM-001", "AWS-IAM-003", "GCP-IAM-001", "GCP-IAM-002"}.issubset(rule_ids)


def test_optional_sast_and_iac_engines_fail_closed_when_not_installed(tmp_path, monkeypatch):
    from core.sast_engine import run_semgrep
    from core.iac_security import scan_iac
    project = tmp_path / "project"
    project.mkdir()
    rules = project / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    monkeypatch.setattr("core.sast_engine.shutil.which", lambda name: None)
    monkeypatch.setattr("core.iac_security.shutil.which", lambda name: None)
    assert run_semgrep(project, rules)["status"] == "unavailable"
    assert scan_iac(project)["status"] == "unavailable"
