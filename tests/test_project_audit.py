from core.project_audit import audit_files


def test_detects_common_source_risks_without_echoing_secret_value():
    report = audit_files([{"path": "app.py", "content": "requests.get(url, verify=False)\nAPI_KEY = 'super-secret-value'\n"}])
    assert report["engine_version"] == "10.0.0"
    assert report["files_scanned"] == 1
    assert {f["rule_id"] for f in report["findings"]} >= {"PY003", "PY005"}
    assert "super-secret-value" not in str(report)


def test_rejects_path_traversal_label_and_unsupported_file():
    report = audit_files([
        {"path": "../outside.py", "content": "verify=False"},
        {"path": "photo.png", "content": "verify=False"},
    ])
    assert report["finding_count"] == 0
    assert len(report["files_skipped"]) == 2


def test_limits_file_size():
    report = audit_files([{"path": "large.py", "content": "x" * 600_000}])
    assert report["files_scanned"] == 0
    assert report["files_skipped"][0]["reason"] == "file exceeds size limit"


def test_does_not_execute_or_connect():
    report = audit_files([{"path": "app.py", "content": "import os\nos.system('echo no')"}])
    assert report["mode"] == "offline-static-analysis"
    assert "No network requests are made" in report["limitations"][0]


def test_enterprise_api_exposes_offline_project_audit():
    from enterprise_console import ProjectAuditRequest, project_audit
    result = project_audit(ProjectAuditRequest(files=[{"path": "main.py", "content": "requests.get(url, verify=False)"}]))
    assert result["files_scanned"] == 1
    assert result["finding_count"] == 1
    assert result["mode"] == "offline-static-analysis"
