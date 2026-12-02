import json
import pytest
from core.supply_chain import inventory_files, match_advisories, generate_sbom
from core.validation_engine import validate_finding, transition_finding

def test_requirements_inventory_and_sbom_formats():
    inv=inventory_files([{"path":"requirements.txt","content":"requests==2.31.0\nflask>=2.0\n# comment\n"}])
    assert inv["component_count"]==2
    assert any(x["name"]=="requests" and x["version"]=="2.31.0" for x in inv["components"])
    assert generate_sbom(inv,"cyclonedx")["bomFormat"]=="CycloneDX"
    assert generate_sbom(inv,"spdx")["spdxVersion"]=="SPDX-2.3"

def test_package_json_inventory():
    inv=inventory_files([{"path":"package.json","content":json.dumps({"dependencies":{"express":"4.18.2"},"devDependencies":{"vite":"^5.0.0"}})}])
    assert inv["component_count"]==2
    assert next(x for x in inv["components"] if x["name"]=="express")["version"]=="4.18.2"

def test_offline_advisory_matching_exact_version():
    inv=inventory_files([{"path":"requirements.txt","content":"requests==2.31.0"}])
    result=match_advisories(inv,[{"id":"TEST-1","package":"requests","ecosystem":"pypi","exact_versions":["2.31.0"],"severity":"high"}])
    assert result["matched_components"]==1
    assert result["matches"][0]["advisories"][0]["advisory_id"]=="TEST-1"

def test_unresolved_dependency_not_marked_vulnerable():
    inv=inventory_files([{"path":"requirements.txt","content":"requests>=2"}])
    result=match_advisories(inv,[{"id":"TEST-1","package":"requests","ecosystem":"pypi","exact_versions":["2.31.0"]}])
    assert result["matched_components"]==0
    assert len(result["unresolved_components"])==1

def test_validation_does_not_auto_confirm():
    result=validate_finding({"id":"F-1"})
    assert result["status"]=="needs_review"
    with pytest.raises(PermissionError): validate_finding({"id":"F-1"},analyst_decision="confirmed")

def test_confirm_requires_evidence_and_authorization():
    evidence=[{"source":"test-lab","collected_at":"2026-12-02T00:00:00Z"}]
    with pytest.raises(PermissionError): validate_finding({"id":"F-2"},evidence,"confirmed")
    from core.access_control import Principal
    actor = Principal(subject="qa-analyst", role="analyst")
    with pytest.raises(PermissionError):
        validate_finding({"id": "F-2"}, evidence, "confirmed", actor={"subject": "spoof", "role": "admin"})
    assert validate_finding({"id":"F-2"},evidence,"confirmed",actor=actor)["status"]=="confirmed"
    with pytest.raises(PermissionError): transition_finding("detected","confirmed",evidence_count=1)
    assert transition_finding("detected","confirmed",evidence_count=1,actor=actor)["to"]=="confirmed"

def test_python_ast_indicators_are_syntax_aware():
    from core.project_audit import audit_files
    report=audit_files([{"path":"unsafe.py","content":"eval(user_input)\nsubprocess.run(cmd, shell=True)\n"}])
    ids={f["rule_id"] for f in report["findings"]}
    assert "PY009" in ids
    assert "PY011" in ids


def test_pipfile_lock_and_scoped_npm_purl():
    pipfile = json.dumps({"default": {"requests": {"version": "==2.31.0"}}, "develop": {}})
    npm = json.dumps({"dependencies": {"@types/node": {"version": "20.1.0"}}})
    inv = inventory_files([{"path": "Pipfile.lock", "content": pipfile}, {"path": "package-lock.json", "content": npm}])
    assert any(x["name"] == "requests" and x["version"] == "2.31.0" for x in inv["components"])
    scoped = next(x for x in inv["components"] if x["name"] == "@types/node")
    assert scoped["purl"] == "pkg:npm/%40types/node@20.1.0"

def test_self_assessment_and_report_exports():
    from core.self_assessment import run_self_assessment
    from core.report_export import findings_json, findings_csv, findings_sarif
    report = run_self_assessment(root=".")
    assert report["engine"] == "Faedra Self-Assessment"
    class UnverifiedModule:
        name = "fixture"
        description = "fixture module"
        is_active = False
        async def run(self, target, context=None):
            return None
    module_report = run_self_assessment(root=".", modules=[UnverifiedModule()])
    assert module_report["status"] == "degraded"
    assert module_report["unverified_module_count"] == 1
    sample = [{"id": "F-1", "title": "Example", "severity": "high", "module": "test", "asset": "https://example.invalid"}]
    assert findings_json(sample)["finding_count"] == 1
    assert "F-1" in findings_csv(sample)
    assert findings_sarif(sample)["version"] == "2.1.0"

def test_http_normalization_and_header_safety():
    from core.dast_engine import normalize_http_url, normalize_headers
    assert normalize_http_url("HTTPS://Example.COM:443/a/../b/") == "https://example.com/b/"
    assert normalize_headers({"X-Test": "ok"}) == {"x-test": "ok"}
    with pytest.raises(ValueError): normalize_headers({"X-Test": "a\r\nb"})


def test_attack_path_requires_explicit_edges_and_evidence():
    from core.attack_paths import analyze_attack_paths
    nodes = [
        {"id": "internet", "type": "external_exposure", "evidence_ref": "ev-1"},
        {"id": "web", "type": "asset", "evidence_ref": "ev-2"},
        {"id": "db", "type": "crown_jewel", "evidence_ref": "ev-3"},
    ]
    edges = [{"source": "internet", "target": "web", "relation": "exposes"},
             {"source": "web", "target": "db", "relation": "can_access"}]
    result = analyze_attack_paths(nodes, edges)
    assert result["path_count"] == 1
    assert result["paths"][0]["status"] == "evidence_backed"
    assert result["rejected_edges"] == 0


def test_git_dependency_is_inventory_unresolved_without_leaking_url_credentials():
    inv = inventory_files([{"path": "requirements.txt", "content": "git+https://user:secret@example.com/org/pkg.git@0123456789abcdef0123456789abcdef01234567#egg=demo-pkg\n"}])
    component = inv["components"][0]
    assert component["name"] == "demo-pkg"
    assert component["version"] is None
    assert component["revision"] == "0123456789abcdef0123456789abcdef01234567"
    assert "secret" not in json.dumps(inv)

def test_api_schema_surface_comparison():
    from core.api_schema import compare_api_surface
    schema = {"openapi": "3.0.0", "paths": {"/users/{user_id}": {"get": {}}, "/health": {"get": {}}}}
    result = compare_api_surface(schema, [{"method": "GET", "path": "/users/123"}, {"method": "POST", "path": "/admin"}])
    assert result["observed_undeclared"] == [{"method": "POST", "path": "/admin", "classification": "unmodeled_observation"}]
    assert result["declared_not_observed"] == [{"method": "GET", "path": "/health", "classification": "not_seen_in_supplied_observations"}]
