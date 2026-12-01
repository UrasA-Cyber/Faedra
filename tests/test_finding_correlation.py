from core.evidence import FindingStatus
from core.finding_correlation import correlate_findings, normalize_asset
from core.models import Finding, Severity


def _finding(**overrides):
    values = {
        "title": "Missing Content-Security-Policy",
        "module": "web_security",
        "asset": "https://EXAMPLE.test:443/",
        "severity": Severity.MEDIUM,
        "confidence": 0.7,
        "status": FindingStatus.UNVERIFIED,
        "evidence": "header absent",
    }
    values.update(overrides)
    return Finding(**values)


def test_normalize_asset_preserves_distinct_paths_and_removes_default_port():
    assert normalize_asset("HTTPS://Example.test:443/") == "https://example.test/"
    assert normalize_asset("https://example.test/admin") != normalize_asset("https://example.test/api")


def test_correlates_same_issue_across_modules_and_preserves_provenance():
    first = _finding(module="headers", evidence="CSP absent")
    second = _finding(module="compliance", evidence="Policy header missing", severity=Severity.HIGH,
                      status=FindingStatus.CONFIRMED, confidence=0.95)

    groups = correlate_findings([first, second])

    assert len(groups) == 1
    group = groups[0]
    assert group["observation_count"] == 2
    assert group["source_modules"] == ["compliance", "headers"]
    assert set(group["source_finding_ids"]) == {first.id, second.id}
    assert len(group["evidence_records"]) == 2
    assert group["representative"].id == second.id
    assert group["status_conflict"] is True


def test_does_not_correlate_different_assets_or_different_titles_without_cve():
    first = _finding()
    different_asset = _finding(asset="https://other.example/")
    different_issue = _finding(title="Weak TLS configuration")

    assert len(correlate_findings([first, different_asset, different_issue])) == 3


def test_same_cve_correlates_different_titles_on_same_asset():
    first = _finding(title="Issue A", cve="CVE-2025-1234")
    second = _finding(title="Different vendor wording", cve="cve-2025-1234", module="api_security")

    groups = correlate_findings([first, second])

    assert len(groups) == 1
    assert groups[0]["observation_count"] == 2


def test_correlation_is_deterministic_and_does_not_mutate_findings():
    first = _finding()
    second = _finding(module="compliance")
    original_raw = dict(first.raw)

    a = correlate_findings([first, second])
    b = correlate_findings([second, first])

    assert a[0]["correlation_id"] == b[0]["correlation_id"]
    assert first.raw == original_raw
