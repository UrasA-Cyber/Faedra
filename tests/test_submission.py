"""HackerOne/Bugcrowd/Intigriti submission format tests."""
from core.models import Finding, Severity, FindingStatus
from core.submission import render_hackerone


def test_hackerone_format():
    f = Finding(
        title="Missing HSTS header",
        description="HSTS absent on https://example.com",
        severity=Severity.LOW,
        status=FindingStatus.UNVERIFIED,
        module="container_config",
        asset="example.com",
        evidence="strict-transport-security: absent",
        tags=["header", "hsts"],
    )
    md = render_hackerone(f, "example-program")
    assert "# Missing HSTS header" in md
    assert "CWE-319" in md
    assert "## Steps to Reproduce" in md
    assert "## Impact" in md
    assert "## Recommendation" in md
    assert "Strict-Transport-Security" in md


def test_hackerone_with_cvss():
    from core.cvss import assign_vector, cvss_score

    f = Finding(
        title="Missing HSTS header",
        description="HSTS absent on https://example.com",
        severity=Severity.LOW,
        status=FindingStatus.UNVERIFIED,
        module="container_config",
        asset="example.com",
        evidence="strict-transport-security: absent",
        tags=["header", "hsts"],
    )

    vec = assign_vector(f)
    result = cvss_score(vec)
    f.cvss_vector = vec
    f.cvss_score = result["score"]

    md = render_hackerone(f, "example-program")
    assert "# Missing HSTS header" in md
    assert "CWE-319" in md
    assert "**CVSS 3.1:**" in md
    assert "9.8" not in md  # LOW severity, not critical score
    print(f"  CVSS vector: {f.cvss_vector}, score: {f.cvss_score}")