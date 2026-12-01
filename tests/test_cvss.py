"""CVSS 3.1 Scoring Engine tests (offline; no external dependencies)."""
from core.cvss import cvss_score, assign_vector


def test_critical_score():
    r = cvss_score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert r["score"] == 9.8
    assert r["severity"] == "critical"


def test_low_hsts():
    r = cvss_score("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N")
    assert 3.0 <= r["score"] <= 3.5
    assert r["severity"] == "low"


def test_scope_change():
    r = cvss_score("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert 5.5 <= r["score"] <= 6.5


def test_vector_assignment():
    """Test best-effort vector assignment based on finding title/tags."""
    from core.models import Finding, Severity, FindingStatus

    # HSTS finding → missing_hsts vector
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
    assert vec == "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"

    # CSP finding → missing_csp vector
    f2 = Finding(
        title="Content-Security-Policy missing",
        description="CSP header not set",
        severity=Severity.LOW,
        status=FindingStatus.UNVERIFIED,
        module="osint_footprint",
        asset="example.com",
        tags=["headers", "csp"],
    )
    vec2 = assign_vector(f2)
    assert vec2 == "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"

    # X-Frame-Options finding → missing_x_frame vector
    f3 = Finding(
        title="X-Frame-Options missing",
        description="Clickjacking risk",
        severity=Severity.MEDIUM,
        status=FindingStatus.UNVERIFIED,
        module="osint_footprint",
        asset="example.com",
        tags=["headers", "x-frame"],
    )
    vec3 = assign_vector(f3)
    assert vec3 == "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"

    # .env finding → exposed_env vector
    f4 = Finding(
        title="Exposed .env file",
        description=".env found at web root",
        severity=Severity.HIGH,
        status=FindingStatus.UNVERIFIED,
        module="container_config",
        asset="example.com",
        evidence=".env exposed",
        tags=["env", "exposed"],
    )
    vec4 = assign_vector(f4)
    assert vec4 == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    # .git finding → exposed_git vector
    f5 = Finding(
        title="Git directory .git exposure",
        description="Repository .git accessible",
        severity=Severity.HIGH,
        status=FindingStatus.UNVERIFIED,
        module="container_config",
        asset="example.com/.git",
        tags=["git", "exposed", ".git"],
    )
    vec5 = assign_vector(f5)
    assert vec5 == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"

    # Docker API exposed
    f6 = Finding(
        title="Docker API exposed",
        description="Docker daemon accessible without auth",
        severity=Severity.CRITICAL,
        status=FindingStatus.UNVERIFIED,
        module="container_config",
        asset="example.com:2375",
        tags=["docker", "api"],
    )
    vec6 = assign_vector(f6)
    assert vec6 == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_missing_vector():
    """Finding without matching keywords returns None."""
    from core.models import Finding, Severity, FindingStatus

    f = Finding(
        title="Random finding",
        description="Some random description",
        severity=Severity.INFO,
        status=FindingStatus.UNVERIFIED,
        module="some_module",
        asset="example.com",
    )
    vec = assign_vector(f)
    assert vec is None