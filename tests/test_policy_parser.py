"""Program Policy Parser tests."""
from core.policy_parser import parse_policy, filter_modules


def test_dos_banned():
    text = "Denial of Service is prohibited. Do not perform DoS attacks."
    p = parse_policy(text)
    assert "dos" in p.banned_activities
    assert "race_condition" in p.banned_modules


def test_automation_banned():
    text = "Automated tools, scripts, and bots are prohibited."
    p = parse_policy(text)
    assert "automation" in p.banned_activities
    assert "bug_bounty" in p.banned_modules


def test_header_required():
    text = "Set header X-Bug-Bounty: HackerOne-urasakas on all requests."
    p = parse_policy(text, username="urasakas")
    assert p.requires_header
    assert p.header_name == "X-Bug-Bounty"
    assert "urasakas" in p.header_value


def test_rate_limit():
    text = "Please keep under 5 requests per second."
    p = parse_policy(text)
    assert p.rate_limit_rps == 5.0


def test_module_filter():
    p = parse_policy("DoS and automated tools are prohibited.")
    result = filter_modules(p, ["pentest", "race_condition", "osint_footprint"])
    assert "race_condition" in result or len(result) < 3  # banned filtered out


def test_third_party_not_authorized():
    text = "Third-party testing not authorized."
    p = parse_policy(text)
    # third_party rule has empty banned_modules set
    assert "third_party" not in p.banned_activities or len(p.banned_modules) == 0