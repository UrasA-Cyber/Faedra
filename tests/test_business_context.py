from datetime import datetime, timezone
import pytest

from core.business_context import ContextError, assess_business_context, remediation_sla



def test_context_score_increases_for_high_criticality_public_asset():
    baseline = assess_business_context(60, criticality="medium", exposure="internal", business_impact="medium")
    enriched = assess_business_context(60, criticality="critical", exposure="public", business_impact="critical")
    assert enriched["contextual_score"] > baseline["contextual_score"]
    assert enriched["contextual_score"] <= 100
    assert enriched["factors"]["exposure"] == 1.15



def test_context_score_is_bounded_and_zero_stays_zero():
    result = assess_business_context(0, criticality="critical", exposure="public", business_impact="critical")
    assert result["contextual_score"] == 0
    capped = assess_business_context(100, criticality="critical", exposure="public", business_impact="critical")
    assert capped["contextual_score"] == 100



def test_context_validation():
    with pytest.raises(ContextError):
        assess_business_context(-1)
    with pytest.raises(ContextError):
        assess_business_context(40, criticality="urgent")
    with pytest.raises(ContextError):
        assess_business_context("bad-score")



def test_sla_targets_and_owner_fields_are_advisory():
    start = datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc)
    critical = remediation_sla("critical", assigned_at=start, owner="Security Team", ticket_id="SEC-42")
    low = remediation_sla("low", assigned_at=start)
    info = remediation_sla("informational", assigned_at=start)
    assert critical["due_at"] == "2026-12-03T09:00:00+00:00"
    assert low["due_at"] == "2027-03-02T09:00:00+00:00"
    assert info["due_at"] is None
    assert critical["policy"] == "advisory_only"


def test_sla_rejects_naive_time_and_unknown_band():
    with pytest.raises(ContextError):
        remediation_sla("critical", assigned_at=datetime(2026, 12, 2, 9, 0))
    with pytest.raises(ContextError):
        remediation_sla("urgent")
