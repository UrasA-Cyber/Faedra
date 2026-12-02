from datetime import datetime, timezone

import pytest

from core.posture_analytics import compare_posture_snapshots, summarize_posture


def test_summary_aggregates_severity_verification_and_evidence():
    findings = [
        {"id": "F-1", "severity": "critical", "verification_status": "confirmed", "evidence": ["hash1", "hash2"], "evidence_confidence": 0.8, "score": 90},
        {"id": "F-2", "severity": "info", "status": "open", "evidence": [], "score": 20},
    ]
    summary = summarize_posture(findings, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert summary["total_findings"] == 2
    assert summary["severity_counts"]["critical"] == 1
    assert summary["severity_counts"]["informational"] == 1
    assert summary["verified_findings"] == 1
    assert summary["verification_coverage_percent"] == 50
    assert summary["findings_with_evidence"] == 1
    assert summary["evidence_items_total"] == 2
    assert summary["average_evidence_confidence"] == 0.8
    assert summary["average_available_score"] == 55


def test_missing_due_dates_are_not_marked_overdue():
    summary = summarize_posture([{"id": "1", "status": "open"}], now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert summary["overdue_remediation"] == 0
    assert summary["remediation_due_date_missing"] == 1



def test_due_date_counts_open_overdue_but_not_closed():
    rows = [
        {"id": "open", "status": "open", "due_at": "2025-12-01T00:00:00+00:00"},
        {"id": "closed", "status": "resolved", "due_at": "2025-12-01T00:00:00+00:00"},
    ]
    summary = summarize_posture(rows, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert summary["overdue_remediation"] == 1



def test_duplicate_groups_use_fallback_asset_and_title_identity():
    rows = [{"asset": "app.example.test", "title": "header issue"}, {"asset": "app.example.test", "title": "header issue"}]
    summary = summarize_posture(rows)
    assert summary["duplicate_record_groups"] == 1
    assert summary["duplicate_records_excess"] == 1



def test_empty_summary_is_zero_safe():
    summary = summarize_posture([])
    assert summary["total_findings"] == 0
    assert summary["verification_coverage_percent"] == 0
    assert summary["average_available_score"] is None



def test_snapshot_comparison_reports_added_removed_changed():
    older = [{"id": "a", "severity": "low"}, {"id": "b", "status": "open"}]
    newer = [{"id": "a", "severity": "high"}, {"id": "c", "status": "new"}]
    result = compare_posture_snapshots(older, newer)
    assert result["added"] == ["c"]
    assert result["removed"] == ["b"]
    assert result["changed"] == ["a"]
    assert result["net_change"] == 0


def test_rejects_naive_now_datetime():
    with pytest.raises(ValueError):
        summarize_posture([], now=datetime(2026, 1, 1))
