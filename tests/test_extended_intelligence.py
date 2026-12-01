import unittest
from core.threat_intel import normalize_feed, correlate_findings
from core.remediation import recommend
from core.trust_score import calculate_trust_score
from core.plugin_sdk import validate_manifest
from core.purple_lab import list_scenarios

class ExtendedIntelligenceTests(unittest.TestCase):
    def test_feed_normalization_and_kev_correlation(self):
        feed = normalize_feed({"vulnerabilities": [{"cveID": "CVE-2024-12345", "known_exploited": True, "epss": 0.8}]})
        records = [{"id": "s1", "result": {"results": [{"findings": [{"title": "Affected component", "cve": "CVE-2024-12345"}]}]}}]
        result = correlate_findings(records, feed)
        self.assertEqual(result["match_count"], 1)
        self.assertEqual(result["matches"][0]["priority_hint"], "urgent")
        self.assertFalse(result["network_access"])

    def test_invalid_cve_and_out_of_range_epss(self):
        rows = normalize_feed([{"cve": "not-a-cve", "epss": 9}, {"cve": "CVE-2025-1234", "epss": 9}])
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["epss"])

    def test_remediation_is_advisory(self):
        result = recommend({"title": "Missing HSTS header"})
        self.assertEqual(result["category"], "transport")
        self.assertEqual(result["automation"], "manual_review_required")

    def test_trust_score_requires_all_metrics(self):
        self.assertEqual(calculate_trust_score({})["status"], "incomplete")
        metrics = {k: 1 for k in ("precision", "recall", "evidence_completeness", "reproducibility", "module_test_coverage")}
        self.assertEqual(calculate_trust_score(metrics)["score"], 100.0)
        metrics["precision"] = 2
        self.assertEqual(calculate_trust_score(metrics)["status"], "invalid_metrics")

    def test_plugin_manifest_validated_but_not_executed(self):
        result = validate_manifest({"name": "sample_plugin", "version": "1.0.0", "entrypoint": "plugins.sample:run", "capabilities": ["passive_http"]})
        self.assertEqual(result["execution"], "not_loaded_or_executed")
        with self.assertRaises(ValueError):
            validate_manifest({"name": "bad", "version": "1", "entrypoint": "os:system", "capabilities": ["shell"]})

    def test_lab_catalogue_is_local_only(self):
        result = list_scenarios()
        self.assertEqual(result["count"], 3)
        self.assertFalse(result["network_access"])

if __name__ == "__main__":
    unittest.main()
