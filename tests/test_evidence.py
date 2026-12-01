import unittest
from core.evidence import classify_http_observation, deduplicate_findings
from core.models import Finding, FindingStatus, Severity


class EvidenceClassificationTests(unittest.TestCase):
    def test_forbidden_sensitive_path_is_access_restricted(self):
        result = classify_http_observation("/.env", "HEAD", 403)
        self.assertEqual(result["status"], FindingStatus.ACCESS_RESTRICTED.value)
        self.assertFalse(result["reportable"])
        self.assertEqual(result["severity"], "info")

    def test_success_on_sensitive_path_is_not_confirmed(self):
        result = classify_http_observation("/.env", "HEAD", 200)
        self.assertEqual(result["status"], FindingStatus.UNVERIFIED.value)
        self.assertNotEqual(result["status"], FindingStatus.CONFIRMED.value)

    def test_public_200_is_informational(self):
        result = classify_http_observation("/robots.txt", "GET", 200)
        self.assertEqual(result["status"], FindingStatus.INFORMATIONAL.value)

    def test_not_found_is_false_positive(self):
        result = classify_http_observation("/backup", "HEAD", 404)
        self.assertEqual(result["status"], FindingStatus.FALSE_POSITIVE.value)

    def test_deduplication(self):
        base = dict(title="Same", description="", severity=Severity.INFO,
                    confidence=0.5, module="bug_bounty", asset="example.test",
                    evidence="https://example.test/robots.txt")
        first = Finding(**base)
        second = Finding(**base)
        self.assertEqual(len(deduplicate_findings([first, second])), 1)


if __name__ == "__main__":
    unittest.main()
