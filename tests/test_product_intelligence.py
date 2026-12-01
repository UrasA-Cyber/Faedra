import unittest
from core.trust import calculate_trust
from core.remediation import remediation_for
from core.threat_intel import normalize_indicator, parse_csv_feed, match_indicators
from core.benchmark import run_benchmark, classify_http_observation

class ProductIntelligenceTests(unittest.TestCase):
    def test_trust_score_is_pipeline_quality_not_security_rating(self):
        result=calculate_trust([{'status':'completed','result':{'results':[{'errors':[],'findings':[{'evidence':'HTTP header','status':'verified'}]}]}}])
        self.assertEqual(result['score'],93.3)
        self.assertEqual(result['label'],'pipeline_quality_not_security_posture')
        self.assertIn('not whether a target is secure',result['limitations'][0])
    def test_empty_history_is_zero_not_perfect(self):
        self.assertEqual(calculate_trust([])['score'],0.0)
        empty_modules=calculate_trust([{'status':'completed','result':{'results':[]}}])
        self.assertEqual(empty_modules['score'],0.0)
        self.assertEqual(empty_modules['label'],'insufficient_scan_module_data')
    def test_remediation_is_advisory(self):
        result=remediation_for({'title':'Missing HSTS header'})
        self.assertEqual(result['title'],'HTTP Strict Transport Security')
        self.assertFalse(result['auto_applied'])
    def test_indicator_normalization_and_import(self):
        self.assertEqual(normalize_indicator('CVE-2025-12345')['type'],'cve')
        parsed=parse_csv_feed('type,value,source\nip,192.0.2.1,test\n')
        self.assertEqual(parsed['count'],1)
        self.assertEqual(len(match_indicators(['192.0.2.1'],parsed['indicators'])),1)
    def test_synthetic_benchmark(self):
        result=run_benchmark()
        self.assertEqual(result['passed'],4)
        self.assertEqual(result['failed'],0)
        self.assertEqual(classify_http_observation(200),'content_review_required')
        self.assertEqual(classify_http_observation(403),'access_restricted')

if __name__=='__main__': unittest.main()
