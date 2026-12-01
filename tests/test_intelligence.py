import unittest
from core.intelligence import build_asset_graph, compare_scans, diagnostics


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.old = {
            "id": "old", "status": "completed", "result": {"results": [{
                "module_name": "passive_recon", "errors": [],
                "assets": [
                    {"value": "example.test", "type": "domain", "parent": None, "technologies": ["nginx"]},
                    {"value": "api.example.test", "type": "subdomain", "parent": "example.test", "ports": [443]},
                ],
                "findings": [{"title": "Missing HSTS", "module": "headers", "asset": "example.test", "severity": "low"}],
            }]}}
        self.new = {
            "id": "new", "status": "completed", "result": {"results": [{
                "module_name": "passive_recon", "errors": ["timeout"],
                "assets": [{"value": "example.test", "type": "domain", "technologies": ["nginx", "http/2"]}],
                "findings": [
                    {"title": "Missing HSTS", "module": "headers", "asset": "example.test", "severity": "low"},
                    {"title": "Exposed debug endpoint", "module": "api", "asset": "api.example.test", "severity": "medium"},
                ],
            }]}}

    def test_compare_scans(self):
        result = compare_scans(self.old, self.new)
        self.assertEqual(result["counts"], {"added": 1, "not_observed_in_newer_scan": 0, "unchanged": 1})
        self.assertIn("not proof", result["interpretation"])

    def test_asset_graph_deduplicates_and_links_parent(self):
        graph = build_asset_graph([self.old, self.new])
        self.assertEqual(graph["summary"]["nodes"], 2)
        self.assertEqual(graph["summary"]["edges"], 1)
        domain = next(n for n in graph["nodes"] if n["id"] == "example.test")
        self.assertIn("http/2", domain["technologies"])

    def test_diagnostics_counts_only_completed_scan_module_details(self):
        result = diagnostics([self.old, self.new, {"id": "running", "status": "running"}])
        self.assertEqual(result["scan_records"], 3)
        self.assertEqual(result["module_errors_in_completed_scans"], 1)
        self.assertEqual(result["stored_findings"], 3)


if __name__ == "__main__":
    unittest.main()
