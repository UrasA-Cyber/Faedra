import os
import json
import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from unittest.mock import patch

import api_server
from api_server import app
from core.models import ScanJob


class FaedraAPITests(unittest.TestCase):
    def setUp(self):
        os.environ.pop("FAEDRA_API_TOKEN", None)
        os.environ.pop("FAEDRA_API_TOKENS", None)
        # Never write scan history into the real data/ directory during tests.
        self._tmp = tempfile.TemporaryDirectory()
        patcher = patch.object(api_server, "REPORT_DIR", Path(self._tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self._queue_tmp = tempfile.TemporaryDirectory()
        queue_patcher = patch.object(api_server, "QUEUE_DB_FILE", Path(self._queue_tmp.name) / "queue.sqlite3")
        queue_patcher.start()
        self.addCleanup(queue_patcher.stop)
        self.addCleanup(self._queue_tmp.cleanup)
        self.addCleanup(self._tmp.cleanup)
        audit_patcher = patch.object(api_server, "AUDIT_CHAIN_FILE", Path(self._tmp.name) / "audit.jsonl")
        audit_patcher.start(); self.addCleanup(audit_patcher.stop)
        vuln_patcher = patch.object(api_server, "VULNERABILITY_STATE_FILE", Path(self._tmp.name) / "vuln.json")
        vuln_patcher.start(); self.addCleanup(vuln_patcher.stop)
        self.client = TestClient(app)

    def test_health(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")

    def test_tenant_scoped_token_fails_closed_until_storage_isolated(self):
        os.environ["FAEDRA_API_TOKENS"] = json.dumps({
            "tenant-user": {"token": "tenant-secret", "role": "admin", "tenant_id": "tenant-a"}
        })
        response = self.client.get("/api/scans", headers={"Authorization": "Bearer tenant-secret"})
        self.assertEqual(response.status_code, 501)
        self.assertIn("storage isolation is not implemented", response.json()["detail"])

    def test_read_only_intelligence_endpoints(self):
        old_jobs = dict(api_server.JOBS)
        old_loaded = api_server.HISTORY_LOADED
        try:
            api_server.HISTORY_LOADED = True
            api_server.JOBS.clear()
            api_server.JOBS.update({
                "a": {"id": "a", "status": "completed", "result": {"results": [{
                    "module_name": "recon", "assets": [{"value": "example.test", "type": "domain"}],
                    "findings": [{"title": "Header issue", "module": "headers", "asset": "example.test"}],
                }]}},
                "b": {"id": "b", "status": "completed", "result": {"results": [{
                    "module_name": "recon", "assets": [{"value": "example.test", "type": "domain"}],
                    "findings": [],
                }]}},
            })
            self.assertEqual(self.client.get("/api/diagnostics").status_code, 200)
            graph = self.client.get("/api/intelligence/asset-graph").json()
            self.assertEqual(graph["summary"]["nodes"], 1)
            diff = self.client.get("/api/intelligence/compare/a/b")
            self.assertEqual(diff.status_code, 200)
            self.assertEqual(diff.json()["counts"]["not_observed_in_newer_scan"], 1)
        finally:
            api_server.JOBS.clear()
            api_server.JOBS.update(old_jobs)
            api_server.HISTORY_LOADED = old_loaded

    def test_extended_intelligence_routes(self):
        old_jobs = dict(api_server.JOBS)
        old_loaded = api_server.HISTORY_LOADED
        old_feed = api_server.THREAT_FEED_FILE
        try:
            with tempfile.TemporaryDirectory() as tmp:
                api_server.THREAT_FEED_FILE = Path(tmp) / "threat.json"
                api_server.HISTORY_LOADED = True
                api_server.JOBS.clear()
                api_server.JOBS["scan1"] = {"id": "scan1", "status": "completed", "result": {"results": [{
                    "module_name": "test", "findings": [{"title": "Missing HSTS", "module": "headers", "asset": "example.test", "cve": "CVE-2024-12345"}],
                    "assets": [], "errors": []
                }]}}
                imported = self.client.post("/api/intelligence/threat-feed", json={"payload": [{"cve": "CVE-2024-12345", "kev": True, "epss": 0.8}]})
                self.assertEqual(imported.status_code, 200, imported.text)
                correlated = self.client.get("/api/intelligence/threat-correlation")
                self.assertEqual(correlated.status_code, 200)
                self.assertEqual(correlated.json()["match_count"], 1)
                remediation = self.client.get("/api/intelligence/remediation-plan")
                self.assertEqual(remediation.json()["count"], 1)
                score = self.client.post("/api/intelligence/trust-score", json={"metrics": {
                    "precision": 1, "recall": 1, "evidence_completeness": 1,
                    "reproducibility": 1, "module_test_coverage": 1}})
                self.assertEqual(score.json()["score"], 100.0)
                plugin = self.client.post("/api/plugins/validate", json={"manifest": {
                    "name": "sample_plugin", "version": "1.0.0", "entrypoint": "plugins.sample:run", "capabilities": ["passive_http"]}})
                self.assertEqual(plugin.status_code, 200)
                lab = self.client.get("/api/lab/scenarios")
                self.assertEqual(lab.json()["count"], 3)
        finally:
            api_server.JOBS.clear(); api_server.JOBS.update(old_jobs)
            api_server.HISTORY_LOADED = old_loaded
            api_server.THREAT_FEED_FILE = old_feed

    def test_scan_requires_explicit_authorization(self):
        response = self.client.post("/api/scans", json={
            "target": "example.com", "profile": "quick",
            "authorization_confirmed": False,
            "scope": {"allow": {"hosts": ["example.com"]}},
        })
        self.assertEqual(response.status_code, 400)

    def test_scan_rejects_out_of_scope_target(self):
        response = self.client.post("/api/scans", json={
            "target": "outside.example", "profile": "quick",
            "authorization_confirmed": True,
            "scope": {"allow": {"hosts": ["inside.example"]}},
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn("Scope rejected", response.json()["detail"])


    def test_scan_submission_and_completion_with_mock_engine(self):
        class FakeOrchestrator:
            def __init__(self, config=None):
                pass
            async def run_job(self, **kwargs):
                return ScanJob(
                    target=kwargs["target"], profile=kwargs["profile"],
                    status="completed", scope_summary=kwargs["scope_policy"].summary(),
                )

        with patch("api_server.Orchestrator", FakeOrchestrator):
            response = self.client.post("/api/scans", json={
                "target": "example.com", "profile": "quick",
                "authorization_confirmed": True,
                "scope": {"allow": {"hosts": ["example.com"]}},
            })
            self.assertEqual(response.status_code, 202, response.text)
            job_id = response.json()["id"]
            # TestClient runs the event loop; the mocked engine completes immediately.
            detail = self.client.get(f"/api/scans/{job_id}")
            self.assertEqual(detail.status_code, 200)
            self.assertIn(detail.json()["status"], {"queued", "running", "completed"})
            queued = api_server._job_queue().get(job_id)
            self.assertIsNotNone(queued)
            self.assertIn(queued["state"], {"queued", "running", "succeeded"})

    def test_persisted_running_job_is_marked_interrupted_once(self):
        old_dir = api_server.REPORT_DIR
        old_loaded = api_server.HISTORY_LOADED
        old_jobs = dict(api_server.JOBS)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                api_server.REPORT_DIR = Path(tmp)
                api_server.HISTORY_LOADED = False
                api_server.JOBS.clear()
                job_id = "restart-fixture"
                (Path(tmp) / f"{job_id}.json").write_text(json.dumps({
                    "id": job_id, "status": "running", "created_at": "2026-01-01T00:00:00+00:00"
                }), encoding="utf-8")
                api_server._load_persisted_jobs()
                self.assertEqual(api_server.JOBS[job_id]["status"], "interrupted")
                api_server.JOBS[job_id]["status"] = "completed"
                api_server._load_persisted_jobs()
                self.assertEqual(api_server.JOBS[job_id]["status"], "completed")
        finally:
            api_server.REPORT_DIR = old_dir
            api_server.HISTORY_LOADED = old_loaded
            api_server.JOBS.clear()
            api_server.JOBS.update(old_jobs)

    def test_dev4_to_dev10_api_routes(self):
        evidence = {"finding_id": "f1", "source": "test", "content": "sample", "sha256": __import__("hashlib").sha256(b"sample").hexdigest(), "captured_at": "2026-11-20T00:00:00+00:00"}
        checked = self.client.post("/api/evidence/verify", json={"records": [evidence]})
        self.assertEqual(checked.status_code, 200, checked.text)
        self.assertEqual(checked.json()["integrity_valid"], 1)
        self.assertEqual(self.client.get("/api/intelligence/assets").status_code, 200)
        self.assertEqual(self.client.get("/api/vulnerability-management/summary").status_code, 200)
        self.assertEqual(self.client.post("/api/security/analyst", json={"findings": [{"title": "Test", "severity": "high"}]}).status_code, 200)
        self.assertEqual(self.client.get("/api/security/readiness").status_code, 200)
        self.assertEqual(self.client.get("/api/audit/verify").status_code, 200)
        queue = self.client.get("/api/queue/diagnostics")
        self.assertEqual(queue.status_code, 200, queue.text)
        self.assertEqual(queue.json()["backend"], "sqlite_wal_single_node")

    def test_lifecycle_actor_is_server_derived(self):
        os.environ["FAEDRA_API_TOKENS"] = json.dumps({"analyst-01": {"token": "analyst-secret", "role": "analyst"}})
        response = self.client.post("/api/vulnerability-management/transition", headers={"Authorization": "Bearer analyst-secret"}, json={
            "finding_id": "finding-1", "new_state": "triaged", "actor": "spoofed-admin"
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["lifecycle_history"][-1]["actor"], "analyst-01")
        os.environ.pop("FAEDRA_API_TOKENS", None)

    def test_server_side_rbac_denies_viewer_scan_creation(self):
        os.environ["FAEDRA_API_TOKENS"] = json.dumps({"read-only": {"token": "viewer-secret", "role": "viewer"}})
        response = self.client.post("/api/scans", headers={"Authorization": "Bearer viewer-secret"}, json={
            "target": "example.com", "profile": "quick", "authorization_confirmed": True,
            "scope": {"allow": {"hosts": ["example.com"]}},
        })
        self.assertEqual(response.status_code, 403, response.text)
        feed = self.client.post("/api/intelligence/threat-feed", headers={"Authorization": "Bearer viewer-secret"}, json={"payload": []})
        self.assertEqual(feed.status_code, 403, feed.text)
        os.environ.pop("FAEDRA_API_TOKENS", None)

    def test_self_assessment_module_health_and_report_exports(self):
        health = self.client.get("/api/health/self-assessment")
        self.assertEqual(health.status_code, 200, health.text)
        self.assertIn(health.json()["status"], {"healthy", "degraded"})
        modules = self.client.get("/api/modules/health")
        self.assertEqual(modules.status_code, 200, modules.text)
        self.assertGreater(modules.json()["registered"], 0)
        exported = self.client.post("/api/reports/export", json={"format": "sarif", "findings": [{
            "id": "F-1", "title": "Example", "severity": "high", "module": "test", "asset": "https://example.invalid"
        }]})
        self.assertEqual(exported.status_code, 200, exported.text)
        self.assertEqual(exported.json()["version"], "2.1.0")

    def test_token_authentication(self):
        os.environ["FAEDRA_API_TOKEN"] = "unit-test-token"
        self.assertEqual(self.client.get("/api/modules").status_code, 401)
        self.assertEqual(self.client.get(
            "/api/modules", headers={"Authorization": "Bearer unit-test-token"}
        ).status_code, 200)
        os.environ.pop("FAEDRA_API_TOKEN", None)


if __name__ == "__main__":
    unittest.main()
