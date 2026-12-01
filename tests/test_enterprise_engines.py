import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from core.evidence_verification import evidence_digest, verify_evidence_record
from core.asset_intelligence import build_asset_intelligence
from core.vulnerability_management import transition_finding, LifecycleError
from core.access_control import Principal, has_permission, resolve_principal
from core.audit_chain import append_event, verify_chain
from core.durable_queue import DurableJobQueue, QueueStateError
from core.tenancy import tenant_context, current_tenant_id, assert_tenant_match, TenantAccessError
from core.security_analyst import analyze_findings

class EnterpriseEngineTests(unittest.TestCase):
    def test_evidence_digest_and_mismatch(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        row = {"finding_id":"f1", "source":"unit-test", "content":"evidence", "sha256":evidence_digest("evidence"), "captured_at":now.isoformat()}
        self.assertEqual(verify_evidence_record(row, now=now)["status"], "integrity_valid")
        row["sha256"] = "0" * 64
        self.assertIn("digest_mismatch", verify_evidence_record(row, now=now)["issues"])

    def test_asset_intelligence_is_passive_and_aggregates(self):
        data = build_asset_intelligence([{"id":"s1", "result":{"results":[{"module_name":"recon", "assets":[{"value":"EXAMPLE.test.", "type":"domain"}], "findings":[{"asset":"example.test", "severity":"high", "cve":"CVE-2024-12345"}]}]}}])
        self.assertEqual(data["summary"]["assets"], 1)
        self.assertEqual(data["assets"][0]["highest_observed_severity"], "high")
        self.assertFalse(data["active_discovery_performed"])

    def test_lifecycle_transition_and_invalid_transition(self):
        row = transition_finding({"finding_id":"f1"}, "triaged", actor="analyst")
        self.assertEqual(row["lifecycle_state"], "triaged")
        with self.assertRaises(LifecycleError): transition_finding(row, "resolved", actor="analyst")

    def test_rbac_permissions(self):
        self.assertTrue(has_permission(Principal("a", "analyst"), "scan:create"))
        self.assertFalse(has_permission(Principal("v", "viewer"), "scan:create"))

    def test_audit_chain_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            append_event(path, actor="test", action="create", resource="job")
            self.assertTrue(verify_chain(path)["valid"])
            row = json.loads(path.read_text())
            row["action"] = "tampered"
            path.write_text(json.dumps(row) + "\n")
            self.assertFalse(verify_chain(path)["valid"])
            with self.assertRaisesRegex(ValueError, "invalid audit journal"):
                append_event(path, actor="test", action="after-tamper", resource="job")

    def test_audit_chain_checks_sequence_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            append_event(path, actor="test", action="create", resource="job")
            row = json.loads(path.read_text())
            row["sequence"] = 7
            row.pop("event_hash")
            from core.audit_chain import _canonical
            import hashlib
            row["event_hash"] = hashlib.sha256(_canonical(row)).hexdigest()
            path.write_text(json.dumps(row) + "\n")
            self.assertEqual(verify_chain(path)["error"], "sequence_mismatch_at_line_1")

    def test_invalid_digest_format_is_not_integrity_valid(self):
        row = {"finding_id":"f1", "source":"unit-test", "content":"evidence", "sha256":"not-a-hash", "captured_at":"2026-01-01T00:00:00+00:00"}
        result = verify_evidence_record(row, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(result["status"], "integrity_invalid")
        self.assertIn("digest_invalid_format", result["issues"])

    def test_durable_queue_atomic_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = DurableJobQueue(Path(tmp) / "jobs.sqlite")
            first = queue.enqueue({"target":"lab.local"}, "key-1")
            same = queue.enqueue({"target":"different"}, "key-1")
            self.assertEqual(first["id"], same["id"])
            claimed = queue.claim("worker-1")
            self.assertEqual(claimed["state"], "running")
            self.assertEqual(queue.transition(first["id"], "succeeded", {"ok":True})["state"], "succeeded")
            with self.assertRaises(QueueStateError): queue.transition(first["id"], "running")

    def test_durable_queue_recovers_interrupted_worker_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = DurableJobQueue(Path(tmp) / "jobs.sqlite")
            job = queue.enqueue({"target":"lab.local"})
            queue.start(job["id"], "worker-crashed")
            self.assertEqual(queue.recover_interrupted(), 1)
            recovered = queue.get(job["id"])
            self.assertEqual(recovered["state"], "failed")
            self.assertIsNone(recovered["worker_id"])
            self.assertEqual(recovered["result"]["reason"], "worker_process_interrupted")

    def test_durable_queue_can_fail_before_worker_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = DurableJobQueue(Path(tmp) / "jobs.sqlite")
            job = queue.enqueue({"target":"lab.local"})
            failed = queue.transition(job["id"], "failed", {"reason":"startup"})
            self.assertEqual(failed["state"], "failed")
            self.assertEqual(failed["result"], {"reason":"startup"})

    def test_tenant_context_requires_membership_and_clears(self):
        with self.assertRaises(TenantAccessError):
            with tenant_context("t1", subject="u1", memberships=[]): pass
        with tenant_context("t1", subject="u1", memberships=[("u1", "t1")]):
            self.assertEqual(current_tenant_id(), "t1")
            assert_tenant_match("t1")
            with self.assertRaises(TenantAccessError): assert_tenant_match("t2")
        with self.assertRaises(TenantAccessError): current_tenant_id()

    def test_local_analyst_never_claims_exploitability(self):
        result = analyze_findings([{"title":"Test", "severity":"high", "status":"unverified"}])
        self.assertEqual(result["mode"], "local_evidence_grounded")
        self.assertIn("exploitability", " ".join(result["limitations"]).lower())

if __name__ == "__main__": unittest.main()
