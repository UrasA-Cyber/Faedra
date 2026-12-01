import tempfile
import unittest
from pathlib import Path

from core.scope import ScopeError, ScopePolicy


class ScopePolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = ScopePolicy({
            "name": "test",
            "allow": {
                "domains": ["example.com", "*.example.com"],
                "hosts": ["special.test"],
                "ips": ["192.0.2.10"],
                "cidrs": ["198.51.100.0/24"],
                "ports": [80, 443],
            },
            "deny": {"hosts": ["admin.example.com"]},
        })

    def test_apex_and_wildcard_subdomain(self):
        self.assertTrue(self.policy.allows("example.com"))
        self.assertTrue(self.policy.allows("api.example.com"))
        self.assertFalse(self.policy.allows("example.net"))

    def test_deny_rules_override_allow(self):
        self.assertFalse(self.policy.allows("admin.example.com"))

    def test_port_allowlist(self):
        self.assertTrue(self.policy.allows("https://api.example.com"))
        self.assertFalse(self.policy.allows("https://api.example.com:8443"))

    def test_ip_and_cidr(self):
        self.assertTrue(self.policy.allows("192.0.2.10"))
        self.assertTrue(self.policy.allows("198.51.100.42"))
        self.assertFalse(self.policy.allows("203.0.113.5"))

    def test_default_scope_is_exact_host(self):
        policy = ScopePolicy.for_target("https://www.example.com")
        self.assertTrue(policy.allows("www.example.com"))
        self.assertFalse(policy.allows("api.example.com"))

    def test_empty_allowlist_rejected(self):
        with self.assertRaises(ScopeError):
            ScopePolicy({"allow": {}})

    def test_scope_entries_reject_non_strings_and_malformed_hosts(self):
        for allow in ({"hosts": [123]}, {"hosts": ["example.com:443"]},
                      {"domains": ["*.bad..example"]}, {"domains": ["https://example.com"]}):
            with self.subTest(allow=allow), self.assertRaises(ScopeError):
                ScopePolicy({"allow": allow})

    def test_target_must_be_in_scope(self):
        with self.assertRaises(ScopeError):
            self.policy.assert_target("outside.invalid")


    def test_program_policy_is_loaded_and_reported(self):
        policy = ScopePolicy({
            "name": "restricted", "allow": {"hosts": ["example.com"]},
            "policy": {"safe_mode_only": True, "required_headers": ["X-Bug-Bounty"],
                       "allowed_modules": ["passive_recon"]},
        })
        self.assertTrue(policy.policy["safe_mode_only"])
        self.assertEqual(policy.policy["allowed_modules"], ["passive_recon"])
        self.assertEqual(policy.summary()["policy"]["required_headers"], ["X-Bug-Bounty"])

    def test_scope_file_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.yaml"
            path.write_text("name: test\nallow:\n  hosts: [example.org]\n", encoding="utf-8")
            loaded = ScopePolicy.from_file(path)
            self.assertTrue(loaded.allows("example.org"))


if __name__ == "__main__":
    unittest.main()
