"""Regression tests for the 3.1 hardening / reliability work."""
import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from typer.testing import CliRunner

import api_server
import faedra
import faedra_validator
from core.config import FaedraConfig, load_config
from core.models import ScanJob
from core.orchestrator import Orchestrator
from core.plugin_base import BaseModule
from core.report import generate_pdf_report
from core.scope import ScopeError, ScopePolicy
from modules.cloud_secrets import CloudSecretsModule
from modules.container_config import ContainerConfigModule
from modules.notification import NotificationModule, _redact
from modules.pentest import PentestModule
from utils.http import OutOfScopeRequest, RateLimiter, make_scoped_client
from utils.proc import ToolTimeout, run_tool


def fast_config(**scan) -> FaedraConfig:
    cfg = FaedraConfig()
    cfg.scan.rate_limit_delay = 0
    cfg.stealth.max_requests_per_second = 0
    cfg.scan.audit_log = False
    for k, v in scan.items():
        setattr(cfg.scan, k, v)
    return cfg


class ScopeHardeningTests(unittest.TestCase):

    def test_h1_username_environment_builds_required_header(self):
        with patch.dict(os.environ, {"FAEDRA_H1_USERNAME": "researcher_1"}):
            cfg = load_config()
        self.assertEqual(cfg.scan.extra_headers.get("X-Bug-Bounty"), "hackerone-researcher_1")

    def test_h1_username_rejects_header_injection(self):
        with patch.dict(os.environ, {"FAEDRA_H1_USERNAME": "good\r\nX-Evil: yes"}):
            with self.assertRaises(ValueError):
                load_config()
    def test_option_like_targets_are_rejected(self):
        for bad in ("-oN", "--script=x", "-iL", "bad host", "a b.com"):
            with self.assertRaises(ScopeError, msg=bad):
                ScopePolicy.for_target(bad)

    def test_normal_targets_still_work(self):
        for ok in ("example.com", "https://a.example.com:8443/x", "10.0.0.5", "[::1]:80"):
            ScopePolicy.for_target(ok)

    def test_scope_never_allows_option_like_value(self):
        policy = ScopePolicy({"allow": {"domains": ["*.example.com"]}})
        self.assertFalse(policy.allows("-oN"))

    def test_rejects_unsupported_schemes_and_url_credentials(self):
        policy = ScopePolicy({"allow": {"hosts": ["example.com"]}})
        self.assertFalse(policy.allows("ftp://example.com/resource"))
        self.assertFalse(policy.allows("https://user:pass@example.com/"))
        with self.assertRaises(ScopeError):
            ScopePolicy.for_target("ftp://example.com")
        with self.assertRaises(ScopeError):
            ScopePolicy.for_target("https://user:pass@example.com")

    def test_allowed_url_entries_must_be_origins(self):
        with self.assertRaises(ScopeError):
            ScopePolicy({"allow": {"urls": ["https://example.com/path"]}})
        with self.assertRaises(ScopeError):
            ScopePolicy({"allow": {"urls": ["https://user@example.com"]}})

    def test_port_allowlist_rejects_ambiguous_types(self):
        for ports in ("443", [True], [0], [65536], []):
            with self.subTest(ports=ports), self.assertRaises(ScopeError):
                ScopePolicy({"allow": {"hosts": ["example.com"], "ports": ports}})


class ScopedClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_blocks_out_of_scope_and_audits(self):
        scope = ScopePolicy({"allow": {"hosts": ["in.example.com"]}})
        seen = []

        def handler(request):
            seen.append(str(request.url))
            return httpx.Response(200, text="ok")

        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.jsonl"
            async with make_scoped_client(fast_config(), scope, audit_path=audit,
                                          transport=httpx.MockTransport(handler)) as client:
                self.assertEqual((await client.get("https://in.example.com/")).status_code, 200)
                with self.assertRaises(OutOfScopeRequest):
                    await client.get("https://evil.example.org/")
                with self.assertRaises(httpx.RequestError):  # must also be catchable as httpx error
                    await client.get("https://other.example.com/")
            rows = [json.loads(line) for line in audit.read_text().splitlines()]
        self.assertEqual(seen, ["https://in.example.com/"])      # nothing out of scope hit the wire
        self.assertEqual([r["allowed"] for r in rows], [True, False, False])

    async def test_rate_limiter_spaces_requests(self):
        limiter = RateLimiter(0.1)
        start = time.monotonic()
        for _ in range(4):
            await limiter.wait()
        self.assertGreaterEqual(time.monotonic() - start, 0.29)

    async def test_extra_headers_are_sent(self):
        cfg = fast_config()
        cfg.scan.extra_headers = {"X-Bug-Bounty": "tester"}
        got = {}

        def handler(request):
            got.update(request.headers)
            return httpx.Response(200)

        scope = ScopePolicy({"allow": {"hosts": ["a.example.com"]}})
        async with make_scoped_client(cfg, scope, transport=httpx.MockTransport(handler)) as client:
            await client.get("https://a.example.com/")
        self.assertEqual(got.get("x-bug-bounty"), "tester")
        self.assertIn("faedra", got.get("user-agent", "").lower())


class RunToolTests(unittest.IsolatedAsyncioTestCase):
    async def test_timeout_kills_process(self):
        start = time.monotonic()
        with self.assertRaises(ToolTimeout):
            await run_tool(["python", "-c", "import time; time.sleep(30)"], timeout=0.5)
        self.assertLess(time.monotonic() - start, 10)

    async def test_captures_output(self):
        rc, out, _ = await run_tool(["python", "-c", "print('hi')"], timeout=10)
        self.assertEqual((rc, out.strip()), (0, "hi"))

    async def test_output_is_bounded_while_child_is_drained(self):
        rc, out, err = await run_tool(
            ["python", "-c", "import sys; sys.stdout.write('x'*200000); sys.stderr.write('y'*200000)"],
            timeout=10, max_output=1024,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(out.encode()), 1024)
        self.assertEqual(len(err.encode()), 1024)

    async def test_invalid_process_arguments_are_rejected(self):
        for args, timeout, cap in (([], 1, 10), (["echo", ""], 1, 10), (["echo"], 0, 10), (["echo"], 1, -1)):
            with self.subTest(args=args, timeout=timeout, cap=cap), self.assertRaises(ValueError):
                await run_tool(args, timeout=timeout, max_output=cap)


class ModuleSafetyTests(unittest.IsolatedAsyncioTestCase):
    async def test_pentest_refuses_out_of_scope_target(self):
        mod = PentestModule(fast_config())
        mod.scope_policy = ScopePolicy({"allow": {"hosts": ["ok.example.com"]}})
        result = await mod.run("not-in-scope.example.org")
        self.assertFalse(result.success)
        self.assertIn("outside", result.errors[0])

    def test_nikto_runner_exists(self):
        # Regression: the method was called but never defined.
        self.assertTrue(hasattr(ContainerConfigModule, "_run_nikto"))

    def test_secret_masking_and_spa_detection(self):
        self.assertNotIn("supersecretvalue1234", CloudSecretsModule._mask("supersecretvalue1234"))
        html = httpx.Response(200, headers={"content-type": "text/html"}, text="<!doctype html><html>" + "x" * 50)
        env = httpx.Response(200, headers={"content-type": "text/plain"}, text="DB_PASSWORD=abc\nAPI=1\n" * 3)
        self.assertFalse(CloudSecretsModule._looks_like_real_file("/.env", html))
        self.assertTrue(CloudSecretsModule._looks_like_real_file("/.env", env))

    def test_redact_removes_tokens(self):
        err = "failed https://api.telegram.org/bot123456:ABC-def_ghi/sendMessage"
        self.assertNotIn("ABC-def_ghi", _redact(err))
        self.assertNotIn("SECRETHOOK", _redact("x https://h/SECRETHOOK", "https://h/SECRETHOOK"))

    async def test_telegram_has_no_markdown_parse_mode(self):
        cfg = fast_config()
        cfg.notification.telegram_bot_token = "1:abc"
        cfg.notification.telegram_chat_id = "9"
        sent = {}

        class FakeClient:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def post(self, url, json=None):
                sent.update(json)
                return httpx.Response(200)

        with patch("modules.notification.httpx.AsyncClient", FakeClient):
            await NotificationModule(cfg)._send_telegram("title_with_underscores *x*")
        self.assertNotIn("parse_mode", sent)


class _SlowModule(BaseModule):
    name = "slow_test"
    description = "sleeps"

    async def run(self, target, context=None):
        await asyncio.sleep(5)
        return self.create_result(target)


class OrchestratorTests(unittest.IsolatedAsyncioTestCase):
    async def test_module_timeout_is_enforced_and_unknown_modules_reported(self):
        cfg = fast_config(module_timeout=1)
        orch = Orchestrator(cfg)
        orch.modules["slow_test"] = _SlowModule(cfg)
        job = await orch.run_job("example.com", module_names=["slow_test", "does_not_exist"])
        self.assertEqual(job.status, "partial")
        self.assertFalse(job.results[0].success)
        self.assertIn("time budget", job.results[0].errors[0])
        self.assertEqual(job.summary["skipped_modules"], ["does_not_exist"])

    async def test_option_like_target_never_reaches_modules(self):
        with self.assertRaises(ScopeError):
            await Orchestrator(fast_config()).run_job("-oN", module_names=[])



class ProgramPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_restricted_scope_blocks_unapproved_modules_and_no_safe(self):
        cfg = fast_config()
        scope = ScopePolicy({"name": "Restricted fixture policy", "policy": {
            "allowed_modules": ["passive_recon"], "safe_mode_only": True
        }, "allow": {"hosts": ["restricted.example"]}})
        cfg.scan.extra_headers = {"X-Bug-Bounty": "hackerone-test"}
        orch = Orchestrator(cfg)
        with self.assertRaises(ScopeError):
            await orch.run_job("restricted.example", module_names=["bug_bounty"], scope_policy=scope)
        cfg.app.safe_mode = False
        with self.assertRaises(ScopeError):
            await orch.run_job("restricted.example", module_names=["passive_recon"], scope_policy=scope)

    async def test_restricted_scope_requires_identification_header(self):
        cfg = fast_config()
        cfg.app.safe_mode = True
        scope = ScopePolicy({"name": "Header-required fixture", "policy": {
            "allowed_modules": ["passive_recon"], "required_headers": ["X-Bug-Bounty"]
        }, "allow": {"hosts": ["restricted.example"]}})
        orch = Orchestrator(cfg)
        with self.assertRaisesRegex(ScopeError, "X-Bug-Bounty"):
            await orch.run_job("restricted.example", module_names=["passive_recon"], scope_policy=scope)

class ValidatorTests(unittest.IsolatedAsyncioTestCase):
    def test_no_hardcoded_third_party_target(self):
        source = Path(faedra_validator.__file__).read_text().lower()
        self.assertNotIn("rockstar", source)
        self.assertEqual(faedra_validator.main(["--target", "example.com"]), 2)  # needs confirmation

    async def test_validate_is_scope_enforced_and_metadata_only(self):
        methods = []

        def handler(request):
            methods.append((request.method, request.url.path))
            return httpx.Response(403 if request.url.path in ("/.env", "/backup") else 200)

        scope = ScopePolicy.for_target("app.example.com")
        client = make_scoped_client(fast_config(), scope, transport=httpx.MockTransport(handler))
        results = await faedra_validator.validate("app.example.com", scope, fast_config(), client=client)
        await client.aclose()
        self.assertTrue(all(m == "HEAD" for m, p in methods if p in ("/.env", "/backup")))
        env = [r for r in results if r["path"] == "/.env"][0]
        self.assertEqual(env["classification"], "access_restricted")
        with self.assertRaises(ScopeError):
            await faedra_validator.validate("other.example.org", scope, fast_config())


class APIHardeningTests(unittest.TestCase):
    def setUp(self):
        os.environ.pop("FAEDRA_API_TOKEN", None)
        self.client = TestClient(api_server.app)

    def tearDown(self):
        os.environ.pop("FAEDRA_API_TOKEN", None)

    def test_proxy_headers_without_token_are_refused(self):
        r = self.client.get("/api/scans", headers={"X-Forwarded-For": "203.0.113.9"})
        self.assertEqual(r.status_code, 503)

    def test_bearer_scheme_is_case_insensitive(self):
        os.environ["FAEDRA_API_TOKEN"] = "secret"
        r = self.client.get("/api/scans", headers={"Authorization": "bEaReR secret"})
        self.assertEqual(r.status_code, 200)

    def test_non_ascii_token_gives_401_not_500(self):
        os.environ["FAEDRA_API_TOKEN"] = "secret"
        r = self.client.get("/api/scans", headers={"Authorization": "Bearer pässwörd".encode("latin-1")})
        self.assertEqual(r.status_code, 401)

    def test_invalid_job_id_is_404(self):
        self.assertEqual(self.client.get("/api/scans/..%2f..%2fetc%2fpasswd").status_code, 404)
        self.assertEqual(self.client.get("/api/scans/not-a-uuid").status_code, 404)

    def test_concurrency_cap(self):
        class Busy:
            def done(self): return False
        body = {"target": "example.com", "authorization_confirmed": True,
                "scope": {"allow": {"domains": ["example.com"]}}}
        with patch.dict(api_server.TASKS, {"a": Busy(), "b": Busy()}, clear=True):
            r = self.client.post("/api/scans", json=body)
        self.assertEqual(r.status_code, 429)


class CLITests(unittest.TestCase):
    def test_all_commands_registered(self):
        names = {c.name or c.callback.__name__ for c in faedra.app.registered_commands}
        for expected in ("benchmark", "pipeline-trust-score", "scope-check", "full", "recon"):
            self.assertIn(expected, names)

    def test_no_safe_requires_confirmation(self):
        result = CliRunner().invoke(faedra.app, ["full", "example.com", "--no-safe"])
        self.assertEqual(result.exit_code, 2)

    def test_option_like_target_exit_code(self):
        result = CliRunner().invoke(faedra.app, ["scope-check", "--", "-oN"])
        self.assertEqual(result.exit_code, 2)

    def test_main_guard_is_last_statement(self):
        tail = Path(faedra.__file__).read_text().rstrip().splitlines()[-2:]
        self.assertEqual(tail, ['if __name__ == "__main__":', "    app()"])


class ConfigAndReportTests(unittest.TestCase):
    def test_env_overrides_secrets(self):
        with patch.dict(os.environ, {"FAEDRA_SLACK_WEBHOOK": "https://hooks.example/x"}):
            cfg = load_config("does-not-exist.yaml")
        self.assertEqual(cfg.notification.slack_webhook, "https://hooks.example/x")
        self.assertTrue(cfg.notification.enabled)

    def test_pdf_report_survives_markup_in_target(self):
        job = ScanJob(target="a&b<c>.example.com", profile="quick", operator="x<y")
        with tempfile.TemporaryDirectory() as tmp:
            path = generate_pdf_report(job, tmp)
            self.assertTrue(path is None or path.exists())



class ToolDetectionTests(unittest.IsolatedAsyncioTestCase):
    def test_python_httpx_cli_is_not_mistaken_for_projectdiscovery(self):
        from utils import tools
        tools._is_projectdiscovery_httpx.cache_clear()

        class P:  # what the Python httpx CLI prints for an unknown flag
            stdout, stderr = "", "Error: No such option: -version"

        with patch("utils.tools.which", return_value="/usr/bin/httpx"), \
             patch("utils.tools.subprocess.run", return_value=P()):
            self.assertFalse(tools.is_available("httpx"))
        tools._is_projectdiscovery_httpx.cache_clear()

        class PD:
            stdout, stderr = "", "[INF] Current Version: v1.6.0\n projectdiscovery.io"

        with patch("utils.tools.which", return_value="/usr/bin/httpx"), \
             patch("utils.tools.subprocess.run", return_value=PD()):
            self.assertTrue(tools.is_available("httpx"))
        tools._is_projectdiscovery_httpx.cache_clear()

    async def test_bug_bounty_falls_back_when_external_probe_is_empty(self):
        from modules.bug_bounty import BugBountyModule
        cfg = fast_config()
        cfg.paths.assets_dir = tempfile.mkdtemp()
        mod = BugBountyModule(cfg)
        mod.scope_policy = ScopePolicy.for_target("app.example.com")

        async def empty(self_, hosts, result):
            return []

        async def builtin(self_, hosts, result):
            return ["app.example.com"]

        with patch("modules.bug_bounty.is_available", lambda n: n == "httpx"), \
             patch.object(BugBountyModule, "_probe_httpx", empty), \
             patch.object(BugBountyModule, "_check_live", builtin), \
             patch.object(BugBountyModule, "_light_path_probe", lambda *a, **k: asyncio.sleep(0)):
            result = await mod.run("app.example.com", context={"assets": []})
        self.assertEqual(result.stats["live_hosts"], 1)



class VersionConsistencyTests(unittest.TestCase):
    def test_single_version_everywhere(self):
        root = Path(__file__).resolve().parent.parent
        version = (root / "VERSION").read_text().strip()
        self.assertEqual(load_config(root / "config" / "default.yaml").app.version, version)
        self.assertEqual(FaedraConfig().app.version, version)
        self.assertEqual(api_server.app.version, version)
        self.assertEqual(TestClient(api_server.app).get("/api/health").json()["version"], version)
        self.assertIn(f"version: {version}+", (root / "apps/faedra_app/pubspec.yaml").read_text())
        self.assertIn(f"v{version}", (root / "faedra.py").read_text())
        self.assertEqual(json.loads((root / "MERGE_MANIFEST.json").read_text())["version"], version)


if __name__ == "__main__":
    unittest.main()


def test_legacy_module_safe_mode_tracks_shared_config():
    from modules.bug_bounty import BugBountyModule
    cfg = fast_config()
    cfg.app.safe_mode = True
    module = BugBountyModule(cfg)
    assert module.safe_mode is True
    module.safe_mode = False
    assert cfg.app.safe_mode is False
    assert module.safe_mode is False
