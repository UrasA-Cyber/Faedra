from pathlib import Path

from core.recon_catalog import (
    TOOL_CATALOG,
    build_recon_report,
    save_recon_report,
    scope_targets,
    technology_signals,
)
from core.scope import ScopePolicy


def test_scope_targets_do_not_expand_wildcards():
    policy = ScopePolicy({"allow": {"hosts": ["www.example.test"], "domains": ["*.example.test", "example.org"]}})
    assert scope_targets(policy) == ["www.example.test", "example.org"]


def test_policy_prohibited_automated_probe_is_blocked_without_request(tmp_path: Path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "name: strict\nallow:\n  hosts: [www.example.test]\npolicy:\n  automated_testing_prohibited: true\n",
        encoding="utf-8",
    )
    report = build_recon_report(scope, probe=True, headers={})
    assert report["targets"][0]["technology_detection"] == "blocked_by_program_policy"
    assert report["commands_used"] == []
    assert report["findings"] == []


def test_missing_required_header_blocks_probe(tmp_path: Path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "name: header-required\nallow:\n  hosts: [www.example.test]\npolicy:\n  required_headers: [X-Bug-Bounty]\n",
        encoding="utf-8",
    )
    report = build_recon_report(scope, probe=True, headers={})
    assert report["targets"][0]["technology_detection"] == "blocked_missing_required_headers"
    assert report["targets"][0]["missing_headers"] == ["X-Bug-Bounty"]


def test_technology_signals_are_fingerprints_not_findings():
    signals = technology_signals({"Server": "nginx", "X-Powered-By": "Express"}, "<script id='__next_data__'></script>")
    assert "Nginx" in signals
    assert "Express.js" in signals
    assert "Next.js" in signals


def test_catalog_has_nested_categories_and_installation_fields():
    assert len(TOOL_CATALOG) >= 5
    assert all("binary" in tool and "mode" in tool for tools in TOOL_CATALOG.values() for tool in tools)


def test_recon_report_writes_json_and_markdown(tmp_path: Path):
    scope = tmp_path / "scope.yaml"
    scope.write_text("name: sample\nallow:\n  hosts: [www.example.test]\n", encoding="utf-8")
    report = build_recon_report(scope, probe=False)
    path = save_recon_report(report, tmp_path / "reports")
    assert path.exists()
    assert path.with_suffix(".md").exists()
    assert "Used Commands" in path.with_suffix(".md").read_text(encoding="utf-8")


def test_first_run_inventory_is_observation_not_vulnerability(tmp_path: Path):
    import asyncio
    from core.config import load_config
    from modules.asset_inventory import AssetInventoryModule

    config = load_config()
    config.paths.assets_dir = str(tmp_path / "assets")
    module = AssetInventoryModule(config)
    result = asyncio.run(module.run("www.example.test", context={"assets": []}))
    assert result.findings == []
    assert result.raw["observations"][0]["type"] == "new_assets"


def test_command_audit_records_exit_and_redacts_header():
    import asyncio
    from utils.proc import clear_command_audit, get_command_audit, run_tool

    clear_command_audit()
    code, stdout, _ = asyncio.run(run_tool(
        ["python", "-c", "print('ok')", "--header", "Authorization: secret-value"], timeout=10
    ))
    audit = get_command_audit()
    assert code == 0 and "ok" in stdout
    assert audit[-1]["exit_code"] == 0
    assert "secret-value" not in str(audit[-1]["argv"])


def test_command_audit_is_isolated_between_async_batch_workers():
    import asyncio
    from utils.proc import clear_command_audit, get_command_audit, run_tool

    async def worker(message):
        clear_command_audit()
        await run_tool(["python", "-c", f"print('{message}')"], timeout=10)
        return get_command_audit()

    async def run_workers():
        return await asyncio.gather(worker("first"), worker("second"))

    first, second = asyncio.run(run_workers())
    assert len(first) == len(second) == 1
    assert first[0]["argv"][-1] != second[0]["argv"][-1]


def test_single_http_fingerprint_uses_scope_header_and_logs_request(tmp_path: Path, monkeypatch):
    import httpx

    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "name: one-request\nallow:\n  hosts: [www.example.test]\npolicy:\n  required_headers: [X-Bug-Bounty]\n",
        encoding="utf-8",
    )
    captured = {}

    class FakeResponse:
        status_code = 200
        headers = {"Server": "nginx", "Content-Type": "text/html"}
        text = "<html><body>plain page</body></html>"

    class FakeClient:
        def __init__(self, **kwargs):
            captured["headers"] = kwargs.get("headers")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            captured["url"] = url
            captured["calls"] = captured.get("calls", 0) + 1
            return FakeResponse()

    monkeypatch.setattr(httpx, "Client", FakeClient)
    report = build_recon_report(scope, probe=True, headers={"X-Bug-Bounty": "hackerone-test"})
    assert captured["calls"] == 1
    assert captured["headers"]["X-Bug-Bounty"] == "hackerone-test"
    assert report["targets"][0]["technologies"] == ["Nginx", "Server: nginx"]
    assert report["commands_used"][0]["request_count"] == 1


def test_info_indicators_are_separated_from_reportable_finding_candidates(tmp_path: Path):
    from core.models import Finding, ModuleResult, ScanJob, Severity
    from core.report import generate_html_report, generate_markdown_report

    info = Finding(title="Asset discovery hint", module="inventory", asset="www.example.test", severity=Severity.INFO)
    candidate = Finding(title="Potential access control issue", module="auth", asset="www.example.test", severity=Severity.MEDIUM)
    job = ScanJob(target="www.example.test", results=[ModuleResult(module_name="test", target="www.example.test", findings=[info, candidate])])
    html_report = generate_html_report(job, tmp_path)
    html_text = html_report.read_text(encoding="utf-8")
    assert "INFO / UNKNOWN Indicators" in html_text
    assert "LOW / MEDIUM / HIGH / CRITICAL Finding Candidates (1 unique" in html_text
    markdown = generate_markdown_report(job, tmp_path)
    markdown_text = markdown.read_text(encoding="utf-8")
    assert "Asset discovery hint" in markdown_text
    assert "Informational Indicators" in markdown_text


def test_fingerprint_does_not_match_common_words_as_frameworks():
    signals = technology_signals({}, "We react quickly and offer express delivery.")
    assert "React" not in signals
    assert "Express.js" not in signals


def test_invalid_bug_bounty_header_blocks_fingerprint(tmp_path: Path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "name: header-format\nallow:\n  hosts: [www.example.test]\npolicy:\n  required_headers: [X-Bug-Bounty]\n",
        encoding="utf-8",
    )
    report = build_recon_report(scope, probe=True, headers={"X-Bug-Bounty": "wrong-format"})
    assert report["targets"][0]["technology_detection"] == "blocked_invalid_required_headers"
    assert report["commands_used"] == []


def test_http_fingerprint_respects_scope_port_allowlist(tmp_path: Path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "name: non-http-port\nallow:\n  hosts: [www.example.test]\n  ports: [8443]\n",
        encoding="utf-8",
    )
    report = build_recon_report(scope, probe=True, headers={})
    assert report["targets"][0]["technology_detection"] == "blocked_no_http_port_in_scope"
    assert report["commands_used"] == []
