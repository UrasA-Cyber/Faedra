# Faedra 10.0.0 — Engineering Completion Update

**Product:** FAEDRA — Intelligent Defensive Security Platform  
**Maintainer:** Uras AKAS | urasakas.com  
**Release line:** 10.0.0 (the release number is intentionally unchanged)

This update closes several concrete engineering gaps in the 10.0.0 source tree. It does not claim that every enterprise capability is complete or that any scanner detects every vulnerability.

## Implemented in this source update

| Area | Delivered | Boundary |
|---|---|---|
| Runtime self-assessment | `core/self_assessment.py`; CLI `self-assessment`; API `GET /api/health/self-assessment` | Local runtime checks plus per-module `self_test()` hooks; modules without isolated tests are marked `unverified`, so overall status remains degraded until tested |
| Module health | Orchestrator records per-module load status and exposes `/api/modules/health`; a failed optional import no longer prevents unrelated modules from loading | Loaded means constructor and interface contract succeeded, not that the module passed a functional self-test; unverified modules are not counted as healthy |
| Finding authorization | Analyst decisions in `core/validation_engine.py` require a server-resolved actor context with an authorized role; boolean authorization flags are no longer accepted as identity | API lifecycle operations continue to use the API's RBAC permission boundary |
| Safe-mode enforcement | Legacy modules now read/write the shared `config.app.safe_mode`; CLI and batch execution propagate the selected mode; `safe_mode_only` policies check the actual safety flag | Safe mode is a conservative profile, not a substitute for explicit scope or written authorization |
| SAST adapter | `core/sast_engine.py`; CLI `sast`; local Semgrep ruleset only | Semgrep CE coverage is ruleset-dependent; interprocedural analysis is not guaranteed; no remote rule download |
| Read-only DAST baseline | `core/dast_engine.py`; CLI `dast-baseline` | Explicit scope, GET-only, redirects disabled, operator-provided auth headers supported, DNS preflight; no exploit payloads, browser journeys or bypasses |
| API schema intelligence | `core/api_schema.py` compares observed method/path pairs with OpenAPI operations | Requires operator-supplied schema and observations; missing observations are not proof of unreachable routes |
| Live vulnerability intelligence | `core/live_intel.py`: OSV batch, CISA KEV, FIRST EPSS, NVD CVE lookup and GitHub Advisory lookup; opt-in scheduler can load operator-supplied CVE/component/advisory files | Provider availability/rate limits apply; scheduler does not discover a complete dependency inventory on its own |
| Supply-chain parsing | Pipfile.lock, npm lockfiles, Poetry/uv/Cargo, Go sum/mod; scoped npm PURLs; Git requirements represented without persisting credential-bearing URLs; malformed advisory schema is surfaced | Inventory is based on supplied files, not proof of deployed dependency state |
| Attack-path analysis | `core/attack_paths.py` graph path prioritization from explicit input nodes/edges | No autonomous identity discovery or exploitability inference; evidence gaps remain visible |
| IaC assessment | `core/iac_security.py`; CLI `iac-scan` via local Checkov | Local files only; no AWS/Azure/GCP control-plane API integration or infrastructure changes |
| IAM policy review | `core/iam_analysis.py`; CLI `iam-audit` for supplied AWS/Azure/GCP JSON exports | Static least-privilege heuristics; not effective-permission evaluation and no live provider API access |
| Report interoperability | `core/report_export.py`; API `POST /api/reports/export`: JSON, CSV, SARIF 2.1.0 | CycloneDX/SPDX SBOM generation remains in supply-chain engine; external schema validation should be part of release CI |

## CLI examples

```bash
# Platform health and module contracts
python faedra.py self-assessment --output data/reports/self-assessment.json

# SAST: ruleset must be local and inside the project root
python faedra.py sast ./application --ruleset ./application/security-rules.yml

# IaC: requires Checkov installed locally
python faedra.py iac-scan ./infrastructure --framework all

# Read-only DAST: every URL must be inside the supplied allowlist
python faedra.py dast-baseline ./urls.txt --scope ./config/scope.yaml

# Attack-path analysis: input JSON contains nodes[] and edges[]
python faedra.py attack-paths ./attack-graph.json

# Offline IAM policy review from provider JSON exports
python faedra.py iam-audit --aws ./aws-iam.json --azure ./azure-roles.json --gcp ./gcp-policy.json
```

## Live intelligence usage

`LiveVulnerabilityIntelligence` is an opt-in Python service. Example:

```python
import asyncio
from core.live_intel import LiveVulnerabilityIntelligence

async def main():
    intel = LiveVulnerabilityIntelligence()
    osv = await intel.osv_batch([
        {"name": "requests", "version": "2.31.0", "ecosystem": "pypi"}
    ])
    kev = await intel.cisa_kev()
    epss = await intel.epss(["CVE-2023-32681"])
    print(osv["status"], kev["status"], epss["status"])

asyncio.run(main())
```

Set `NVD_API_KEY` to use an NVD API key. The cache can be used in offline mode by passing `offline=True`. Provider errors are returned as explicit statuses; they are not treated as a clean bill of health.

## Release validation

- The full automated test suite is run with `pytest -q`.
- `python -m py_compile api_server.py faedra.py core/*.py` validates Python syntax.
- `python faedra.py self-assessment` validates local runtime files, required dependencies and scope-policy smoke behavior; module-specific tests are only counted when an isolated `self_test()` is implemented. Unimplemented tests are reported as `unverified`, not passed.
- `scripts/sign_release.sh` can create and verify an Ed25519 signature when the operator supplies a private key and matching public key through the documented environment variables.

## Still not complete / not production-certified

1. Full multi-language AST + interprocedural taint SAST across Python, JavaScript/TypeScript, Java, C#, Go, PHP and Rust. Semgrep is an adapter, not a home-grown complete compiler-grade engine.
2. Full authenticated DAST with browser automation, user journeys, multi-step business-logic testing, IAST instrumentation, safe active validation and comprehensive API authorization testing.
3. Full production-grade feed synchronization, comprehensive advisory normalization and provider-independent correlation across every OSV/NVD/GHSA/KEV/EPSS record type.
4. Production AWS/Azure/GCP APIs, Kubernetes live posture, full IAM/Active Directory graph ingestion and remediation. Static AWS/Azure/GCP IAM export analysis is present, but it does not compute effective permissions.
5. Full EASM, continuous external monitoring, distributed workers, HA, production PostgreSQL migrations, OIDC lifecycle, tenant isolation certification and load testing.
6. Native desktop installers and signed Android APK / iOS IPA artifacts, device testing and distribution validation. A native-runner CI compile workflow is now defined, but no mobile binary is included in this source package.
7. Independent CycloneDX/SPDX schema validation in CI, signed per-report evidence bundles, and reproducible release attestations.

## Security notes

- Only assess assets explicitly authorized by the owner. Keep the scope allowlist narrow and review it before every run.
- DAST is deliberately GET-only and does not follow redirects. It preflights DNS and rejects non-public resolutions unless the address is explicitly allowlisted. The HTTP client does not pin the preflight IP; use controlled DNS and network egress for high-assurance environments.
- Authentication headers are accepted only from the operator at invocation time and are not copied into results. Do not put secrets in URLs or source-control scope files.
- A finding is not “confirmed” merely because a rule matched or a response header is missing. Analyst confirmation requires evidence and an authenticated privileged actor.
- An SBOM or no-match advisory result is not proof that a deployed system is free of vulnerable components.


## Additional integration update (2026-12-02)

The subsequent integration pass adds `core/cloud_connectors.py` (read-only AWS STS/EC2/IAM, Azure Resource Manager/role assignments, and GCP Cloud Asset/IAM policy inventory), `core/active_directory.py` (LDAPS-only read-only directory inventory), `core/authenticated_dast.py` (same-origin Playwright GET/HEAD crawling with operator-supplied storage state), `core/iast_runtime.py` (explicit Python taint source/sink hooks and ASGI middleware), and `core/intel_scheduler.py` (opt-in KEV refresh with optional EPSS/NVD CVE refresh). It also adds polyglot starter Semgrep rules in `rules/sast/faedra-polyglot.yml`, CLI commands `cloud-inventory`, `ad-inventory`, `dast-authenticated`, `iast-status`, and `intel-refresh`, plus authenticated API integration status endpoints.

These additions are source- and unit-test-validated using fake provider clients where applicable. They are not a claim that external cloud accounts, Active Directory, browser sessions, or provider credentials were available in this environment. Full interprocedural SAST, multi-language automatic IAST, stateful business-workflow DAST, effective-permission graph analysis, distributed production workers, and native signed mobile binaries remain outside the verified boundary. See `docs/FAEDRA_10.0.0_GAP_CLOSURE.md` for operational setup and exact limitations.


## Final engineering pass (2026-12-02)

The latest pass corrected additional implementation and reporting gaps:

- Self-Assessment now reports `module_test_coverage_percent: null` when no module registry is supplied; an empty registry can no longer appear as 100% tested. Orchestrator load failures are included in the score.
- The current local Self-Assessment run registered 20 built-in modules and correctly reported 0% isolated self-test coverage and `degraded`; none of those modules has a functional `self_test()` implementation yet.
- Python IAST taint metadata now survives additional explicit string transformations (`getitem`, case conversion, trimming, replacement, formatting, joins and concatenation). F-string assembly and arbitrary library transformations remain explicit instrumentation boundaries.
- Active Directory inventory now collects selected SPN/adminCount attributes and reports configuration observations for unconstrained delegation, non-expiring passwords, privileged direct group membership and service accounts. This is not a full AD ACL/AD CS/trust graph.
- GitHub Advisory CVE search now accepts and validates the provider's JSON array response; GHSA/CVE identifiers are validated before requests. The periodic scheduler can refresh OSV and GitHub Advisory data when local component/advisory input files are configured.
- Added optional dependency groups, mobile native-runner CI workflow, release manifest helper, integration setup guide and additional tests.

Latest source-tree validation: **262 passed, 13 subtests passed**. Python compilation and CLI command help checks passed. Semgrep, Checkov, ldap3, Azure/GCP SDKs, Flutter, Android SDK, Docker and Xcode were not all available in this workspace; no live provider scan or native mobile binary is claimed. See `docs/FAEDRA_10.0.0_GAP_CLOSURE.md` and `docs/INTEGRATION_SETUP.md`.
