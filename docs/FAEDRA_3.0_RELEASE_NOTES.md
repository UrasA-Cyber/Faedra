# Faedra 3.0 — Advanced Release

## Upgrade strategy
This release is built by extending the Faedra 2.6.0 Intelligence Plus
source tree and merging the distinct Product Intelligence foundations. Existing
2.6.0 modules, CLI commands, API routes, mobile source, desktop console, and
documentation are retained unless explicitly extended below.

## 3.0 polish (this package)
- Single version string `3.0.0` across CLI, config, API, Flutter client and docs.
- Timezone-aware UTC timestamps (`utc_now`) replace all `datetime.utcnow()` calls.
- FastAPI lifespan handlers replace deprecated `on_event("startup")`.
- Compliance module expanded with broader OWASP Top 10:2021 mapping, CWE hints
  and an operator-facing summary finding.

## Integrated Product Intelligence
- Pipeline Trust Score: measures stored scan evidence/pipeline quality only.
  It is not a security rating for a target.
- Local CSV indicator import and matching: operator-supplied data only;
  no remote threat feed is fetched automatically.
- Advisory remediation helper: recommendations only; no target-side changes.
- Synthetic HTTP classification benchmark: deterministic regression fixtures,
  not real-world vulnerability-detection accuracy.

## Existing Intelligence Plus foundations retained
- Scope policy and authorized-scope checks.
- Orchestrator and plugin SDK.
- Threat feed normalization/correlation for operator-provided CVE/KEV/EPSS data.
- Evidence handling, scan intelligence, remediation plans, Purple Team scenario
  catalogue, and existing API/CLI/desktop/mobile source.

## Security limitations
- This package does not claim that every feature is production-ready.
- External NVD/CISA KEV/EPSS synchronization is not enabled by this merge.
- Android and desktop native binaries are not included; source/build scripts are.
- Remote mobile control requires deployment-specific network and TLS hardening.
- Only run active assessments against explicitly authorized targets.

## Validation
See `BUILD_VALIDATION.json` for the test and compile results recorded by the
build process. Re-run `python -m pytest -q` in the target environment.
