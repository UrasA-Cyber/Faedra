## 10.0.0 — Defensive Security Platform (2026-12-02)

- Added offline software supply-chain inventory for Python, npm, Poetry/uv, Cargo and Go dependency manifests/lockfiles.
- Added CycloneDX 1.5 and SPDX 2.3 JSON SBOM generation.
- Added offline advisory matching for operator-supplied records, with explicit unresolved-version reporting.
- Added evidence-aware finding lifecycle helpers that require evidence and analyst authorization before confirmation.
- Added syntax-aware Python AST security indicators for dynamic execution, unsafe YAML loading and shell-enabled subprocess calls.
- Added tests, usage documentation, verification gates and release attribution.
- No live vulnerability-feed lookup, complete SAST/DAST, cloud-provider assessment or production multi-tenant guarantee is claimed.

## 7.0.0 - Defensive Security Platform (2026-12-02)

- Added offline Project Audit engine for user-supplied source and configuration files.
- Added bounded CLI and `/api/project-audit` API entry point.
- Added defensive heuristic checks with remediation guidance and explicit limitations.
- Preserved the 6.1.0 innovation and analytics modules.

## 6.1.0 - Innovation Layer (2026-12-02)

- Added offline Knowledge Graph for supplied asset, finding, evidence, and case records.
- Added transparent Data Trust scoring and historical trend projections.
- Added non-mutating Scenario Lab calculations.
- Added safe workflow-definition allowlist validation; no workflow executor.
- Added tenant-keyed SQLite case store library.
- Added escaped HTML Report Studio rendering and heuristic text redaction.
- Added local-only Enterprise API endpoints and tests.
- Documented limitations: local API has no authentication; forecasts are low-confidence trends; privacy redaction is heuristic.

## [5.1.0] - 2026-11-22

### Added
- `--hackerone <URL>` — HackerOne API'sinden dinamik scope çekme
- `core/hackerone_scope.py` — flat + wrapped JSON response parsing, embedded scopes
- `core/command_tracker.py` — komut çalıştırma kaydı ve kanıt zinciri
- `core/module_base.py::TrackedModule` — `explain()` + `_run_tool()` pedagogical base
- Raporunda "Used Commands / Command Executions" tablosu

### Changed
- `safe_mode` kaldırıldı → `ScopeGuard` (sadece HackerOne scope kontrolü)
- `BaseModule.__init__(config)` → `(config, command_tracker=None, scope=None)` (backward-compat)
- `race_condition` artık `teaching_mode` olmadan çalışmıyor

### Removed
- `test_safe_mode_execution.py`
- `config/*.yaml`'daki `safe_mode` alanları

### Fixed
- HackerOne API `KeyError: 'data'` — flat response desteği
- Module constructor signature uyumsuzluğu (5 test)
- `ScanJob` Pydantic mock — `job=None` yerine gerçek kwargs

### Verified
- 161/161 test suite
- 11/11 smoke test (HackerOne `security` programı)
- Gerçek `nmap` localhost taraması → rapora komut + çıktı kaydı

## 5.0.1 — Scope-aware recon and evidence-quality improvements

- Added nested scope-driven external tool catalog with installed-state and policy status across recon, screenshots, JS/URL, parameters, specialized checks, secrets/Git/cloud, CMS, and proxy categories.
- Added `scope-tools` and `recon-report` commands (JSON + Markdown output); opening the scope tool menu generates a scope-gated technology fingerprint report.
- Added single-request technology fingerprinting gated by exact scope, required headers, and program automation policy.
- Added external command audit (argv, exit code, duration) to HTML/PDF reports with common secret argument redaction; batch workers maintain isolated command logs.
- Added a user-confirmed, Nmap TCP connect preset restricted to scope-declared ports; port results are observations, not vulnerabilities.
- Reclassified asset inventory changes (new/missing assets, technology and port deltas) as observations rather than vulnerability findings.
- Separated INFO/UNKNOWN indicators from LOW/MEDIUM/HIGH/CRITICAL finding candidates across CLI and reports; HackerOne drafts no longer promote INFO records into vulnerability sections.
- Added tests for wildcard non-expansion, policy blocking, missing required headers, technology fingerprints, inventory observations, and command redaction.

# Changelog

## 5.0.1 — Trendyol HackerOne policy-restricted preset

- Added an exact-host Trendyol scope file for the four web assets named in the supplied policy; no wildcard subdomains or guessed API hosts are included.
- Added the `trendyol` profile with passive reconnaissance and local inventory/diff/compliance analysis only.
- Added centrally enforced scope-policy controls for module allowlists, mandatory request headers and safe-mode-only programs; explicit module overrides cannot bypass the allowlist.
- Added `FAEDRA_H1_USERNAME` environment handling to generate `X-Bug-Bounty: hackerone-{username}` without hard-coding an account handle.
- Added Turkish CLI usage notes and policy-specific documentation.
- Added regression coverage for header generation/injection rejection, policy enforcement and scope restrictions.
- Fixed the CLI banner's version prefix to satisfy the existing version-consistency test.
- No Trendyol production endpoint was contacted during development or validation.

## 5.0.1 — Batch mode and target-aware orchestration

- Added `full --from-scope <scope.yaml>` and `full --targets-file <targets.txt> --scope-file <scope.yaml>` batch entry points.
- Added bounded `--concurrency` (1–20) for concurrent target jobs in one asyncio event loop.
- All batch workers share a single scope-aware HTTP rate limiter with 15% scheduling jitter; default configuration is 0.4 seconds minimum interval before jitter (nominal ceiling 2.5 requests/second across the batch).
- Added target-aware module prioritization for API, account/payment-critical, portal and general targets. Optional modules are only added when explicitly enabled in `config/default.yaml`.
- Added cross-target similarity clusters while preserving every target's original findings and evidence.
- Safe-mode API discovery now permits GET-only schema discovery but skips GraphQL introspection POST; auth/session built-ins remain idempotent GET-only.
- Bug bounty module now exposes its bounded Safe Mode path (built-in scoped GET probes) instead of being wholly blocked; ProjectDiscovery httpx, ffuf and nuclei helpers are not invoked in Safe Mode.
- Headless browser requests share the global limiter and non-GET/HEAD/OPTIONS page requests are blocked in Safe Mode.
- `--from-scope` only extracts concrete hosts, IPs, exact domains and URL origins. Wildcard patterns are not expanded or sent as targets.
- Batch smoke test ran only against reserved `.example.test` fixtures with an empty module selection; no public program target was scanned.


## 5.0.0 — Final package cleanup

- Confirmed the two `diff_engine.py` files have separate responsibilities: `core/diff_engine.py` owns the diff and snapshot-store implementation; `modules/diff_engine.py` is the Orchestrator adapter that calls the core implementation. No duplicate algorithm was found.
- Documented the core/adapter boundary and added a regression test for the shared `SnapshotStore` import.
- Removed the empty `core/false_positive.py.tmp` artifact from the distribution tree.

## 4.0.0-dev10 — Integrated architecture pass (Dev 4–10)

- Dev 4: offline evidence digest, provenance, timestamp and freshness verification; explicitly does not prove exploitability.
- Dev 5: passive asset intelligence aggregation from persisted scan records; no active discovery.
- Dev 6: finding lifecycle state machine with constrained transitions and history.
- Dev 7: server-side configured token-to-role mapping and permission checks; tenant-context primitives require validated membership. OIDC/MFA integration remains a release gate.
- Dev 8: append-only hash-linked audit journal with integrity verification.
- Dev 9: SQLite durable job-state queue foundation and deployment-readiness gates. This is single-node groundwork, not a distributed production queue.
- Dev 10: deterministic, evidence-grounded local analyst; no external generative AI integration or automated remediation.
- Added API routes for evidence verification, asset intelligence, vulnerability lifecycle, local analyst, readiness and audit verification.
- Follow-up hardening: scope parsing rejects unsupported URL schemes, embedded URL credentials, non-origin URL allowlist entries, and malformed port allowlists.
- Tenant-scoped API tokens now fail closed because the current shared JSON/SQLite persistence layer does not enforce tenant partitioning; documentation no longer implies tenant isolation is active.
- Removed duplicate API route registration and unreachable duplicate error handling.

## 4.0.0-dev3 — Evidence-preserving finding correlation

- Added deterministic finding correlation across modules using normalized asset identity and CVE/title identity.
- Preserved every source finding ID, module, status, evidence item, and reference in correlation output.
- Added explicit status-conflict reporting; correlation does not silently erase conflicting observations.
- Integrated correlated groups into job-summary risk scoring while preserving the raw finding count and severity counts.
- Added regression tests for URL normalization, cross-module duplicates, CVE matching, asset separation, deterministic output, and provenance preservation.
- No claim is made that correlation proves exploitability or resolves conflicting evidence automatically.


## 4.0.0-dev2 — Risk pipeline integration

- Integrated deterministic evidence-aware risk assessment into the Orchestrator job summary.
- Added per-finding risk assessments, risk-band counts, average triage score and risk-model version to scan summaries.
- Kept false-positive and access-restricted findings visible while assigning them zero triage risk.
- Hardened CVSS normalization: non-finite values are ignored and disclosed; out-of-range finite values are clamped with an explicit warning.
- Added Orchestrator integration tests proving risk data is generated from actual job findings.
- Expanded the risk-engine regression suite; all 76 tests pass in the current Python environment.
- This remains a development release; no enterprise identity, tenancy, distributed queue or production deployment claim is made.


## 3.1.1 — Operational hardening

- Added API request IDs and structured request-completion logging.
- Added baseline response security/cache headers and a desktop-console Content Security Policy.
- Prevented internal scan exception messages from being exposed in persisted API job records.
- Added regression tests for request-ID validation and response headers.
- Added an operations hardening guide with explicit production release gates.

## 3.1.0

 — Hardening & Reliability

### Security
- **Validator no longer targets a hard-coded third party.** `faedra_validator.py` shipped with a fixed external target and no scope check; it now requires `--target`, enforces the scope policy, requires `--confirm-authorized`, and only sends HEAD to sensitive paths.
- **Argument-injection guard.** Targets that look like command-line options (e.g. `-oN`) or contain invalid host characters are rejected by `ScopePolicy` before reaching nmap/naabu/httpx; nmap is also invoked with `--`.
- **Scope enforced on every request.** New `make_scoped_client` / `BaseModule.http_client()`: each outbound target request is checked against the scope, rate limited, and written to `data/logs/requests-<job>.jsonl` (audit trail). All active modules use it.
- API: reverse-proxy auth bypass closed (proxy headers without a token are refused), constant-time token compare no longer crashes on non-ASCII, scan concurrency cap (`FAEDRA_MAX_CONCURRENT_SCANS`, default 2), job-id validation, finished task handles pruned.
- `--no-safe` now needs an explicit confirmation on the CLI (`--confirm-authorized` or interactive prompt).
- Gitleaks findings no longer persist plaintext secrets in `raw`.
- Dashboard: HTML-escaped file/target names (stored XSS), path-containment check, CSP + nosniff on served reports.
- Notification errors are redacted so bot tokens / webhook URLs cannot leak into logs.

### Bug fixes
- `container_config` called an undefined `_run_nikto` → whole module crashed when nikto was installed and `--no-safe` was used. Implemented.
- `benchmark` and `pipeline-trust-score` CLI commands were registered *after* the `__main__` guard and therefore missing when run as a script.
- `httpx` name collision: the Python httpx CLI was mistaken for ProjectDiscovery httpx, yielding zero live hosts. Detection now verifies the binary; an empty external probe falls back to the built-in prober.
- External tools that timed out kept running in the background; they are now killed (`utils/proc.py`). ffuf/gitleaks no longer depend on `/dev/stdout` (works on Windows).
- Telegram alerts failed whenever a title contained `_` or `*` (Markdown parse mode) — removed.
- PDF report crashed/garbled on targets containing `&` or `<`.
- Secret-path probe reported SPA catch-all pages as exposed `.env`/`.git` files; content is now validated.
- Stealth probe built `https://https://…` when the target was a URL.
- JSON report filenames sanitized for URL targets.

### Features
- Per-module time budget (`scan.module_timeout`), skipped/unknown modules recorded in the job summary.
- `scan.extra_headers` (e.g. `X-Bug-Bounty` identification header), `app.operator`, secrets via `FAEDRA_*` env vars, warning on unknown config keys.
- Safe mode uses nmap `-T3`; naabu respects scope ports; ffuf/httpx rate-limited.
- Dockerfile (non-root, loopback default), GitHub Actions CI, `pyproject.toml`, `requirements-dev.txt`.
- 30 new regression tests (66 total); single-version consistency test.

## 3.0.0 — Advanced Release

- Unified version strings across CLI banner, config defaults, Flutter client, API and docs (3.0.0).
- Replaced deprecated `datetime.utcnow()` with timezone-aware `utc_now()` helper across models, orchestrator, reports, inventory and recon.
- Migrated FastAPI from deprecated `@app.on_event("startup")` to modern `lifespan` context manager.
- Strengthened compliance module: broader OWASP Top 10:2021 keyword coverage, CWE hints, per-control severity roll-up and operator summary finding.
- Updated user-agent and default config to FaedraPro/3.0.
- Kept Safe Mode default, explicit authorization confirmation and scope allowlists unchanged.

### Module upgrades (3.0)

- **pentest 1.5.0** — Expanded sensitive-port risk DB, dangerous service keywords, improved nmap parsing, naabu fallback findings.
- **ai_analysis 1.4.0** — Richer prioritization boosters, category clustering, better remediation suggestions, summary finding.
- **notification 1.3.0** — Discord embeds + Telegram + Slack channels.
- **stealth 1.3.0** — Larger UA pool, Accept-Language rotation, Sec-Fetch headers, connectivity findings.
- **asset_inventory 1.3.0** — Tech/port change detection, run counter, deeper merge of headers/metadata.
- **osint_footprint 1.5.0** — More WAF/CDN signatures, per-header severity, cookie flag checks, informative headers.
- **api_security 1.4.0** — More OpenAPI/Swagger paths, Spring Actuator detection, OIDC discovery.
- **auth_session 1.3.0** — Expanded login path list.
- **cloud_secrets 1.4.0** — Additional high-signal secret patterns (GitLab, Discord, Azure, NPM, SendGrid, etc.).
- **compliance 1.2.0** — OWASP + CWE mapping with operator summary.

## 2.6.0 — Intelligence Plus

- Added operator-supplied offline CVE/KEV/EPSS feed normalization and correlation.
- Added evidence-linked advisory remediation plan generation; no target-side changes are made.
- Added transparent Trust Score calculation with mandatory measured metrics and no score for incomplete inputs.
- Added plugin manifest validation with a restricted capability allowlist; plugins are not executed.
- Added a local-only Purple Team scenario catalogue and JSON fixtures.
- Added protected API endpoints, CLI commands, desktop workbench actions and mobile intelligence controls.
- Added sample feed, benchmark and plugin manifests plus release documentation.
- Verified 31 tests pass; platform-native builds still require platform toolchains.


## 2.5.0 — Security Intelligence & Scan Memory

- Added deterministic scan comparison with added, unchanged and not-observed findings.
- Added read-only asset relationship graph aggregated from persisted scan observations.
- Added service diagnostics summarizing scan states, module errors, stored findings and asset observations.
- Added tests for intelligence calculations and protected API routes.
- Clarified that missing findings in later scans are not proof of remediation.


## 2.4.0 — Desktop Console & Resilient History

- Added a responsive, dark-themed desktop/web operations console served by the local API.
- Added `faedra desktop` to launch the console and open it in the default browser.
- Added scan cancellation endpoint for active in-process jobs.
- Restored persisted scan history on API startup.
- Incomplete scans found after an API restart are marked `interrupted`, never `completed`.
- Scan snapshots now use atomic file replacement to reduce partial JSON writes.
- Kept explicit authorization confirmation, non-empty allowlists, safe-mode default, and token-gated protected API routes.
- Updated API and Flutter app version to 2.4.0.

## 2.3.0

- Added FastAPI client API and Flutter cross-platform client source.
- Added API token authentication and explicit scope checks for scan submission.


## 4.0.0-dev1 — Ultimate foundation

- Preserved the 3.1.1 Python core and existing module interfaces.
- Added deterministic evidence-aware risk scoring in `core/risk_engine.py`.
- Added focused risk scoring tests and the 4.0 Ultimate engineering roadmap.
- This is a development foundation, not a production release; enterprise identity, tenancy, durable queue, audit-chain, and native client release gates remain open.

## 4.0.0-dev10 — reliability hardening follow-up

- Refuse to append audit events when the existing hash chain is malformed, tampered with, or has a broken sequence; audit verification now checks record type and sequence continuity.
- Treat malformed evidence digests as integrity failures instead of allowing them to appear valid.
- Make durable queue transitions rollback-safe, clear worker ownership on terminal/retry transitions, preserve prior results when a transition omits a replacement, and permit a queued job to fail before worker startup.
- Recover queue rows left in `running` after an API process restart as failed/interrupted rather than leaving stale running ownership behind.
- Do not execute scans when durable enqueue or worker startup fails; return/record a failure instead of continuing outside the durable job lifecycle.
- Report scans with failed or skipped modules as `partial` (and empty executions as `failed`) rather than incorrectly reporting every run as `completed`.
- Parse HTTP Bearer authentication schemes case-insensitively.
- Added regression coverage for audit tampering/sequence, digest format, queue recovery and transition semantics, and Bearer header casing.

### Final hardening pass (single-session maintenance)
- External tool execution now drains stdout/stderr continuously while retaining only a bounded prefix, validates argv/timeout/output limits, and terminates POSIX process groups on timeout or cancellation.
- Scope configuration now rejects non-string entries, host entries containing ports/paths, and malformed domain patterns instead of silently coercing values.
- Added regression coverage for bounded process output, invalid process arguments, and malformed scope configuration.

## 4.1.0-dev1 — Evidence quality and fail-closed safe execution

- Safe mode now skips modules declaring themselves active instead of relying on undocumented per-module reduced behavior.
- Added an explainable, offline evidence-completeness engine with explicit limitations.
- Added evidence-quality distributions and finding-status counts to scan summaries.
- Added evidence-quality summaries to HTML and PDF reports.
- Kept evidence completeness separate from severity, confidence, and vulnerability status; no automatic confirmation or severity changes.
- Added regression coverage for safe-mode module gating, evidence-quality immutability, and summary integration.

## 4.1.0-dev1 — Integrated evidence, safe execution and triage pass

- Integrated evidence completeness scoring into scan summaries and HTML/PDF reports; score is explicitly separate from severity and exploitability.
- Added offline false-positive triage signals for header-only observations, cookie attribute observations, technology disclosure, unproven management endpoints and generic server errors.
- False-positive triage is explainable and review-only: it never auto-dismisses, downgrades, confirms or mutates a finding.
- Enforced fail-closed safe-mode behavior for modules declared active and retained scope filtering of module outputs.
- Added regression coverage for evidence quality, safe-mode execution and false-positive triage.
- Development build only; enterprise production gates remain open and are listed in BUILD_VALIDATION.json.

## 5.0.0 — Final single-node distribution

- Added scan snapshot diffing, JavaScript/source-map analysis, passive parameter mining, optional Playwright SPA inventory, CNAME takeover review, OAST correlation/event ingestion and bounded HTTP/2 concurrency review.
- Added parameter-aware finding fingerprints, WAF/CDN cookie allowlisting, informational calibration for CSP/Referrer/Permissions-Policy, soft-404 similarity and latency/rate-limit circuit breaking.
- Added local Ollama summarization, SQLite WAL tuning and asyncio queue wrappers, authorization response comparison, Markdown report export and safer curl reproduction templates.
- Improved PDF actionable summary and wrapped finding cells; added OAST integration and final distribution documentation.
- Final release is single-node; optional browser and OAST infrastructure require separate installation. Enterprise multi-tenant/HA and native signed binaries are explicitly outside this distribution.
