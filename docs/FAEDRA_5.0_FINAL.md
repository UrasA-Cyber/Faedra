# Faedra 5.0.0 — Final Distribution

**Release class:** final single-node distribution for authorized security research
**Python:** 3.10+
**Default posture:** Safe Mode enabled; explicit scope required for scans.

## What's included

### New capabilities

- `core/diff_engine.py`: canonical diff implementation (`diff_snapshots`, fingerprinting and SQLite WAL `SnapshotStore`).
- `modules/diff_engine.py`: thin Orchestrator/plugin adapter; it builds a scan snapshot from shared context and delegates persistence/comparison to `core.diff_engine.SnapshotStore`. It intentionally contains no second diff algorithm.
- Together, these files provide scan-to-scan changes for assets, ports, endpoints, technologies, JavaScript routes and HTTP status metadata supplied by upstream modules.
- `modules/js_analyzer.py`: in-scope JavaScript collection, route/host discovery, source-map retrieval and redacted credential-like indicators. It never stores candidate secret values.
- `modules/param_miner.py`: passive URL and JavaScript parameter inventory; Wayback CDX and Common Crawl are opt-in through `context.use_wayback_cdx` and `context.use_commoncrawl`.
- `modules/headless_browser.py`: optional Playwright rendering, DOM metadata and in-scope XHR/Fetch/request inventory. Install `requirements-optional.txt` and Chromium separately.
- `modules/takeover_checker.py`: DNS CNAME provider fingerprints. A provider match is a review candidate, never a confirmed takeover.
- `modules/oast_listener.py`: per-finding correlation tokens, safe event ingestion and authenticated `/api/oast/events` callback. An Interactsh server/client or compatible event forwarder must be separately deployed and configured; this package does not silently send data to a public OAST provider.
- `modules/race_condition.py`: bounded HTTP/2 concurrency consistency probe. It is opt-in, blocked in Safe Mode, and limited to idempotent GET/HEAD in this build. Response variance is not proof of a race condition.

### Existing engine improvements

- SQLite WAL, busy timeout, synchronous=NORMAL and asyncio-friendly queue wrappers.
- Local Ollama summarization when `FAEDRA_OLLAMA_MODEL` is set. The endpoint defaults to loopback and summaries never mutate findings.
- WAF fingerprint hints and latency/403/429 circuit breaker for path discovery. Faedra slows/stops; it does not rotate proxies or evade WAF controls.
- Soft-404 similarity helper and cookie allowlist for common WAF/CDN/analytics cookies.
- CSP, Referrer-Policy and Permissions-Policy absence are informational observations, not medium-severity vulnerabilities by themselves.
- Parameter-aware SHA-256 correlation; source observations and evidence remain preserved.
- Optional two-session authorization matrix through explicitly supplied in-scope GET URLs and test-session headers. Similar responses are review signals, not confirmed IDOR.
- PDF actionability table and wrapped finding cells; Markdown report export with sanitized curl templates.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python faedra.py --help
```

Optional browser support:

```bash
pip install -r requirements-optional.txt
playwright install chromium
pip install -r requirements-optional.txt  # also installs HTTP/2 h2 support
```

## Use

```bash
python faedra.py full example.com --profile bugbounty --safe --scope-file config/scope.example.yaml
python faedra.py modules
python faedra.py /help
```

Replace the example target and scope with assets explicitly authorized by the applicable program. A local scope file is not proof of program authorization. `--safe` blocks modules declared active; select an active assessment only when the engagement permits it.

## Optional local Ollama

Set `FAEDRA_OLLAMA_MODEL` to an installed local model name. `FAEDRA_OLLAMA_URL` defaults to `http://127.0.0.1:11434`. Non-loopback endpoints are rejected by default. If Ollama is absent, deterministic analysis continues.

## OAST callback

The OAST registry creates per-finding correlation tokens and accepts known tokens at the authenticated `POST /api/oast/events` endpoint. A compatible collector must forward `{token, protocol, source}` to that endpoint using the Faedra API bearer token. Unknown tokens are rejected. Interactions are evidence of an out-of-band callback only; they do not automatically set a finding to `confirmed`.

## Reports

HTML and PDF remain supported. `generate_markdown_report(job, output_dir)` creates a human-reviewable Markdown draft with a sanitized curl template when request metadata is available. Authorization headers, cookies and API-key headers are deliberately omitted from generated curl commands.

## Important boundaries

- This is a single-node release. SQLite is not a distributed queue; multi-tenant PostgreSQL/RLS, OIDC/MFA, distributed HA workers and remote WORM audit storage are not part of 5.0.0.
- Playwright is optional and requires a separately installed browser binary.
- Interactsh server/client infrastructure is not bundled; configure a trusted self-hosted collector.
- Takeover, soft-404, WAF, IDOR, OAST and race-condition signals require human validation. No zero-false-positive guarantee is made.
- Race-condition automation is deliberately limited to idempotent requests in this release; state-changing payment, wallet, coupon or account actions are not replayed automatically.
- Flutter source version is updated, but native Android/iOS/Windows/macOS/Linux release binaries must be built and signed on their respective native toolchains. This archive does not claim those binaries were built.
- No public target was scanned during release validation.

## Release validation performed

See `BUILD_VALIDATION.json` for the exact test count and checks run in the build environment. The ZIP is generated without runtime reports, logs, secrets, caches, virtual environments or Git metadata.
