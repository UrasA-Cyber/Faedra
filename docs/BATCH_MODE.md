# Faedra batch mode (5.0.1)

Batch mode runs multiple concrete, explicitly allowlisted targets in one Python process and one asyncio event loop. Each target has its own Orchestrator/module instances; all workers share a single global HTTP rate limiter. This avoids cross-target mutation of module state while still sharing scheduling and rate control.

## Run from concrete scope entries

```bash
python3 faedra.py full --from-scope config/scope.yaml --profile deep --safe --concurrency 5
```

`--from-scope` reads only concrete entries from `allow.hosts`, `allow.ips`, exact `allow.domains`, and `allow.urls`. Wildcard entries such as `*.example.com` are authorization patterns, not concrete targets; Faedra does not enumerate them or scan the wildcard string. Add approved concrete hosts to `allow.hosts` or use a target file.

## Run from a target file

```bash
python3 faedra.py full --targets-file targets.txt --scope-file config/scope.yaml --profile deep --safe --concurrency 5
```

The target file is UTF-8, one host/IP/origin per line. Blank lines and `#` comments are ignored. Every target is syntax-checked and must pass the supplied scope policy before any job starts. A single out-of-scope entry rejects the batch before scanning.

## Concurrency and Safe Mode

- `--concurrency` controls the maximum number of simultaneous target jobs (1–20; default 5).
- It is not the request rate. All built-in modules using `BaseModule.http_client` share one global `RateLimiter` across all batch workers.
- Default `scan.rate_limit_delay=0.4` gives a nominal ceiling of 2.5 requests/second across the batch; 15% positive jitter spreads requests further apart. Tune only to the program's written limits.
- Safe Mode remains enabled by default. Modules marked active are skipped. The bug-bounty module exposes only its bounded built-in GET path in Safe Mode; external `httpx`, `ffuf` and `nuclei` helpers are skipped. API discovery uses GET requests; GraphQL introspection POST is skipped. Auth/session built-ins use idempotent GET requests. Headless browser blocks non-GET/HEAD/OPTIONS requests in Safe Mode.
- WAF 403/429 responses are not bypassed. Existing circuit-breaker behavior stops the relevant path-discovery sequence.
- External passive intelligence providers (e.g. archive/CT services), DNS lookups and local analysis are not target HTTP traffic and do not represent target request rate.

## Target-aware module prioritization

Batch mode reorders modules already selected by the chosen profile: API labels (`api`, `graphql`, `gateway`, `service`, `np`) prioritize API/parameter/auth analysis; account/payment labels prioritize auth/API/diff; portal labels (`www`, `store`, `web`, `portal`, `app`, `static`) prioritize JavaScript and optional browser analysis. Optional modules such as `headless_browser` and `race_condition` are only appended when explicitly enabled in `config/default.yaml`. Active modules remain blocked in Safe Mode.

## Output

Each target produces its normal JSON/HTML/PDF report. The batch produces `faedra_batch_<timestamp>.json` and `.md` under `data/reports/`, including target statuses, per-target jobs, diff data, and campaign-level similarity clusters. Similarity clusters preserve all per-target observations; they are not proof of a shared root cause and do not merge findings.

Only use concrete targets that are covered by current written authorization and the program's live scope/rules. A local scope file is an operator allowlist, not proof that a bounty program authorizes every listed asset.
