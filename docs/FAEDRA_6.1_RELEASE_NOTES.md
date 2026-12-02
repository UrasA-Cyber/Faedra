# Faedra 6.1.0 — Innovation Layer

This release adds working offline-first defensive analytics modules:

- Knowledge Graph for relationships between caller-supplied assets, findings, evidence, and cases.
- Data Trust scoring with explicit component checks and freshness signal.
- Risk Trend projection using least-squares over historical posture values; low-confidence and explicitly non-predictive.
- Scenario Lab to calculate what-if status changes on copies of input findings without mutating originals.
- Workflow definition validator with allowlisted event/action types. It validates only and does not execute.
- Tenant-keyed local SQLite CaseStore, parameterized queries, scoped list/get/status operations.
- Report Studio HTML rendering with escaping of dynamic content.
- Privacy Guard heuristic redaction for common secret, email and IPv4 patterns.
- Local Enterprise API endpoints for graph, trust, forecast, scenario, workflow validation, report rendering, and redaction.


## Verification

- `python -m compileall -q core enterprise_console.py scripts` — passed.
- `pytest -q` — 213 tests passed.
- Two pre-existing DeprecationWarnings remain in `modules/bug_bounty.py`.


## Limitations / release caution

- Enterprise API does not provide authentication/authorization and must remain loopback-only. Do not expose publicly.
- SQLite CaseStore tenant keying is not a substitute for authenticated identity and authorization; application callers must enforce both.
- Data Trust is a record quality heuristic, not a security-risk rating.
- Trend forecasts are simple low-confidence projections and not incident predictions.
- Scenario Lab is hypothetical, local calculation only.
- Workflow definitions are validated but not executed.
- Report redaction is heuristic and needs human review before sharing.
- External integration registry is informational only; no integrations are connected.
