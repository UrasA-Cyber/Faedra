# Faedra 6.1 Innovation Layer (Offline-First)

This release adds an offline innovation layer for defensive analytics. These components process records supplied by the caller and do not conduct network discovery or target interaction.


## Modules
- `core/knowledge_graph.py`: relationship graph over provided assets, findings, evidence and cases; validates node/relation types and exports JSON.
- `core/data_trust.py`: transparent record quality scoring using provenance, verification, completeness, consistency and age. The score is not a vulnerability risk score.
- `core/risk_forecast.py`: least-squares trend projection from at least three historical values; low confidence and explicit uncertainty warning by design.
- `core/scenario_lab.py`: hypothetical resolution/status changes on copies of supplied findings; does not mutate source records.
- `core/workflow_policy.py`: validates workflow definitions against a narrow event/action allowlist. There is no action executor.
- `core/case_store.py`: local SQLite case CRUD with tenant-keyed queries and parameterized SQL. It is not production identity management; callers must validate tenant identity and authorization before use.
- `core/report_studio.py`: escaped HTML report rendering from supplied records.
- `core/privacy_guard.py`: heuristic text redaction; review exports because pattern-based redaction is not complete.

## API endpoints
Run only on loopback for local use:

`uvicorn enterprise_console:app --host 127.0.0.1 --port 8788`

- `POST /api/knowledge-graph`
- `POST /api/data-trust`
- `POST /api/forecast`
- `POST /api/scenario`
- `POST /api/workflow/validate`
- `POST /api/report-studio` (returns HTML)
- `POST /api/privacy/redact-text`

Previously available 6.0 endpoints remain. API endpoints are offline and accept user-supplied data. The API does not provide authentication or production tenant provisioning; do not expose it on a public interface. SQLite case store is a library module, not exposed by these unauthenticated routes.


## QA
Run `pytest -q`. Innovation layer tests cover graph relations, trust score transparency, trend limits, non-mutating scenario calculations, workflow allowlisting, tenant-keyed SQLite behavior, HTML escaping, redaction, and API smoke tests.
