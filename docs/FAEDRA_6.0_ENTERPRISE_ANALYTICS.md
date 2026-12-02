# Faedra 6.0 Enterprise Analytics — Implementation Note

This package adds local-first defensive analytics and governance modules. It does not expand scanning or exploitation functionality.


## Delivered modules
- `core/business_context.py`: owner-supplied context scoring and advisory remediation SLA.
- `core/posture_analytics.py`: offline posture summaries and snapshot comparisons.
- `core/compliance_mapping.py`: keyword-based control-reference suggestions (not certification).
- `core/copilot.py`: deterministic local analyst summary (no LLM/network).
- `core/digital_twin.py`: read-only owner-supplied asset graph (no attack-path inference).
- `core/integration_registry.py`: connector catalog only; connectors are not live.
- `core/privacy.py`: local export text redaction helper.
- `core/enterprise_store.py`: tenant-keyed SQLite local records and membership-checked operations; not production IAM.
- `enterprise_console.py`: offline analytics API. Run `uvicorn enterprise_console:app --host 127.0.0.1 --port 8788`.
- `apps/enterprise/index.html`: self-contained offline dashboard demo with fictional data.

## API routes
`GET /health`, `GET /api/integrations`, `POST /api/posture`, `/api/compliance`, `/api/copilot`, `/api/digital-twin`, `/api/compare`, `/api/redact`.

The API accepts data supplied in request bodies; it does not fetch targets, call connectors, or persist submissions. Keep it loopback-only.


## Important production gaps
This release does **not** provide complete production authentication/SSO/MFA, secure tenant provisioning, durable multi-user persistence for the API, live Jira/Slack/SIEM connectors, a real LLM service, full policy governance, deployment/rollback, or an audited compliance implementation. Those remain production work. The local store's membership provisioning is a development helper and must not be exposed to untrusted users.

## Tests
See `tests/test_enterprise_suite.py` and `tests/test_enterprise_store.py`. Run `pytest -q`.
