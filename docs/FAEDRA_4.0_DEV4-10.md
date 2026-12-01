# Faedra 4.0 — Integrated Dev 4–10 Architecture

**Build:** 4.0.0-dev10
**Engineering policy:** additive changes, preserve existing Python core, authorized-scope use only.

## Delivered components

### Dev 4 — Evidence Verification Engine
`core/evidence_verification.py` validates SHA-256 consistency between supplied evidence bytes and supplied digests, required provenance fields, timezone-aware capture timestamps and configurable freshness. It explicitly does not establish source authenticity, vulnerability existence or exploitability.

### Dev 5 — Asset Intelligence Engine
`core/asset_intelligence.py` normalizes and aggregates assets already present in stored scan results, retaining scan/module provenance, technology/port/tag observations and associated finding/CVE summaries. It performs no active discovery.

### Dev 6 — Vulnerability Management
`core/vulnerability_management.py` provides an explicit state machine (`discovered`, `triaged`, `accepted`, `in_progress`, `resolved`, `reopened`, `false_positive`) and records actor/time/note for each permitted transition. The API persists this in a local JSON file; concurrent multi-node workflow persistence is not claimed.

### Dev 7 — RBAC and tenant foundations
`core/access_control.py` maps server-configured bearer tokens to roles using `FAEDRA_API_TOKENS` JSON. Roles are `viewer`, `analyst`, and `admin`; role claims are never accepted from client-supplied headers or request bodies. The legacy `FAEDRA_API_TOKEN` remains an admin-equivalent compatibility token. `core/tenancy.py` supplies context-scoped membership checks and guaranteed context cleanup. OIDC, MFA, membership persistence and database row-level security are not yet integrated.

Example token map (store in secret management, never commit):

```json
{
  "analyst-01": {"token": "REPLACE_WITH_LONG_RANDOM_SECRET", "role": "analyst", "tenant_id": "tenant-a"},
  "auditor-01": {"token": "REPLACE_WITH_ANOTHER_SECRET", "role": "viewer", "tenant_id": "tenant-a"}
}
```

### Dev 8 — Audit Trail
`core/audit_chain.py` appends JSONL events linked by SHA-256 hashes and exposes full-chain verification. The current local journal is tamper-evident, not immutable against a privileged host administrator. Production requires cross-process serialization, remote append-only/WORM storage, signing/key management and retention policy.

### Dev 9 — Enterprise Infrastructure
`core/durable_queue.py` provides SQLite WAL persistence, idempotent enqueue, atomic state transitions and atomic worker claims. The API records scan lifecycle in this queue. It is a single-node foundation, not a distributed PostgreSQL/Redis/Celery or Kubernetes execution fabric. `/api/security/readiness` evaluates declared deployment configuration; it does not independently attest infrastructure.

### Dev 10 — Security Analyst
`core/security_analyst.py` produces deterministic priority triage grounded only in supplied findings. It does not call a generative AI service, invent missing evidence, prove exploitability or apply remediation. This keeps the interface usable while a governed optional model integration is designed and evaluated.

## API additions

- `POST /api/evidence/verify`
- `GET /api/intelligence/assets`
- `GET /api/vulnerability-management/summary`
- `POST /api/vulnerability-management/transition`
- `GET|POST /api/security/analyst`
- `GET /api/security/readiness`
- `GET /api/audit/verify`
- `GET /api/queue/diagnostics`

All new analysis functions operate on local/supplied records. New functionality does not bypass the existing scope/authorization gates for assessment execution.

## Required production gates

1. Integrate OIDC and MFA with a real identity provider; perform threat-model and authorization tests.
2. Enforce tenant isolation in PostgreSQL using server-validated membership, tenant-aware foreign keys and RLS policies.
3. Move queue execution to a supported distributed broker/worker architecture; test retries, leases, cancellation, worker crashes and idempotency under concurrency.
4. Move audit events to a remote immutable store; add cross-process serialization, signatures, key rotation and retention controls.
5. Add durable multi-user vulnerability records, concurrency-safe transitions and workflow/SLA integration.
6. Add a trusted evidence-signing/attestation model and controlled-lab verification corpus.
7. If an LLM is added, require provider governance, prompt/data isolation, evidence citations, redaction, evaluation and human approval.
8. Run Docker/Kubernetes builds, dependency/secret scans, load tests, backup/restore drills and native client builds in their supported CI environments.

**Release classification:** development build, not production-certified.
