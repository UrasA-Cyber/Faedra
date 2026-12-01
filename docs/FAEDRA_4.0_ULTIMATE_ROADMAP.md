# FAEDRA 4.0 ULTIMATE — Engineering Roadmap

**Maintainer:** Uras AKAS | urasakas.com
**Baseline:** Faedra 3.1.1 Hardened
**Release policy:** Incremental evolution; preserve working 3.1.1 behavior.

## Engineering principles

1. Preserve the existing Python core and public interfaces unless a measured defect requires change.
2. Add new capabilities behind explicit interfaces and configuration.
3. Every feature must have unit and integration tests appropriate to its behavior.
4. Never describe a placeholder, mock, unbuilt client, or unexecuted integration as complete.
5. Network assessment must remain authorization- and scope-gated; use controlled lab fixtures for validation.
6. Risk and AI outputs are advisory and must retain links to their underlying evidence.

## Target architecture

- **Core Engine:** orchestrator, intelligence, evidence, risk scoring, policy.
- **Security Modules:** web/API/cloud/container configuration assessment, asset intelligence.
- **AI Engine:** evidence-grounded analyst, finding correlation, remediation recommendations.
- **Enterprise:** identity, RBAC/MFA, audit, monitoring, encrypted storage, backup/recovery.
- **Interfaces:** web console, CLI, desktop and mobile clients.
- **Plugin Ecosystem:** declarative manifests, capability declarations, validation and controlled integration.

The Python core remains the single source of truth. Client applications are interfaces, not independent assessment engines.

## Baseline facts from 3.1.1

- Existing modules include orchestrator, scope policy, intelligence, evidence, reporting, plugin manifest validation and remediation guidance.
- Existing API is a single-operator service with in-process job state persisted through JSON snapshots.
- Existing documentation explicitly states that RBAC, organization tenancy and a durable distributed queue are not implemented.
- Flutter source is present, but native binaries and device builds are not validated in this environment.
- Existing plugin manifests are validated; plugin code is not dynamically loaded or executed.

## Delivery phases

### Phase 0 — Baseline and compatibility
- Preserve a clean 3.1.1 baseline.
- Run existing tests and compile checks.
- Record known limitations and compatibility contracts.

### Phase 1 — Core intelligence and risk
- [x] Add deterministic evidence-aware risk scoring.
- [x] Keep evidence status, confidence and score rationale visible.
- [x] Include per-finding assessments and aggregate risk bands in Orchestrator job summaries.
- [x] Add integration tests for actual scan-summary risk output.
- [x] Add correlation contracts and fixture-based regression tests.
- Do not treat disappearance from a later scan as proof of remediation.

### Phase 2 — Enterprise foundations
- [x] Add server-side configured token-role mapping and permission checks.
- [x] Add tenant-context primitives that validate server-side membership and clear context after use.
- [x] Add hash-linked audit events and verification.
- [x] Add a single-node SQLite WAL durable job-state queue foundation.
- [ ] Complete OIDC/MFA, tenant-aware PostgreSQL RLS, distributed worker recovery and immutable remote audit retention.

### Phase 3 — Security module quality
- Review existing modules for scope enforcement, safe defaults and evidence quality.
- Add passive/configuration-oriented API, cloud and container assessment coverage.
- Validate with synthetic fixtures and isolated, explicitly authorized labs.

### Phase 4 — AI and remediation intelligence
- Ground every AI statement in stored evidence.
- Separate observation, inference and recommendation.
- Require human review for remediation actions.
- Avoid autonomous claims of exploitability.

### Phase 5 — Interfaces and distribution
- Version the API and stabilize client contracts.
- Validate web, CLI and desktop interfaces.
- Build and test each mobile/desktop target on its supported native toolchain.
- Produce signed artifacts and checksums where release infrastructure permits.

### Phase 6 — Release gates
- Unit, integration and security regression suites pass.
- Dependency, secret and license checks complete.
- Docker build and startup smoke test pass.
- Backup restore is tested, not merely documented.
- Known limitations are published in release notes.

## Current implementation status

| Capability | Status |
|---|---|
| 3.1.1 baseline tests | Superseded by current integrated suite (92 tests) |
| Python compile check | Passed |
| 4.0 risk scoring foundation | Implemented; deterministic scoring with evidence/confidence factors |
| Risk scoring in scan summaries | Implemented in dev2; Orchestrator integration tests pass |
| CVSS non-finite input handling | Implemented in dev2; invalid numeric inputs are ignored and disclosed |
| Enterprise RBAC / tenancy | RBAC token mapping and tenant-context primitives implemented; OIDC/MFA and tenant database enforcement remain open |
| Durable distributed queue | SQLite WAL single-node queue foundation implemented; distributed backend remains open |
| Tamper-evident audit chain | Local hash-linked JSONL journal implemented; remote immutability and multi-process locking remain open |
| Native client release builds | Not validated |
| Production deployment | Not validated |

This roadmap is a target, not a claim that all listed capabilities are already implemented.


## Integrated Dev 4–10 implementation status (4.0.0-dev10)

| Stage | Delivered foundation | Remaining production gate |
|---|---|---|
| Dev 4 — Evidence Verification | Offline SHA-256 integrity, provenance, timestamp and freshness checks | Trusted evidence signing, external source attestation and controlled-lab validation |
| Dev 5 — Asset Intelligence | Passive aggregation, normalization, scan provenance, finding/CVE association | Durable asset database, ownership/criticality workflow and authorized discovery validation |
| Dev 6 — Vulnerability Management | Lifecycle state machine and transition history | Multi-user persistence, concurrency controls, SLA/workflow integrations |
| Dev 7 — RBAC / MFA | Server-side token-role mapping, permission checks, tenant context primitives | OIDC, MFA, tenant membership database, PostgreSQL RLS and security review |
| Dev 8 — Audit Trail | Hash-linked append-only JSONL journal and tamper detection | Cross-process append serialization, immutable remote storage, retention/signing policy |
| Dev 9 — Enterprise Infrastructure | SQLite WAL durable queue foundation and readiness evaluator | PostgreSQL/Redis distributed workers, HA, backup/restore drills, Kubernetes validation |
| Dev 10 — Security Analyst | Deterministic local evidence-grounded triage and priority queue | Optional governed LLM provider, prompt/data controls, eval corpus and human review |

This integrated development build is **not a production-certified enterprise deployment**. The readiness endpoint evaluates declared environment settings and explicitly warns that declarations are not independent verification. No active target interaction is performed by the new intelligence/verification components.
