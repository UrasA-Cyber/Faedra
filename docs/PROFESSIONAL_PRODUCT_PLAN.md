# Faedra — Professional Product Plan & Release Gates

## Product position
Faedra is a modular, scope-aware assessment and defensive evidence management platform. Its differentiator should be **transparent, reproducible assessment records**, not a claim to out-scan established vendors.

## Product pillars

1. **Evidence provenance** — source, timestamp, digest, collection method, confidence, and reviewer state are clearly separated.
2. **Explainable risk** — technical score, owner-provided context, and the resulting prioritization remain individually visible.
3. **Assessment history** — snapshots show added, removed, and changed records; disappearance is not auto-treated as remediation.
4. **Executive posture** — severity, lifecycle, evidence coverage, verification, overdue advisory SLA, and duplicates are summarized offline.
5. **Policy and scope governance** — assessment scope is explicit, auditable, and reviewed before execution; default-deny for unknown scope.
6. **Tenant and identity safety** — tenant membership is established server-side; cross-tenant data access is denied and tested.
7. **Privacy by design** — redact secrets and personal data from exports, provide retention controls, and warn before sharing.
8. **Operational resilience** — health checks, structured logs, queue visibility, migration/backup procedures, and reproducible releases.
9. **Accessible reporting** — clear language, machine-readable exports, consistent timestamps, and limitations in every report.
10. **Quality gates** — unit/integration tests, dependency review, static checks, secret scanning, and release checklist.

## Differentiators to validate (not market as unique until competitor research confirms)

- Evidence-confidence coverage indicator with visible missing-evidence warnings.
- Contextual risk explanation that displays the technical score and each context factor separately.
- Snapshot change log that avoids equating missing findings with resolved findings.
- Offline executive posture pack with evidence, verification, overdue dates, and duplicate hygiene.
- Local-first workflow for analysts who need data control.

## Release gate checklist

- [ ] Authorization and scope reviewed by an owner; no default external targets.
- [ ] No secrets or personal data in fixtures, logs, screenshots, or examples.
- [ ] Unit and integration tests pass in a clean environment.
- [ ] Dependency audit and static analysis are reviewed; findings triaged.
- [ ] API authentication, role checks, rate limiting, and audit events reviewed.
- [ ] Tenant isolation tests cover every data access path.
- [ ] Export formats reviewed for sensitive content and correct escaping.
- [ ] Backup, restore, upgrade, and rollback instructions tested.
- [ ] Release notes describe tested behavior and limitations only.
- [ ] A human reviewer signs off before production use.

## Roadmap — order of work

### Foundation (current delivery)
- Business context scoring/SLA overlay (already in this package).
- Offline executive posture summary and snapshot comparison.
- Tests and documentation for interpretation and limitations.

### Next product work
- API integration for posture reports, with strict role checks and tenant scoping.
- A dashboard with trend charts, evidence/verification indicators, and remediation backlog.
- Organization-configurable policies and SLA definitions; no baked-in universal deadlines.
- Structured report templates and export redaction.

### Production-readiness work
- Central identity provider / MFA support, reviewed session management, and role matrix.
- Tenant-isolation integration tests against all persistence layers.
- Signed release artifacts, SBOM, provenance, and reproducible build process.
- Deployment profiles, backups, recovery drills, and upgrade/rollback automation.
- Accessibility and usability testing with analyst and executive roles.

## Market-comparison note

Feature availability changes across vendor editions. Do not claim that a feature is absent from a competitor without verifying the current edition and documentation. Compare independently using a dated matrix and label items as verified, unverified, or not applicable.
