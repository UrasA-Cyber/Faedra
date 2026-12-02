# Faedra 5.2.0 — Professional Posture Analytics

This overlay adds an offline, read-only executive posture reporting capability to the existing Faedra repository.


## New functionality
- Finding summary by severity, lifecycle, and category.
- Verification and evidence coverage, average evidence-confidence indicator, and average supplied score.
- Remediation date hygiene: overdue deadlines and missing deadlines are separate metrics.
- Duplicate-record indicators.
- Added/removed/changed snapshot comparison (removal is not proof of remediation).
- JSON CLI export.

## Verification
- Full existing project test suite passed after these changes.
- New tests: 12 passed (posture analytics + tenancy-context tests).
- CLI smoke test passed on a sample JSON file.
- Python compilation check passed for the new module and CLI.
- Added regression tests for existing tenant-context membership, nested context restoration, and cross-tenant rejection behavior.

Two existing deprecation warnings remain in `modules/bug_bounty.py` and were not changed by this reporting overlay.


## Apply
Copy the overlay's `core`, `tests`, `scripts`, and `docs` directories into the matching repository directories. Review and apply `version-readme-changelog.patch` if you want the README, changelog, and version metadata changes.


## Scope of this delivery
This is a safe defensive reporting extension. It does not add scanning, exploitation, external target selection, network access, or target interaction. The broader Faedra repository still requires its own authorization, scope, deployment, privacy, identity, and security review before production use.

## Faedra 10.0.0 final engineering pass — 2026-12-02

- Corrected Self-Assessment so missing module registries report unmeasured coverage instead of 100%; module load failures affect the health score.
- Extended Python IAST taint propagation across selected string transformations and documented f-string/library boundaries.
- Added selected Active Directory posture observations for delegation, SPNs, adminCount, password expiration and direct privileged group membership.
- Fixed GitHub Advisory CVE lookup to accept provider JSON array responses and validate GHSA/CVE identifiers.
- Extended scheduled threat-intelligence refresh to operator-provided OSV component and GitHub advisory inputs.
- Added optional dependency groups, mobile native-runner CI workflow, release manifest helper and integration setup documentation.
- Validation: 262 tests passed, 13 subtests passed; Python compileall and CLI help checks passed. External provider access, native mobile builds and production HA were not validated in this workspace.
