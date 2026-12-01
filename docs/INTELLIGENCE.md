# Faedra Intelligence — 2.6.0

This release adds three deterministic, read-only intelligence capabilities over persisted scan output.

## API

All endpoints below require the configured bearer token when `FAEDRA_API_TOKEN` is set. They do not initiate target network traffic.

- `GET /api/diagnostics` — scan-state counts, stored finding and asset observations, module error totals.
- `GET /api/intelligence/asset-graph` — deduplicated asset nodes and parent-child edges from stored scan results.
- `GET /api/intelligence/compare/{older_id}/{newer_id}` — compares findings across two completed scans.

## Finding identity and comparison

Finding fingerprints are derived from normalized module, title, asset and CVE fields. Timestamps and evidence payloads are excluded so that repeat observations can be correlated. A finding missing from a newer scan is labelled `not_observed_in_newer_scan`, never `fixed` or `remediated`.

Comparison quality depends on equivalent target scope, scan profile, module coverage and successful execution. A change in any of those may explain a missing observation.

## Asset graph

The graph is a historical aggregation of asset observations already present in scan results. It does not resolve DNS, probe hosts, infer ownership, or scan discovered assets. Edges are emitted only where a stored asset explicitly includes a parent value.

## Diagnostics

Diagnostics report stored-record health only. They are not a target security score and do not establish that a target is secure.

## Planned, not represented as complete

AI analyst, exploit-path simulation, CVE enrichment, dependency/SBOM analysis, cloud posture integrations, CI/CD integrations, multi-user RBAC, scheduler/worker separation, native installers and mobile device validation remain separate release gates. These require dedicated implementation and test evidence.


See [FAEDRA_2.6.0_INTELLIGENCE_PLUS.md](FAEDRA_2.6.0_INTELLIGENCE_PLUS.md) for offline threat correlation, remediation, Trust Score, plugin manifest validation and local lab catalogue.
