# Faedra Pro 2.6.0 — Intelligence Plus

Author: Uras AKAS | urasakas.com

## Added in this release

- Offline threat-feed import and CVE correlation. The application does not fetch feeds automatically; the operator supplies normalized JSON.
- Advisory remediation plans based on finding titles/descriptions. Recommendations are not applied to target systems.
- Trust Score calculation from five explicit benchmark metrics. A score is withheld when any metric is missing or invalid.
- Plugin manifest validation with an allowlisted capability vocabulary. Plugin code is not imported or executed.
- Purple Team Lab scenario catalogue and local JSON fixtures. The catalogue is not an execution engine and does not contact external targets.
- Desktop Intelligence Workbench for feed import, remediation, threat correlation, trust score and local lab catalogue.
- Flutter mobile Intelligence panel for diagnostics, remediation, threat correlation and local lab catalogue.
- CLI commands for the same workflows.

## CLI

```bash
python faedra.py threat-import examples/threat-feed.sample.json
python faedra.py threat-correlate
python faedra.py remediation-plan
python faedra.py trust-score examples/benchmark-metrics.sample.json
python faedra.py lab-list
python faedra.py plugin-validate examples/plugin.sample.json
```

## API endpoints

- `POST /api/intelligence/threat-feed`
- `GET /api/intelligence/threat-correlation`
- `GET /api/intelligence/remediation-plan`
- `POST /api/intelligence/trust-score`
- `GET /api/lab/scenarios`
- `POST /api/plugins/validate`

All endpoints require the same API authentication policy as other protected routes.

## Threat feed schema

The import accepts a JSON list or an object with `items` or `vulnerabilities`. Each valid record requires a CVE identifier. Optional fields: `kev`, `epss` (0–1), `cvss` (0–10), `vendor`, `product`, `summary`, `source`, `date_added`.

Example:

```json
[
  {"cve":"CVE-2024-12345","kev":true,"epss":0.82,"cvss":9.8,"summary":"Operator-supplied example"}
]
```

## Trust Score inputs

All five normalized metrics are mandatory and must be measured values from 0 to 1: `precision`, `recall`, `evidence_completeness`, `reproducibility`, `module_test_coverage`. This score is a benchmark summary, not a security guarantee.

## Verification

Run `python -m pytest -q`. The release was verified with 31 passing tests. Existing deprecation warnings remain for FastAPI `on_event` and legacy `datetime.utcnow()` calls.

## Platform build status

The Python API, CLI and desktop web console are source-complete for this release. Flutter source was updated, but APK/IPA and native desktop binaries must be built and smoke-tested on the relevant toolchains. Flutter/Dart and Xcode are not available in this build environment. No APK or IPA is claimed as produced.
