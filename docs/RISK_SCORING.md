# Faedra Risk Scoring — Development Specification

## Purpose

The risk engine provides deterministic triage ordering for findings already collected by Faedra. It is advisory metadata, not proof of exploitability, a prediction of business loss, or a replacement for CVSS or an organization's risk methodology.

## Inputs

- Declared finding severity.
- Optional CVSS value (normalized to the 0–10 range for scoring).
- Finding confidence (0–1, validated by the Finding model).
- Evidence status (`confirmed`, `potential`, `unverified`, `informational`, `access_restricted`, `false_positive`).

## Scoring model v1.1

When CVSS is present and finite:

`technical_base = (CVSS × 10 × 0.60) + (severity_base × 0.40)`

Otherwise the severity base is used. The technical base is multiplied by finding confidence and an evidence-status factor, then bounded to 0–100.

| Evidence status | Factor |
|---|---:|
| confirmed | 1.00 |
| potential | 0.70 |
| unverified | 0.40 |
| informational | 0.10 |
| access_restricted | 0.00 |
| false_positive | 0.00 |

Non-finite CVSS inputs are ignored and disclosed in `input_warnings`. Finite out-of-range CVSS values are clamped to 0–10 and the clamp is disclosed. False-positive and access-restricted findings remain in the result set for traceability but receive zero risk score.

## Output integration

`Orchestrator._build_summary()` adds:

- `risk_model_version`
- `risk_assessments` (one assessment per finding)
- `findings_by_risk_band`
- `average_risk_score`

The original finding records and severity counts remain intact.

## Known limitations

- Asset criticality, internet exposure, business context, compensating controls, exploit maturity and threat intelligence are not yet included.
- CVSS is accepted as supplied; Faedra does not independently validate the vector or source.
- Scores are not comparable across different model versions without an explicit migration or recalculation policy.
- This engine performs no network activity and does not validate findings.
