# Faedra 4.1.0-dev1 — Evidence & Safe Execution Foundation

## Included

- Fail-closed safe mode: modules declaring `is_active = True` are skipped when safe mode is enabled. They require an explicitly non-safe assessment to execute.
- Explainable evidence-completeness assessment for correlated findings.
- Job summaries now include evidence quality distribution and finding-status counts.
- HTML and PDF reports include evidence-completeness metrics and an explicit limitation statement.
- Evidence quality is kept separate from severity, confidence, and vulnerability status. It never promotes a finding to `confirmed`.

## Safety and interpretation

Evidence completeness is a record-quality measure, not a vulnerability verdict. The engine performs no network requests, replay, exploit, or target-side verification. `CONFIRMED` remains an evidence-backed finding status and is never assigned by this engine.

Safe mode now blocks all modules that self-identify as active. Review module classifications before choosing non-safe operation; `--safe` is not a substitute for program authorization or scope review.

## Compatibility

Existing finding models and serialized evidence remain unchanged. New summary fields are additive. Existing report generation interfaces remain compatible.
