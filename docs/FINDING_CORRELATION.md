# Finding Correlation Engine

Faedra 4.0-dev3 introduces deterministic, evidence-preserving correlation for repeated findings.

## Identity model

A finding is grouped using a SHA-256 fingerprint over its normalized asset and either its CVE identifier (when present) or normalized title. URL scheme and host are normalized, default ports are removed, fragments are discarded, and distinct paths remain distinct. Module name and evidence text are deliberately excluded so independent modules can corroborate the same issue.

## Provenance and conflicts

Correlation is additive: original `ModuleResult.findings` are not deleted or mutated. Each correlated group retains source finding IDs, source modules, observed statuses, evidence strings, and references. When observations disagree about status, `status_conflict` is set. The representative used for triage is selected deterministically, preferring stronger evidence status, severity, confidence, and evidence availability.

A representative is a triage convenience, not a final adjudication. Conflicting statuses must be reviewed by an analyst. Correlation does not validate evidence, establish exploitability, or prove that two differently worded findings are semantically identical.

## Job summary semantics

- `total_findings`: raw observations, preserving the historical count.
- `correlated_findings`: number of unique correlation groups.
- `duplicate_observations_suppressed`: raw observations minus correlation groups; observations remain available in module results.
- `risk_assessments`: one triage assessment per correlation group, with provenance and conflict metadata.
- `findings_by_severity`: counts raw observations, not correlated groups.

## Limitations

The current identity model is intentionally conservative and may miss semantic duplicates with different titles and no shared CVE. Conversely, shared CVE plus same asset can group vendor-specific observations that require analyst review. Asset criticality, exploitability, reachability, and business impact are not inferred.
