# Faedra Professional Delivery Pack

This delivery pack is a **defensive, offline reporting extension**. It does not scan, connect to, or modify any target.


## Included

- `core/posture_analytics.py`: local aggregation of finding counts, severity/lifecycle/category breakdown, verification coverage, evidence coverage/confidence, available scores, overdue advisory SLAs, and duplicate-record signals.
- `scripts/posture_summary.py`: CLI for creating JSON executive posture summaries and optional snapshot comparison.
- `tests/test_posture_analytics.py`: deterministic tests for aggregation, date handling, duplicates, empty inputs, and snapshot delta.
- `docs/PROFESSIONAL_PRODUCT_PLAN.md`: product-level quality gates and responsible release plan.


## CLI

Input can be a JSON list of findings, or an object containing a `findings` or `items` list.


```bash
python scripts/posture_summary.py ./findings.json
python scripts/posture_summary.py ./current.json --compare ./previous.json --output ./reports/posture-delta.json
```


## Output interpretation

- `verified_findings` only counts records explicitly marked confirmed, verified, or validated.
- Missing remediation dates are reported separately and are **not** counted as overdue.
- Snapshot removals do not prove remediation; they only mean a record was absent from the newer snapshot.
- Scores and evidence confidence are aggregated as supplied; the tool does not independently verify the records.
- Duplicate identity falls back to asset + title/name/type if a stable ID or fingerprint is absent.


## Security and privacy

Use data exports from systems and assessments you are authorized to manage. This helper reads local JSON only, writes an optional report file, and does not make network requests. Review generated summaries before sharing because finding records may contain sensitive system details.
