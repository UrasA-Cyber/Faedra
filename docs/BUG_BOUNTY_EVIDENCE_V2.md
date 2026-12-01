# Bug Bounty Evidence Layer (v1.4.0)

This release adds evidence-oriented triage to the existing Bug Bounty module.

## Finding statuses

- `confirmed`: reserved for a separately verified issue; the current path probe never assigns it.
- `potential`: possible issue requiring validation.
- `unverified`: evidence is insufficient to establish impact.
- `false_positive`: the observation does not support the reported condition (for example, HTTP 404).
- `informational`: ordinary public resource or redirect observation.
- `access_restricted`: HTTP 401/403; do not describe this as exposed content.

## HTTP path probe behavior

- `/.env` and `/backup` are checked with `HEAD`, not `GET`.
- Other low-impact discovery paths use the existing GET behavior.
- Response metadata is stored in `ModuleResult.raw.http_observations`.
- Response bodies are not stored in the evidence record.
- HTTP 401/403 are classified as `access_restricted` and informational severity.
- HTTP 404 is retained as telemetry but not emitted as a finding.
- HTTP 200 on a sensitive path remains `unverified`; it is not a confirmed vulnerability.
- Duplicate findings are removed by module, asset, title, and evidence URL.

## Important limitation

A status code is not proof of vulnerability. `confirmed` requires an independent, authorized validation step and explicit evidence of security impact. This module intentionally does not perform that validation automatically.

## Tests

Run:

```bash
python -m unittest discover -s tests -v
```
