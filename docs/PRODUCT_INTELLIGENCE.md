# Faedra Product Intelligence additions

This release adds four deterministic foundations:

- **Trust Score:** transparent score for stored scan-pipeline evidence quality. It is explicitly not a security rating for the target.
- **Threat Intelligence:** user-supplied CSV indicator import and local matching. No remote feeds are fetched implicitly; imported indicators remain local.
- **Remediation Studio:** conservative remediation templates. Advice is never auto-applied.
- **Purple Team Benchmark foundation:** synthetic HTTP classification fixtures for regression testing. This is not a claim of real-world detection accuracy.

## API

- `GET /api/intelligence/trust-score`
- `POST /api/threat-intel/import` with `{"csv_content":"type,value,source\\nip,192.0.2.1,local\\n"}`
- `POST /api/threat-intel/match` with `{"values":["192.0.2.1"]}`
- `POST /api/remediation/advice` with `{"finding":{"title":"Missing HSTS"}}`
- `GET /api/benchmark`

All endpoints require the configured API authentication policy. Threat indicators are user-provided; this release does not claim to sync NVD, CISA KEV, EPSS or other external feeds. The Purple Team Lab remains a safe benchmark foundation; no vulnerable target is launched automatically.
