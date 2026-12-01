# Faedra 5.0.0 — Release readiness and boundaries

**Release:** 5.0.0 final single-node distribution
**Validation record:** `BUILD_VALIDATION.json`

## Validated in the build environment

- Full Python pytest suite and compileall.
- CLI help, module registry, API health and API OAST token ingestion.
- Safe Mode active-module blocking and scope enforcement regressions.
- JavaScript/source-map parsing, parameter extraction, CNAME provider fingerprints, scan snapshot diffing, OAST token matching, WAF/latency helper behavior and authorization-response comparison.
- Markdown/PDF report creation and curl credential redaction.
- Fresh archive extraction and repeated test suite (see final build record).

## Distribution boundaries

This is a complete single-node Python distribution, not a multi-tenant enterprise HA appliance. OIDC/MFA, PostgreSQL row-level tenant isolation, distributed queue workers, remote WORM audit storage and organization-specific operational controls are outside this release.

Playwright requires an installed browser. OAST requires a separately operated Interactsh-compatible collector and callback forwarder. Optional native clients are source-only in this archive; platform binaries and signing must be produced on the native platform.

Race-condition support is a bounded HTTP/2 response-consistency probe for explicitly configured idempotent GET/HEAD requests. It does not automatically replay payment, wallet, coupon or other state-changing actions. CNAME matches, OAST interactions, IDOR response similarity, soft-404 similarity and WAF fingerprints are review signals, not proof of a vulnerability.

## Publishing checklist

- Review `LICENSE`, notices and optional external tool licenses.
- Set `FAEDRA_API_TOKEN` before exposing the API beyond loopback; use TLS and a trusted network boundary.
- Configure an explicit program scope and respect the program's current rules.
- Build and sign native mobile/desktop binaries on their supported native toolchains if those binaries are part of the release.
- Run deployment-specific backup/restore, load, dependency, secret and security tests before enterprise deployment.
