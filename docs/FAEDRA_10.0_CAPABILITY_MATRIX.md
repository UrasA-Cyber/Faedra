# Faedra 10.0 capability and verification matrix

“Implemented” means source code exists. “Verified” means the stated local
checks passed. Neither word implies production certification.

| Capability | Current state | Verification boundary |
|---|---|---|
| Scope enforcement / safe mode | Implemented | Unit and integration tests; safe mode is not authorization |
| Reconnaissance / asset inventory | Implemented | Coverage depends on enabled modules and accessible sources |
| SAST | Semgrep adapter and starter rules for Python, JS/TS, Java, C#, Go, PHP, Rust | Ruleset-bounded; no compiler-grade whole-program interprocedural engine |
| DAST baseline | Scoped, read-only GET checks | DNS preflight and no redirects; DNS answer is not pinned to HTTP socket |
| Authenticated browser DAST | Playwright same-origin GET/HEAD crawl with local storage state | No forms, mutation, multi-user authorization matrix or workflow state-machine testing |
| IAST | Python explicit source/sink instrumentation and ASGI middleware | Manual application instrumentation; no automatic multi-language agents |
| Supply chain / SBOM | Offline manifest inventory and SBOM exports | Supplied files may not represent deployed artifacts; external schema validation remains a release gate |
| Vulnerability intelligence | OSV, CISA KEV, FIRST EPSS, NVD, GitHub Advisory adapters and opt-in scheduler inputs | Cache/freshness and source statuses visible; provider rate limits and live access require deployment checks |
| Attack-path analysis | Evidence-aware graph path analysis from supplied nodes/edges | No autonomous identity discovery or exploitability proof |
| Cloud posture | Read-only AWS/Azure/GCP resource and selected IAM inventory | Optional SDKs and live credentials required; not complete service/effective permission coverage |
| Active Directory | LDAPS user inventory and selected configuration observations | No nested group expansion, effective ACLs, AD CS, trusts or GPO analysis |
| Self-assessment | Runtime contracts, integration imports, dependencies, scope smoke tests, module health | 20 built-in modules currently have no isolated `self_test()`; coverage 0%, status degraded |
| Reports | HTML/PDF/JSON/CSV/SARIF and SBOM formats in existing engines | External SARIF/CycloneDX/SPDX schema validation and signed report attestations remain required |
| Enterprise storage/queue | Local SQLite store and durable queue foundation | API runs jobs in-process; no horizontally scalable PostgreSQL/Redis workers or HA certification |
| Mobile clients | Flutter client and native-runner CI workflow | No local APK/IPA binary generated in this workspace; signing and device tests pending |
| Ed25519 release | Signing and verification scripts | Requires maintainer-controlled keypair; no trusted maintainer signature included |

Faedra cannot guarantee detection of every vulnerability. Detection depends on
scope, permissions, source completeness, runtime state, tool versions, rule
coverage, test data and evidence quality. Publish precision, recall, false
positive rate, coverage and runtime benchmarks before making accuracy claims.
