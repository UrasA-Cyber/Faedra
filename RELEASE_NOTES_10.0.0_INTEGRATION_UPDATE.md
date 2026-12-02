# Faedra 10.0.0 — Integration Update

- Polyglot starter Semgrep rules for Python, JavaScript/TypeScript, Java, C#, Go, PHP and Rust.
- Same-origin, read-only authenticated browser DAST using Playwright storage state.
- Explicit Python IAST taint source/sink instrumentation and ASGI middleware.
- Read-only AWS, Azure and GCP cloud resource/IAM inventory adapters.
- Read-only LDAPS Active Directory user inventory.
- Opt-in CISA KEV scheduled refresh with optional EPSS/NVD CVE refresh.
- CLI and API integration status surfaces.
- Added integration tests and operational limitations documentation.

This update does not claim full compiler-grade SAST, full DAST/IAST, production
HA workers, native mobile binaries, or a maintainer-trusted Ed25519 signature.
See docs/FAEDRA_10.0.0_GAP_CLOSURE.md.
