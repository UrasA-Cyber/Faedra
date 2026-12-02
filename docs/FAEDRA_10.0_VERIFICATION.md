# Faedra 10.0 verification record

## Scope of this record

This record separates source-level changes from tests actually executed in the build environment. Do not interpret unexecuted checks as passed.

## Added checks

- Dependency manifest parsing and normalization.
- CycloneDX 1.5 and SPDX 2.3 output shape.
- Offline advisory matching and unresolved-version handling.
- Confirmation requiring evidence and analyst authorization.
- Python AST syntax indicators.

## Required release gates

- [x] Full `python -m pytest -q` suite passes in the working environment (241/241).
- [x] `python -m compileall -q .` passes.
- [ ] `ruff check .` passes or all findings are reviewed and documented.
- [x] CLI help smoke tests for the main CLI and new commands pass.
- [x] PDF/HTML report generation regression tests pass.
- [x] Scope guard and safe-mode regression suite passes.
- [ ] Automated dependency/secret scanner review (scanner not installed; scope-specific configs and runtime data excluded from archive).
- [x] Fresh extraction test passes (241/241 tests and CLI help smoke checks).
- [x] SHA-256 checksum generated and verified with `sha256sum -c`.
- [ ] Native binaries are built and signed on their respective native platforms, if distributed.

## Cryptographic signing

The source release is attributed to **Uras AKAS | urasakas.com**. This attribution is not a cryptographic signature. A verifiable digital signature must be generated with the release owner's private signing key and verified against a separately trusted public key. No private signing key is embedded in this project or archive.

## Execution results in this build workspace

- Full pytest suite: **241/241 collected tests passed** in the working tree and again after fresh ZIP extraction.
- `python -m compileall -q .`: passed.
- CLI help smoke tests for the main CLI, project audit and supply-chain command: passed.
- Supply-chain CLI smoke test against a temporary fixture containing `requirements.txt` and `package.json`: passed; generated CycloneDX JSON with three components.
- Freshly extracted final ZIP: `compileall`, all **241 tests**, main CLI help, all new command help, project audit help, supply-chain help and archive-content exclusion checks passed.
- Version consistency check across `VERSION`, default configuration and API metadata: passed.
- Ruff: not run; Ruff is not installed in this build workspace.
- Isolated self-test coverage: **0/20 built-in modules**. The self-assessment correctly reports `degraded` rather than treating constructor success as functional verification.
- Optional Semgrep/Checkov/Nmap/Nuclei/Gitleaks/Trivy binaries: not installed; adapters report unavailable instead of claiming scans ran.
- Native Android/iOS binaries and cryptographic release signature: not generated; native toolchains and the release owner's private key were not supplied.


## Latest additions

See `FAEDRA_10.0_COMPLETION.md` for the engineering additions in this source update and the exact remaining limitations.
