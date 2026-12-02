# Faedra 10.0.0 — Defensive Security Platform

**Product owner / project attribution:** Uras AKAS | https://urasakas.com  
**Release channel:** source distribution  
**Security posture:** offline-first, scope-enforced, evidence-aware

## 10.0 additions in this source release

- Offline dependency inventory for Python requirements, npm manifests/lockfiles, Poetry/uv lockfiles, Cargo.lock and Go sum files.
- CycloneDX 1.5 and SPDX 2.3 JSON SBOM generation.
- Offline advisory matching against an operator-supplied JSON feed. Exact-version matching works without optional packages; range matching uses `packaging` when installed.
- Explicit unresolved-version reporting; unresolved declarations are never silently treated as safe or vulnerable.
- Evidence-aware finding lifecycle helpers. A finding cannot be marked confirmed without evidence and an authorized analyst decision.
- Syntax-aware Python AST indicators for dynamic code execution, unsafe YAML loading, shell-enabled subprocess calls and disabled TLS verification.
- New tests for inventory, SBOM, advisory matching and finding lifecycle safeguards.

## Commands

```bash
# Static source/configuration review (no project code execution)
python scripts/faedra_project_audit.py ./project --output audit.json

# Offline inventory + CycloneDX SBOM
python scripts/faedra_supply_chain.py ./project --format cyclonedx --output supply-chain.json

# SPDX SBOM
python scripts/faedra_supply_chain.py ./project --format spdx --output supply-chain-spdx.json

# Optional advisory feed: JSON array with package, ecosystem, exact_versions
# or affected_versions, id, severity, summary and references.
python scripts/faedra_supply_chain.py ./project --advisories advisories.json --output supply-chain.json
```

## Advisory feed schema example

```json
[
  {
    "id": "LOCAL-ADVISORY-001",
    "package": "requests",
    "ecosystem": "pypi",
    "exact_versions": ["2.31.0"],
    "severity": "high",
    "summary": "Example operator-supplied advisory",
    "references": ["https://example.invalid/advisory"]
  }
]
```

## Release boundaries — read before production use

Faedra does not find every vulnerability. No security scanner can guarantee that. This release does not claim complete SAST/DAST/IAST, full inter-procedural taint analysis, live CVE/OSV/NVD synchronization, cloud-provider API assessment, authenticated enterprise IAM assessment, production-grade multi-tenant isolation, or automatic remediation. The supply-chain engine only parses supported manifests and matches the advisory records explicitly provided by the operator. The Python AST checks are static indicators, not proof of exploitability. Existing network modules remain governed by explicit scope and safe-mode controls.

The source archive does not include signed native installers, an iOS IPA, Android APK, or a hosted multi-tenant service. Those artifacts require platform-native build and signing environments and deployment-specific security review.

## Verification status

The 10.0 test suite must be run in the target environment with the project's declared dependencies installed. A passing unit suite is not equivalent to an independent penetration test, full coverage claim, or production certification. See `docs/FAEDRA_10.0_VERIFICATION.md` for the release verification record.

## 10.0.0 engineering completion update

The 10.0.0 release line now includes a local self-assessment workflow, independent module-load health reporting, stricter finding-decision authorization, Semgrep and Checkov adapters, a read-only GET DAST baseline, OpenAPI surface comparison, on-demand OSV/CISA KEV/EPSS/NVD/GitHub Advisory connectors, offline attack-path analysis, expanded dependency lockfile parsing, and JSON/CSV/SARIF export.

These additions are bounded adapters and foundations, not a claim of complete multi-language taint analysis, full authenticated browser DAST, cloud-provider API coverage, production HA, or native mobile builds. See `FAEDRA_10.0_COMPLETION.md` and the capability matrix for exact boundaries.
