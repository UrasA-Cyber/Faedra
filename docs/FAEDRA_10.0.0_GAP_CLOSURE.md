# Faedra 10.0.0 — Gap-closure engineering notes

Maintainer: **Uras AKAS | urasakas.com**

This document is a factual implementation and verification boundary. A source
adapter, passing mock test, or successful import does not prove a live provider
connection or production readiness.

## Implemented source capabilities

### SAST
- Semgrep adapter with bounded execution, JSON parsing and a local ruleset.
- Starter rules cover Python, JavaScript, TypeScript, Java, C#, Go, PHP and Rust.
- Run: `python faedra.py sast ./my-project`.
- This is not a compiler-grade, whole-program interprocedural taint engine.
  Coverage depends on installed Semgrep edition, language support and rules.

### DAST
- Read-only HTTP baseline supports scoped GET requests, redirects disabled,
  conservative timeouts, sanitized headers and DNS preflight.
- Authenticated browser crawl uses an operator-provisioned Playwright storage
  state, same-origin navigation, GET/HEAD only, cross-origin blocking, service
  workers disabled and preflight-resolved host pinning in Chromium.
- Run: `python faedra.py dast-authenticated urls.txt --scope config/scope.yaml --storage-state private/session.json`.
- No forms are submitted; no mutation, fuzzing, multi-user authorization
  matrix, exploit validation or multi-step business workflow tests are run.
  The HTTP baseline does not pin DNS answers to the connection socket.

### IAST
- Opt-in Python source/sink instrumentation, context-scoped metadata events,
  ASGI middleware and taint propagation through explicitly supported
  `TaintedString` operations.
- Application code must mark untrusted values and instrument sensitive sinks.
  F-string assembly and arbitrary third-party transformations need explicit
  re-marking. No automatic multi-language runtime agents are included.
- Raw request bodies, credentials, cookies and user values are not persisted.

### Threat intelligence
- Live adapters: OSV batch, CISA KEV, FIRST EPSS, NVD CVE API and GitHub
  Advisory Database. The GitHub CVE search path accepts the provider's JSON
  array response and validates identifiers/response shape.
- Local cache supports offline use and reports stale/missing data explicitly.
- Opt-in periodic scheduler refreshes KEV and can refresh EPSS/NVD, OSV and
  GitHub advisories from operator-provided local input files:
  `FAEDRA_INTEL_CVE_FILE`, `FAEDRA_INTEL_COMPONENTS_FILE`,
  `FAEDRA_INTEL_ADVISORY_IDS_FILE`.
- Run once: `python faedra.py intel-refresh --cves cves.txt --components components.json --advisories advisories.txt`.
- Feed freshness, provider rate limits and source schema changes still require
  operational monitoring. No missing feed is interpreted as “not vulnerable”.

### Cloud and identity
- AWS read-only STS/EC2/IAM adapter via boto3 default credentials.
- Azure read-only Resource Manager and role-assignment adapter via
  `DefaultAzureCredential`.
- GCP read-only Cloud Asset resource and IAM policy adapter via Application
  Default Credentials.
- Active Directory read-only user inventory requires verified LDAPS and a
  least-privilege bind account. Selected posture observations cover direct
  privileged `memberOf`, unconstrained delegation flag, password-never-expires,
  `adminCount` and SPNs.
- Run: `python faedra.py cloud-inventory aws|azure|gcp` and
  `python faedra.py ad-inventory`.
- No cloud or directory credentials were supplied for live tenant validation.
  The AD connector does not yet evaluate nested groups, effective ACLs, AD CS,
  trusts or GPOs. Cloud adapters do not calculate complete effective IAM
  permissions across every service.

### Self-assessment
- The report checks required source files, core dependencies, integration
  contracts, scope policy and orchestrator module load status.
- Module coverage is `null` when no registry is supplied, never 100%.
- A module without an isolated `self_test()` remains `unverified`; constructor
  success is not functional verification.
- Current build result: 20 built-in modules registered, 0% isolated module
  self-test coverage, overall status `degraded`.

### Mobile and release integrity
- Flutter source is included. `.github/workflows/mobile-build.yml` compiles an
  Android release APK and an unsigned iOS app on native GitHub-hosted runners.
- This source package does not contain a built APK or IPA. A signed iOS IPA
  requires Apple certificate/provisioning secrets and Xcode export settings.
  Android public distribution requires a maintainer release keystore.
- Ed25519 scripts create and verify a signature only when the maintainer
  supplies a private key and matching public key. No maintainer-trusted key is
  included in this release.

## Still not complete or production-certified

| Area | Exact remaining boundary |
|---|---|
| Compiler-grade SAST | No full cross-function, cross-file, interprocedural engine for all seven languages |
| DAST | No forms, mutation workflows, multi-identity authorization tests or state-machine business logic checks |
| IAST | Python opt-in instrumentation only; no automatic agents for Java/.NET/Node/Go/PHP/Rust |
| Cloud | Provider SDK adapters are implemented; live tenant access, full service coverage and effective-permission evaluation are not verified |
| Active Directory | Selected user-attribute posture analysis only; no nested group/ACL/AD CS/trust/GPO graph |
| Enterprise HA | API execution remains in-process and durable queue defaults to SQLite; no production PostgreSQL/Redis worker/failover architecture |
| Android/iOS | CI build workflow is defined, but this environment did not run Flutter/Android SDK/Xcode; no APK/IPA binary is claimed |
| Release signature | Ed25519 process is available, but no maintainer private key was provided; no trusted signature is claimed |

## Optional dependencies

Install only the required groups:

```bash
pip install -e '.[sast,browser,iac]'
pip install -e '.[cloud-aws]'
pip install -e '.[cloud-azure]'
pip install -e '.[cloud-gcp]'
pip install -e '.[active-directory]'
pip install -e '.[all-integrations]'
```

Detailed setup: `docs/INTEGRATION_SETUP.md`.

## Release validation performed in this workspace

```bash
python -m compileall -q .
python -m pytest -q -o addopts=''
python faedra.py --help
python faedra.py intel-refresh --help
python faedra.py self-assessment
```

Latest local suite: **262 passed, 13 subtests passed**. Self-assessment correctly
returns `degraded` because all 20 built-in modules lack isolated functional
`self_test()` implementations. Optional integrations were contract-tested with
fakes; provider credentials and external native build toolchains were absent.
