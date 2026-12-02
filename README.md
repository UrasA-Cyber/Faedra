# Faedra

**Modular Security Assessment Framework for Authorized Security Testing**

<p align="center">
&#x20; <strong>Reconnaissance · Asset Intelligence · Vulnerability Analysis · Evidence · Reporting</strong>
</p>

<p align="center">
&#x20; <a href="https://github.com/UrasA-Cyber/Faedra"><img src="https://img.shields.io/badge/Project-Faedra-2563EB?style=for-the-badge" alt="Faedra"></a>
&#x20; <img src="https://img.shields.io/badge/Version-10.0.0-0A7B5E?style=for-the-badge" alt="Version 10.0.0">
&#x20; <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+">
&#x20; <img src="https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge" alt="GPL-3.0">
</p>

<p align="center">
&#x20; <a href="#overview">Overview</a> ·
&#x20; <a href="#features">Features</a> ·
&#x20; <a href="#architecture">Architecture</a> ·
&#x20; <a href="#installation">Installation</a> ·
&#x20; <a href="#usage">Usage</a> ·
&#x20; <a href="#security-model">Security Model</a> ·
&#x20; <a href="#documentation">Documentation</a>
</p>

---

## Overview

**Faedra** is a modular security assessment framework designed to bring multiple stages of an authorized security assessment into a unified workflow.

It combines reconnaissance, asset discovery, web and API security analysis, configuration review, evidence collection, risk prioritization, and report generation through a Python-based engine.

Rather than treating scan output as automatically confirmed vulnerabilities, Faedra focuses on structured observations, evidence quality, scope enforcement, and analyst-oriented triage.

The project also includes a FastAPI service and a Flutter client codebase for desktop and mobile workflows.

### Design principles

- **Scope first:** Assessment activity must be constrained by an explicit authorization policy.
- **Safe by default:** Conservative execution settings are enabled by default.
- **Evidence-driven:** Findings should be supported by recorded evidence and independently reviewed.
- **Modular architecture:** Capabilities are separated into maintainable modules.
- **Operational transparency:** Tool availability, execution status, and assessment limitations should be visible.
- **Reproducibility:** Structured results support comparison, review, and reporting.

> Faedra is an assessment and analysis framework, not a guarantee that a target is secure or that every detected issue is exploitable.

## Features

### Reconnaissance and asset intelligence

- Passive reconnaissance and domain intelligence
- DNS and Certificate Transparency lookups
- WHOIS and historical URL intelligence integrations
- Optional external subdomain enumeration
- Asset inventory and observation tracking
- Detection of newly observed and no-longer-observed assets
- Technology and security-header observations
- WAF/CDN fingerprinting hints

### Web and application security

- HTTP service discovery and endpoint analysis
- Security-header and cookie configuration review
- Login and authentication surface discovery
- Sensitive-path exposure checks
- JavaScript bundle and route analysis
- Source-map route extraction
- OpenAPI and Swagger discovery
- GraphQL introspection checks
- API security observations
- Container and configuration review

### Security testing integrations

Faedra can integrate with external tools when they are installed and available:

| Tool                   | Purpose                         |
| ---------------------- | ------------------------------- |
| Nmap                   | Network and service assessment  |
| Naabu                  | Port discovery fallback         |
| Subfinder              | Subdomain enumeration           |
| Amass                  | Attack-surface discovery        |
| ProjectDiscovery httpx | HTTP probing                    |
| FFUF                   | Content and path discovery      |
| Nuclei                 | Template-based security checks  |
| Gitleaks               | Secret detection                |
| Wafw00f                | WAF fingerprinting              |
| WhatWeb                | Technology identification       |
| Nikto                  | Web server configuration checks |

External tools are optional. Their absence may limit the corresponding module's capabilities.

### Evidence and risk analysis

- Structured finding and evidence models
- Evidence integrity and digest verification
- Finding correlation
- False-positive triage support
- Severity-based prioritization
- CVSS-aware risk scoring
- Confidence and evidence-status factors
- OWASP-oriented classification
- Vulnerability lifecycle support
- Evidence-aware remediation planning

**Important:** Risk scores are prioritization aids. They do not prove exploitability, business impact, or successful remediation.

### Reporting and monitoring

- HTML reports
- PDF reports
- JSON exports
- Local report dashboard
- Persistent asset inventory
- Scan-to-scan comparison
- New and changed observation tracking
- Monitoring workflows
- Notification integrations

### API and client architecture

- FastAPI-based service
- Token-protected API operations
- Role-aware API access
- Asynchronous scan job workflows
- Scan history and result retrieval
- Flutter client source for supported desktop and mobile targets

The Flutter application is provided as source code; platform-specific release builds require the corresponding development toolchains and separate validation.

---

## Architecture

Faedra uses a modular Python architecture. The orchestrator coordinates configured modules, while shared models and services handle scope policy, evidence, findings, and reporting.

```text
                         FAEDRA
                            |
                 +----------+----------+
                 |                     |
                 v                     v
           CLI INTERFACE          FASTAPI SERVICE
                 |                     |
                 +----------+----------+
                            |
                            v
                     ORCHESTRATOR
                            |
          +-----------------+------------------+
          |                 |                  |
          v                 v                  v
     RECONNAISSANCE     ASSET INTELLIGENCE   SECURITY ANALYSIS
          |                 |                  |
          +-----------------+------------------+
                            |
                            v
                     EVIDENCE ENGINE
                            |
                            v
                  FINDING CORRELATION
                            |
                            v
                    RISK PRIORITIZATION
                            |
                            v
                    REPORT GENERATION
                            |
             +--------------+--------------+
             |              |              |
             v              v              v
            HTML           PDF            JSON
                            |
                            v
                      DASHBOARD
```

### Core components

| Component          | Responsibility                                                                      |
| ------------------ | ----------------------------------------------------------------------------------- |
| `core/`            | Shared models, orchestration, scope enforcement, evidence, risk and reporting logic |
| `modules/`         | Reconnaissance, analysis, integrations and security assessment modules              |
| `config/`          | Application defaults and scope policy templates                                     |
| `api_server.py`    | FastAPI service                                                                     |
| `faedra.py`        | Main CLI entry point                                                                |
| `dashboard.py`     | Local report dashboard                                                              |
| `desktop/`         | Desktop-oriented application components                                             |
| `apps/faedra_app/` | Flutter client source                                                               |
| `tests/`           | Automated regression and behavior tests                                             |
| `docs/`            | Technical documentation and architecture notes                                      |
| `utils/`           | Shared utilities and external-tool helpers                                          |

---

## Installation

### Requirements

- Python 3.10 or newer
- pip
- Git
- Linux, macOS, or Windows with a compatible Python environment

Some optional integrations require additional system tools.

### 1. Clone the repository

```bash
git clone https://github.com/UrasA-Cyber/Faedra.git
cd Faedra
```

### 2. Create a virtual environment

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install Python dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Optional integrations

For browser-based analysis and HTTP/2 functionality:

```bash
pip install -r requirements-optional.txt
playwright install chromium
```

Install external security tools separately, according to the features you intend to use.

### 5. Verify the installation

```bash
python faedra.py --help
python faedra.py modules
python faedra.py tools
```

For the Turkish command-line guide:

```bash
python faedra.py /help
```

---

## Usage

Faedra provides both an interactive menu and command-line workflows.

### Interactive mode

```bash
python faedra.py
```

The interactive interface provides access to the main assessment workflows, module discovery, tool status, and reporting features.

### Discover available modules

```bash
python faedra.py modules
```

### Check external tool availability

```bash
python faedra.py tools
```

### Configure an authorized scope

Start with the example policy:

```bash
cp config/scope.example.yaml config/scope.yaml
```

Edit `config/scope.yaml` to contain only assets explicitly authorized for assessment.

Validate a target against the policy:

```bash
python faedra.py scope-check app.example.com \
  --scope-file config/scope.yaml
```

### Run a conservative assessment

```bash
python faedra.py full app.example.com \
  --profile bugbounty \
  --safe \
  --scope-file config/scope.yaml
```

The target must be explicitly permitted by the configured scope policy.

### Passive reconnaissance

```bash
python faedra.py recon app.example.com
```

### Batch assessment

Run explicitly declared targets from a scope file:

```bash
python faedra.py full \
  --from-scope config/scope.yaml \
  --profile deep \
  --safe \
  --concurrency 5
```

Alternatively, use a newline-delimited target file:

```bash
python faedra.py full \
  --targets-file targets.txt \
  --scope-file config/scope.yaml \
  --profile deep \
  --safe \
  --concurrency 5
```

Batch mode uses bounded concurrency and shared request limiting. Wildcard scope entries are not automatically expanded into targets.

### Monitoring

```bash
python faedra.py monitor app.example.com --interval 24
```

### Local dashboard

```bash
python faedra.py dashboard
```

The dashboard is available at:

```text
http://127.0.0.1:8787
```

### API service

```bash
python faedra.py api
```

The local API uses:

```text
http://127.0.0.1:8765
```

For trusted LAN access, configure authentication before binding to a non-local interface:

```bash
export FAEDRA_API_TOKEN="REPLACE_WITH_A_LONG_RANDOM_SECRET"
python faedra.py api --host 0.0.0.0 --port 8765
```

Do not expose an unauthenticated service to a network. Use a trusted TLS-terminating reverse proxy for remote deployments.

### Flutter client

```bash
cd apps/faedra_app
flutter pub get
flutter run
```

The available run targets depend on the Flutter SDK and platform toolchains installed on the development machine.

---

## Security Model

Security boundaries are a core part of Faedra's design.

### Explicit scope enforcement

Faedra uses allowlist and denylist policies to constrain assessment targets.

- Targets must match the configured authorization policy.
- Explicit host and domain entries are supported.
- Exclusions take precedence where configured.
- Wildcard entries are not automatically expanded into a list of scan targets.
- Port restrictions and policy-specific module restrictions can be applied.

### Safe execution defaults

- Safe Mode is enabled by default.
- More intrusive execution paths require explicit operator action.
- Batch execution has bounded concurrency.
- Shared request limiting helps constrain request volume.
- External process execution has timeout and output controls.
- Assessment status distinguishes incomplete or failed execution from successful completion.

### API protection

- Protected operations require authentication.
- API roles control access to supported operations.
- Non-local API binding requires authentication configuration.
- Remote deployment should use HTTPS through a trusted reverse proxy.

### Evidence integrity

Faedra includes mechanisms for recording and validating evidence metadata and integrity information.

Evidence integrity does not independently establish that a finding is exploitable or that the original observation was accurate. Analyst review remains necessary.

---

## Configuration

Application defaults are maintained in:

```text
config/default.yaml
```

Scope policies should be created from:

```text
config/scope.example.yaml
```

Configuration may include:

- Assessment profiles
- Module enablement
- Scope restrictions
- Request and execution limits
- Notification integrations
- Optional external service settings

Keep credentials, API tokens, private scope definitions, and personal configuration outside public commits.

Use environment variables or an appropriate secret-management mechanism for sensitive values.

---

## Testing and Development

Faedra includes an automated test suite covering core behavior, scope policy, reporting, evidence handling, API behavior, and module integration.

Install development dependencies:

```bash
pip install -r requirements-dev.txt
```

Run the test suite:

```bash
python -m pytest
```

Collect tests without executing them:

```bash
python -m pytest --collect-only -q
```

Compile Python source files:

```bash
python -m compileall -q .
```

Run Ruff checks when installed:

```bash
ruff check .
```

The current development checkout has reported **178 passing tests**. Test results can vary with source changes, dependency versions, and environment configuration; run the suite against the exact revision you intend to use.

---

## Documentation

Additional technical documentation is available in the `docs/` directory.

| Document                        | Description                             |
| ------------------------------- | --------------------------------------- |
| `QUICKSTART.md`                 | Quick installation and usage            |
| `docs/BATCH_MODE.md`            | Batch execution and concurrency         |
| `docs/SCOPE.md`                 | Scope policy behavior                   |
| `docs/OPERATIONS_HARDENING.md`  | Operational security and hardening      |
| `docs/PLATFORM_ARCHITECTURE.md` | Architecture details                    |
| `docs/RISK_SCORING.md`          | Risk scoring model and limitations      |
| `docs/FINDING_CORRELATION.md`   | Finding correlation                     |
| `docs/FALSE_POSITIVE_TRIAGE.md` | False-positive triage                   |
| `docs/OAST_INTEGRATION.md`      | OAST integration                        |
| `docs/FAEDRA_5.0_FINAL.md`      | Release notes and documented boundaries |
| `docs/RELEASE_READINESS.md`     | Release readiness information           |

See `CHANGELOG.md` for the project's development history.

---

## Known Limitations

Faedra is an actively developed security assessment framework. Its output must be interpreted within the limits of its implementation and configuration.

- External tool integrations require separate installation and may have different behavior across operating systems.
- Missing tools or unavailable integrations can reduce assessment coverage.
- Passive observations are not proof of vulnerability.
- Automated findings require independent validation.
- Risk scores are triage indicators, not predictions of exploitation or financial impact.
- Platform-native Flutter releases require separate build and compatibility validation.
- Production deployment requires environment-specific security review, authentication configuration, and operational testing.

Do not interpret a completed scan as proof that a system is free of vulnerabilities.

---

## Responsible Use

**Faedra is intended exclusively for authorized security assessment, defensive research, and controlled educational environments.**

You may use it on:

- Systems you own
- Isolated laboratory environments
- Bug bounty assets explicitly included in a program's current scope
- Systems covered by written penetration-testing authorization

You must not use Faedra to conduct unauthorized testing, access systems without permission, disrupt services, exfiltrate data, or violate applicable laws and program policies.

Always review the target owner's rules of engagement before running an assessment. A domain appearing in a configuration file does not itself establish authorization.

Read [`DISCLAIMER.md`](DISCLAIMER.md) before using the project.

---

## Contributing

Contributions that improve correctness, security, maintainability, documentation, and test coverage are welcome.

Before submitting a change:

1. Review the existing architecture and module interfaces.
2. Keep scope enforcement and safe defaults intact.
3. Add regression tests for behavior changes.
4. Avoid committing credentials, private scope files, generated reports, or local data.
5. Document new configuration options and operational limitations.
6. Run the relevant test suite.

Submit changes through a pull request with a clear description of the motivation, implementation, and validation performed.

---

## License

Faedra is distributed under the **GNU General Public License v3.0 (GPL-3.0)**.

See [`LICENSE`](LICENSE) for the complete license text.

---

## Project

**Faedra**
Developed by [Uras AKAS](https://urasakas.com)

- Repository: [https://github.com/UrasA-Cyber/Faedra](https://github.com/UrasA-Cyber/Faedra)
- Website: [https://urasakas.com](https://urasakas.com)

---

<p align="center">   <strong>Faedra — Structured security assessment with scope, evidence, and accountability.</strong> </p>

## Enterprise Analytics 6.0 (offline-first)

A new `apps/enterprise/index.html` dashboard prototype and `enterprise_console.py` local analytics API are included. The suite adds business-context risk explanation, offline posture summaries, snapshot comparison, heuristic framework reference suggestions, a deterministic analyst summary, a read-only owner-supplied asset relationship model, privacy redaction helpers, an integration catalog, and a tenant-keyed local SQLite store for development.


- Dashboard: open `apps/enterprise/index.html` directly in a browser (fictional sample data; offline).
- API: `uvicorn enterprise_console:app --host 127.0.0.1 --port 8788` (loopback only; local data supplied in requests; no target scanning or external connector calls).
- Full documentation: `docs/FAEDRA_6.0_ENTERPRISE_ANALYTICS.md`.

The tenant store is a development helper, not production identity management. Integration catalog entries are planned only. Compliance references are heuristic and do not represent an audit or certification. This addition does not enhance scan or exploitation modules.


## Innovation Layer 6.1 (offline-first)

The 6.1 layer adds a relationship knowledge graph, transparent data trust scoring, low-confidence historical trend projection, non-mutating what-if scenarios, workflow definition validation (no executor), tenant-keyed SQLite case storage, HTML report generation with output escaping, and heuristic text redaction. New local API endpoints are documented in `docs/FAEDRA_6.1_INNOVATION_LAYER.md`.

All these additions analyze caller-supplied records only. The workflow validator does not execute actions; the forecast is a simple trend and not incident prediction; redaction is heuristic; and the case store is not production authentication or authorization. Keep the Enterprise API on loopback and do not expose it publicly without implementing and reviewing authentication, authorization, rate limiting, and tenant enforcement.

## Faedra 10.0 — Defensive Project Audit

Faedra 10.0 adds an offline source/configuration audit for project files you own or are authorized to review. It analyses caller-supplied text and never executes code or makes network requests.

```bash
python scripts/faedra_project_audit.py ./your-project --output faedra-report.json
```

The API exposes `POST /api/project-audit`. See [docs/FAEDRA_10.0_RELEASE_NOTES.md](docs/FAEDRA_10.0_RELEASE_NOTES.md) for supported checks, limits and limitations.

## Faedra 10.0 — Supply-chain inventory and finding validation

Faedra 10.0 adds an offline dependency inventory and SBOM generator, plus an
explicit evidence-aware finding lifecycle helper:

```bash
python scripts/faedra_supply_chain.py ./your-project --format cyclonedx --output sbom.json
python scripts/faedra_supply_chain.py ./your-project --format spdx --output sbom-spdx.json
python scripts/faedra_project_audit.py ./your-project --output faedra-audit.json
```

An optional operator-supplied advisory feed can be matched offline with
`--advisories advisories.json`. This is not a live vulnerability feed and a
non-match does not prove a dependency is safe. See
[`docs/FAEDRA_10.0_RELEASE_NOTES.md`](docs/FAEDRA_10.0_RELEASE_NOTES.md) and
[`docs/FAEDRA_10.0_VERIFICATION.md`](docs/FAEDRA_10.0_VERIFICATION.md) for exact
capabilities, limitations and release gates.


## Release attribution and integrity

Release attribution: **Uras AKAS | urasakas.com** (`SIGNATURE.txt`). SHA-256
checksums are provided with the release archive. For a cryptographic Ed25519
signature, the release owner must provide their own private/public key pair and
run `scripts/sign_release.sh`; private keys are never shipped in the repository.

## 10.0.0 engineering update

See [`docs/FAEDRA_10.0_COMPLETION.md`](docs/FAEDRA_10.0_COMPLETION.md) for the latest implemented workflows, CLI commands, API endpoints, installation notes and remaining production gates. Optional local SAST/IaC engines are listed in `requirements-security-engines.txt`.


## 10.0 integration update

The latest integration work adds polyglot Semgrep starter rules, authenticated
same-origin read-only Playwright crawling, explicit Python IAST instrumentation,
read-only AWS/Azure/GCP inventory adapters, LDAPS Active Directory inventory,
and an opt-in threat-intelligence refresh service.

Install optional integrations with:

```bash
pip install -r requirements-optional.txt
pip install -r requirements-security-engines.txt
playwright install chromium
```

See [`docs/FAEDRA_10.0.0_GAP_CLOSURE.md`](docs/FAEDRA_10.0.0_GAP_CLOSURE.md)
for exact commands, permissions, limitations, and items that are not yet
production-complete. The presence of an adapter does not mean a cloud tenant,
directory, browser runtime, native mobile binary, or enterprise HA deployment
has been live-validated.
