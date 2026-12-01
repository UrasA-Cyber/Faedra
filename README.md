# FAEDRA

### Modular Security Assessment & Bug Bounty Framework

**A Python-based security assessment platform for authorized reconnaissance, asset intelligence, vulnerability analysis, evidence management, and security reporting.**

\<p align="center">   \<a href="[https://github.com/UrasA-Cyber/Faedra](https://github.com/UrasA-Cyber/Faedra)">     \<img src="[https://img.shields.io/badge/FAEDRA-5.1.0-DC2626?style=for-the-badge](https://img.shields.io/badge/FAEDRA-5.1.0-DC2626?style=for-the-badge)" alt="Faedra 5.1.0">   \</a>   \<img src="[https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" alt="Python 3.10+">   \<img src="[https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)" alt="GPL-3.0">   \<img src="[https://img.shields.io/badge/Architecture-Modular-7C3AED?style=for-the-badge](https://img.shields.io/badge/Architecture-Modular-7C3AED?style=for-the-badge)" alt="Modular Architecture">   \<img src="[https://img.shields.io/badge/Testing-Pytest-0A9B69?style=for-the-badge](https://img.shields.io/badge/Testing-Pytest-0A9B69?style=for-the-badge)" alt="Pytest"> \</p>

\<p align="center">   \<a href="#overview">Overview\</a> •   \<a href="#capabilities">Capabilities\</a> •   \<a href="#architecture">Architecture\</a> •   \<a href="#installation">Installation\</a> •   \<a href="#usage">Usage\</a> •   \<a href="#security-model">Security Model\</a> •   \<a href="#testing">Testing\</a> \</p>

---

## Overview

**Faedra** is a modular security assessment framework designed to consolidate multiple security research and assessment workflows into a unified environment.

Built around a Python-based orchestration engine, Faedra combines reconnaissance, asset inventory, web and API security analysis, external security-tool integrations, evidence management, vulnerability triage, and report generation.

The framework is designed to support security researchers, penetration testers, bug bounty hunters, and developers working in authorized testing environments.

Instead of treating every automated observation as a confirmed vulnerability, Faedra incorporates evidence quality, finding correlation, false-positive triage, scope restrictions, and risk prioritization into its assessment workflow.

### Core objectives

- Centralize security assessment workflows.
- Maintain explicit target authorization boundaries.
- Integrate existing security tools through modular components.
- Improve finding quality through evidence-based analysis.
- Track assets and assessment changes over time.
- Produce structured and reviewable security reports.
- Provide CLI and API-based interaction.
- Support extensibility through modular architecture.

> **Project status:** Faedra is an actively developed security assessment framework. Automated results require independent validation and should not be interpreted as proof of exploitability or complete security coverage.

---

## Capabilities

### 1. Reconnaissance and asset intelligence

Faedra provides reconnaissance and asset-discovery capabilities through built-in modules and optional integrations.

- Passive DNS intelligence
- Certificate Transparency lookups
- WHOIS information retrieval
- Historical URL intelligence
- External subdomain enumeration integrations
- Asset inventory and persistence
- New and disappeared asset detection
- Technology identification
- WAF/CDN fingerprinting observations
- Security-header analysis
- Reconnaissance result aggregation

### 2. Web application security

The web assessment components focus on identifying security-relevant application behavior and configuration observations.

- HTTP service analysis
- Security-header inspection
- Cookie configuration analysis
- Authentication surface discovery
- Sensitive-path exposure checks
- JavaScript bundle analysis
- Source-map route extraction
- Endpoint and parameter discovery
- OpenAPI and Swagger discovery
- GraphQL discovery and inspection
- Web application configuration analysis
- Optional headless-browser inspection

### 3. API security

Faedra includes dedicated API assessment functionality.

- API endpoint discovery
- OpenAPI/Swagger schema discovery
- GraphQL inspection
- Authentication and session observations
- API configuration analysis
- Evidence collection
- Finding classification and reporting

### 4. Bug bounty workflow

The bug bounty-oriented workflow combines reconnaissance, asset inventory, selected security checks, and evidence-based finding analysis.

- Scope-aware assessment
- HackerOne scope integration
- Program-specific policy restrictions
- Asset and endpoint inventory
- Finding prioritization
- False-positive triage
- Evidence organization
- Structured report generation

The framework includes HackerOne scope parsing support. Program policies and authorization must still be checked independently.

### 5. Network and infrastructure assessment

Optional external integrations extend Faedra's capabilities.

| Tool                   | Integration purpose             |
| ---------------------- | ------------------------------- |
| Nmap                   | Network and service assessment  |
| Naabu                  | Port discovery                  |
| Subfinder              | Subdomain enumeration           |
| Amass                  | Attack-surface discovery        |
| ProjectDiscovery httpx | HTTP probing                    |
| FFUF                   | Content discovery               |
| Nuclei                 | Template-based security checks  |
| Gitleaks               | Secret detection                |
| Wafw00f                | WAF identification              |
| WhatWeb                | Web technology identification   |
| Nikto                  | Web server configuration checks |

External tools are not bundled with Faedra. Their availability and behavior depend on the local environment and configuration.

### 6. Cloud, secrets and configuration analysis

- Secret-pattern detection
- Optional Gitleaks integration
- Cloud-related exposure observations
- Container configuration checks
- Sensitive-path inspection
- Security configuration analysis

### 7. Evidence and finding management

Evidence quality and finding reliability are central parts of the framework.

- Structured finding models
- Evidence metadata management
- Evidence integrity verification
- Evidence quality assessment
- Finding correlation
- False-positive triage
- Vulnerability lifecycle management
- Severity classification
- CVSS-oriented risk analysis
- Remediation guidance

Evidence integrity checks help assess whether recorded evidence has changed. They do not independently prove that a vulnerability is exploitable.

### 8. Risk analysis and intelligence

- Risk scoring
- Finding correlation
- Asset intelligence aggregation
- Security observations
- Confidence-aware triage
- Vulnerability prioritization
- Local evidence-grounded analysis
- Threat intelligence integrations

Risk scores are prioritization aids, not guarantees of business impact or exploitability.

### 9. Monitoring and reporting

Faedra supports persistent assessment data and structured reporting.

**Report formats:**

- HTML
- PDF
- JSON

**Monitoring capabilities:**

- Persistent asset inventory
- Scan snapshots
- Asset change detection
- Endpoint comparison
- New and missing observation tracking
- Monitoring workflows

Generated reports and asset inventories may contain sensitive information. Store and share them accordingly.

---

## Architecture

Faedra follows a modular architecture built around a central orchestration layer.

```text
                         FAEDRA
                            |
              +-------------+-------------+
              |                           |
              v                           v
          CLI ENGINE                  FASTAPI SERVICE
              |                           |
              +-------------+-------------+
                            |
                            v
                       ORCHESTRATOR
                            |
          +-----------------+-----------------+
          |                 |                 |
          v                 v                 v
     RECON MODULES     ASSET INTELLIGENCE   ANALYSIS MODULES
          |                 |                 |
          +-----------------+-----------------+
                            |
                            v
                     EVIDENCE ENGINE
                            |
                            v
                   FINDING CORRELATION
                            |
                            v
                    RISK ANALYSIS
                            |
                            v
                   REPORT GENERATION
                            |
              +-------------+-------------+
              |             |             |
              v             v             v
             HTML          PDF           JSON
                            |
                            v
                       DASHBOARD
```

### Repository structure

```text
Faedra/
├── apps/
│   └── faedra_app/          # Flutter client source
│
├── config/                  # Application and scope configuration
│
├── core/                    # Core engine and shared services
│   ├── orchestrator.py
│   ├── models.py
│   ├── scope.py
│   ├── evidence.py
│   ├── evidence_quality.py
│   ├── evidence_verification.py
│   ├── finding_correlation.py
│   ├── risk_engine.py
│   ├── vulnerability_management.py
│   ├── audit_chain.py
│   ├── command_tracker.py
│   └── report.py
│
├── modules/                 # Security assessment modules
│   ├── passive_recon.py
│   ├── asset_inventory.py
│   ├── bug_bounty.py
│   ├── api_security.py
│   ├── auth_session.py
│   ├── osint_footprint.py
│   ├── cloud_secrets.py
│   ├── container_config.py
│   ├── js_analyzer.py
│   ├── param_miner.py
│   ├── headless_browser.py
│   ├── oast_listener.py
│   ├── pentest.py
│   └── ...
│
├── docs/                    # Technical documentation
├── examples/                # Sample configurations and data
├── tests/                   # Automated test suite
├── utils/                   # Shared utilities and tool detection
│
├── api_server.py            # FastAPI service
├── dashboard.py             # Local reporting dashboard
├── faedra.py                # Main CLI entry point
├── faedra_validator.py      # Scope-aware validation utility
│
├── requirements.txt
├── requirements-optional.txt
├── requirements-dev.txt
├── pyproject.toml
├── CHANGELOG.md
├── QUICKSTART.md
├── DISCLAIMER.md
└── LICENSE
```

---

## Installation

### Requirements

- Python 3.10 or newer
- pip
- Git
- Linux, macOS, or Windows with a compatible Python environment

Optional capabilities may require additional system tools.

### 1. Clone the repository

```bash
git clone https://github.com/UrasA-Cyber/Faedra.git
cd Faedra
```

### 2. Create a virtual environment

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Optional dependencies

For browser-based analysis and HTTP/2 functionality:

```bash
pip install -r requirements-optional.txt
playwright install chromium
```

### 5. Verify installation

```bash
python faedra.py --help
python faedra.py modules
python faedra.py tools
```

---

## Usage

Faedra supports an interactive CLI and command-based workflows.

### Interactive mode

```bash
python faedra.py
```

The interactive menu provides access to assessment profiles, module discovery, external-tool status, reporting, and other workflows.

### List available modules

```bash
python faedra.py modules
```

### Detect external tools

```bash
python faedra.py tools
```

### Scope configuration

Start with the example scope policy:

```bash
cp config/scope.example.yaml config/scope.yaml
```

Edit the file to include only explicitly authorized targets.

Validate a target against the configured scope:

```bash
python faedra.py scope-check example.com \
  --scope-file config/scope.yaml
```

### Passive reconnaissance

```bash
python faedra.py recon example.com
```

### Bug bounty assessment profile

```bash
python faedra.py full example.com \
  --profile bugbounty \
  --safe \
  --scope-file config/scope.yaml
```

### Deep assessment

```bash
python faedra.py full example.com \
  --profile deep \
  --safe \
  --scope-file config/scope.yaml
```

Only use assessment modes and modules permitted by the target owner's rules of engagement.

### Batch assessment

Run explicitly declared targets from a scope file:

```bash
python faedra.py full \
  --from-scope config/scope.yaml \
  --profile deep \
  --safe \
  --concurrency 5
```

Alternatively, use a target list:

```bash
python faedra.py full \
  --targets-file targets.txt \
  --scope-file config/scope.yaml \
  --profile deep \
  --safe \
  --concurrency 5
```

Batch mode uses bounded concurrency and a shared request limiter. Wildcard entries are not automatically expanded into individual scan targets.

See [`docs/BATCH_MODE.md`](docs/BATCH_MODE.md) for implementation details.

### Continuous monitoring

```bash
python faedra.py monitor example.com --interval 24
```

### Local dashboard

```bash
python faedra.py dashboard
```

Default local address:

```text
http://127.0.0.1:8787
```

### API service

```bash
python faedra.py api
```

Default local API address:

```text
http://127.0.0.1:8765
```

For trusted LAN access, configure an API token before binding to a non-local interface:

```bash
export FAEDRA_API_TOKEN="REPLACE_WITH_A_LONG_RANDOM_SECRET"

python faedra.py api --host 0.0.0.0 --port 8765
```

Do not expose an unauthenticated API service to a network. Use a trusted TLS-terminating reverse proxy for remote deployments.

### Flutter client

The Flutter client source is located at:

```text
apps/faedra_app/
```

To install dependencies and run it:

```bash
cd apps/faedra_app
flutter pub get
flutter run
```

Available platforms depend on the installed Flutter SDK and platform-specific development toolchains.

---

## Assessment Profiles

The documented profiles include:

| Profile     | Purpose                                                                   |
| ----------- | ------------------------------------------------------------------------- |
| `quick`     | Passive reconnaissance, inventory and footprint analysis                  |
| `bugbounty` | Bug bounty-oriented reconnaissance and assessment workflow                |
| `deep`      | Broader assessment with additional modules                                |
| `monitor`   | Periodic asset and change monitoring                                      |
| `trendyol`  | Restricted policy-specific workflow included in the project configuration |

Profiles determine module selection and execution behavior. They do not grant authorization to assess a target.

Always review the actual scope policy and program rules before execution.

---

## Security Model

Faedra incorporates multiple mechanisms intended to constrain assessment activity and improve operational accountability.

### Scope enforcement

- Explicit target allowlists
- Exclusion rules
- Domain, host and IP scope handling
- Port restrictions
- Policy-specific module restrictions
- Scope validation before assessment
- Wildcard non-expansion in batch target extraction

A target's presence in a configuration file does not establish legal authorization.

### Execution controls

- Explicit authorization confirmation for disabling safe execution restrictions
- Bounded batch concurrency
- Shared request limiting
- External process timeouts
- Command execution tracking
- Scope-aware module execution

### Evidence integrity and auditability

- Evidence metadata and digest verification
- Finding provenance
- Command execution records
- Hash-linked audit journal
- Finding lifecycle tracking
- Structured assessment outputs

### API access control

The API includes token-based access control and role-aware operations.

Documented roles include:

- `viewer`
- `analyst`
- `admin`

The current architecture includes single-node operational foundations. Do not assume that enterprise identity features, distributed high availability, or full multi-tenant isolation are implemented.

---

## Testing

Faedra includes automated tests covering multiple parts of the framework.

The test suite includes coverage for:

- API behavior
- CLI functionality
- Batch execution
- CVSS calculations
- Evidence management
- Evidence quality
- False-positive triage
- Finding correlation
- Scope enforcement
- Policy parsing
- Risk analysis
- Monitoring
- OAST
- Reporting
- Security hardening
- Reconnaissance catalogs

### Run tests

```bash
python -m pytest
```

### Collect tests

```bash
python -m pytest --collect-only -q
```

### Compile Python files

```bash
python -m compileall -q .
```

### Current validation snapshot

The development checkout associated with this release preparation reported:

| Validation      | Result |
| --------------- | -----: |
| Collected tests |    178 |
| Passed tests    |    178 |
| Failed tests    |      0 |
| Test pass rate  |   100% |

These results describe that specific development checkout and test run. They are not a guarantee that every environment or future revision will produce identical results.

---

## Documentation

Additional technical documentation is available in `docs/`.

| Document                        | Description                                    |
| ------------------------------- | ---------------------------------------------- |
| `QUICKSTART.md`                 | Installation and initial usage                 |
| `docs/BATCH_MODE.md`            | Batch orchestration and concurrency            |
| `docs/SCOPE.md`                 | Scope policy and restrictions                  |
| `docs/OPERATIONS_HARDENING.md`  | Operational hardening                          |
| `docs/PLATFORM_ARCHITECTURE.md` | Platform architecture                          |
| `docs/RISK_SCORING.md`          | Risk scoring methodology                       |
| `docs/FINDING_CORRELATION.md`   | Finding correlation                            |
| `docs/FALSE_POSITIVE_TRIAGE.md` | False-positive triage                          |
| `docs/OAST_INTEGRATION.md`      | OAST integration                               |
| `docs/FAEDRA_5.0_FINAL.md`      | Previous release architecture and capabilities |
| `docs/RELEASE_READINESS.md`     | Release readiness documentation                |

See [`CHANGELOG.md`](CHANGELOG.md) for version history and implementation changes.

---

## Known Limitations

Faedra is an actively developed project. Its capabilities depend on configuration, installed dependencies, external tools, and the target environment.

- External tools must be installed separately.
- Missing integrations may reduce assessment coverage.
- Automated observations can produce false positives and false negatives.
- Evidence integrity does not prove exploitability.
- Risk scoring does not guarantee real-world impact.
- The API and persistence architecture should be reviewed before production deployment.
- Flutter platform builds require independent platform-specific validation.
- Production use requires environment-specific security testing and operational review.

Faedra should be treated as an assessment aid, not a certified security scanner or a replacement for manual security analysis.

---

## Responsible Use

Faedra is intended for:

- Systems you own
- Explicitly authorized penetration tests
- Bug bounty assets within the current published scope
- Isolated security laboratories
- Defensive security research and education

**Unauthorized scanning, access, disruption, data extraction, or any activity that violates applicable laws or program policies is prohibited.**

Before starting an assessment:

1. Confirm written authorization.
2. Review the target's scope and rules of engagement.
3. Check permitted testing techniques and request limits.
4. Configure the scope policy.
5. Understand the behavior of the selected modules.
6. Validate findings independently.

Read [`DISCLAIMER.md`](DISCLAIMER.md) before using the project.

---

## Contributing

Contributions focused on security, correctness, maintainability, and documentation are welcome.

Before submitting a pull request:

1. Review the existing architecture.
2. Preserve scope enforcement and security controls.
3. Add regression tests for behavioral changes.
4. Document new modules and configuration options.
5. Avoid committing credentials, private scope files, or generated assessment data.
6. Run the relevant test suite.

Pull requests should explain the motivation, implementation details, and validation performed.

---

## License

Faedra is distributed under the **GNU General Public License v3.0 (GPL-3.0)**.

See [`LICENSE`](LICENSE) for the full license text.

---

## Project

**Faedra**
Developed by **Uras AKAS**

- GitHub: [https://github.com/UrasA-Cyber/Faedra](https://github.com/UrasA-Cyber/Faedra)
- Website: [https://urasakas.com](https://urasakas.com)

---

\<p align="center">
&#x20; \<strong>FAEDRA\</strong>
&#x20; \<br>
&#x20; \<sub>Scope-aware security assessment. Evidence-driven analysis. Structured reporting.\</sub>
\</p>
