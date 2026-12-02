 <div align="center">

# FAEDRA

### Defensive Security & Exposure Management Platform

**Understand your attack surface. Identify security weaknesses. Make better defensive decisions.**

[![Version](https://img.shields.io/badge/version-10.0.0-2563EB?style=for-the-badge)](https://github.com/UrasA-Cyber/Faedra/releases/tag/v10.0.0)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Cross--Platform-64748B?style=for-the-badge)](#)
[![Release](https://img.shields.io/badge/Release-Stable-16A34A?style=for-the-badge)](https://github.com/UrasA-Cyber/Faedra/releases)

[**Documentation**](docs/) · [**Release Notes**](CHANGELOG.md) · [**Security**](#security) · [**Installation**](#installation)

</div>

---

## Overview

**Faedra** is a modular defensive cybersecurity platform designed to help security professionals assess attack surfaces, analyze security weaknesses, organize findings, and improve security posture.

Built around modular architecture, extensible security engines, structured evidence handling, and risk-oriented analysis, Faedra brings multiple defensive security workflows into a unified environment.

Version **10.0.0** expands the platform with enterprise-oriented capabilities, security analysis engines, integration interfaces, posture analytics, and additional validation workflows.

Faedra is designed to support security assessments while maintaining clear boundaries between automated analysis, verified findings, and advisory recommendations.

> **Built for security. Designed for control.**

## Core Capabilities

| Domain | Capabilities |
|---|---|
| Attack Surface | Asset inventory, passive reconnaissance, exposure analysis |
| Application Security | API security, SAST starter rules, authenticated read-only DAST |
| Runtime Security | Python IAST source/sink instrumentation |
| Cloud Security | Read-only AWS, Azure and GCP inventory adapters |
| Identity Security | IAM analysis and read-only LDAPS Active Directory inventory |
| Vulnerability Intelligence | Opt-in CISA KEV, EPSS and NVD intelligence refresh |
| Risk Management | Risk prioritization, business context and remediation tracking |
| Security Analytics | Posture analytics, snapshot comparison and reporting |
| Enterprise | Case management, tenancy context and enterprise interfaces |
| Supply Chain | Dependency and software supply-chain analysis |

## What's New in 10.0.0

Faedra 10.0.0 introduces a significant expansion of its defensive security architecture.

### Security Engines

- Polyglot Semgrep starter rules for static analysis.
- Authenticated browser-based DAST with read-only assessment workflows.
- Python IAST instrumentation for taint source/sink analysis.
- Infrastructure-as-Code security analysis.
- API schema and security analysis improvements.

### Enterprise & Infrastructure

- Read-only cloud inventory adapters for AWS, Azure and GCP.
- Read-only Active Directory user inventory through LDAPS.
- Enterprise data storage and case management components.
- Integration registry and workflow policy foundations.
- Business-context overlays for technical risk prioritization.

### Intelligence & Risk

- Opt-in vulnerability intelligence refresh.
- CISA Known Exploited Vulnerabilities integration.
- EPSS and NVD intelligence support.
- Risk forecasting foundations.
- Security posture analytics and snapshot comparisons.

### Reporting & Validation

- Structured reporting and export components.
- Supply-chain analysis utilities.
- Project audit and validation tooling.
- Expanded automated test coverage.

For detailed changes, see [RELEASE_NOTES_10.0.0_INTEGRATION_UPDATE.md](RELEASE_NOTES_10.0.0_INTEGRATION_UPDATE.md).

---

## Architecture

Faedra follows a modular architecture designed to separate core orchestration, security analysis, integrations, and reporting.

```text
Faedra
│
├── Core
│   ├── Orchestrator
│   ├── Configuration
│   ├── Module Interface
│   ├── Validation Engine
│   └── Security Infrastructure
│
├── Security Engines
│   ├── SAST
│   ├── DAST
│   ├── IAST
│   ├── API Security
│   ├── IAM Analysis
│   └── Cloud Security
│
├── Modules
│   ├── Reconnaissance
│   ├── Asset Inventory
│   ├── Vulnerability Analysis
│   ├── Pentesting Utilities
│   └── Security Assessment
│
├── Enterprise
│   ├── Case Management
│   ├── Business Context
│   ├── Knowledge Graph
│   ├── Posture Analytics
│   └── Reporting
│
├── Integrations
│   ├── Cloud Providers
│   ├── Threat Intelligence
│   └── External Security Tools
│
├── Applications
│   ├── Web Interface
│   ├── Enterprise Interface
│   └── Flutter Application
│
└── Tests & Documentation
```

The architecture is designed to support modular development and independent validation of individual components.

---

## Installation

### Requirements

- Python 3.10 or newer
- Git
- Linux, macOS or Windows
- Optional external security tools depending on the module

### 1. Clone the repository

```bash
git clone https://github.com/UrasA-Cyber/Faedra.git
cd Faedra
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it:

**Linux / macOS**

```bash
source .venv/bin/activate
```

**Windows**

```powershell
.venv\Scripts\activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Optional security engine dependencies:

```bash
pip install -r requirements-security-engines.txt
```

Additional integrations may require their own dependencies and configuration.

### 4. Verify the installation

```bash
python faedra.py --help
```

Use the available command options to explore the installed version.

---

## Project Structure

```text
Faedra/
├── apps/
│   ├── enterprise/
│   └── faedra_app/
│
├── config/
├── core/
├── docs/
├── modules/
├── rules/
│   └── sast/
│
├── scripts/
├── tests/
│
├── api_server.py
├── dashboard.py
├── enterprise_console.py
├── faedra.py
│
├── CHANGELOG.md
├── VERSION
├── pyproject.toml
└── README.md
```

---

## Security & Responsible Use

Faedra is intended for authorized defensive security assessments, controlled environments, and security research.

**You are responsible for ensuring that you have explicit authorization before assessing any system, network, application, or infrastructure.**

Important operational boundaries:

- Cloud inventory adapters are designed for read-only inventory operations.
- Active Directory inventory uses read-only directory queries.
- Authenticated DAST workflows are designed around read-only assessment.
- Threat intelligence refresh is opt-in.
- Risk scores are prioritization aids, not proof of exploitability.
- A finding disappearing from a snapshot does not establish successful remediation.
- Optional integrations may have reduced functionality when external tools or services are unavailable.

Faedra does not guarantee that automated analysis identifies every vulnerability or produces a complete security assessment.

## Testing & Validation

Run the test suite:

```bash
python -m pytest -q
```

Run the project self-assessment:

```bash
python faedra.py self-assessment
```

For additional validation and supply-chain utilities, explore:

```text
scripts/
tests/
docs/
```

Test results depend on the installed dependencies, environment, and enabled integrations.

---

## Documentation

| Resource | Description |
|---|---|
| [Scope](docs/SCOPE.md) | Project scope and boundaries |
| [Integration Setup](docs/INTEGRATION_SETUP.md) | Integration configuration |
| [Capability Matrix](docs/FAEDRA_10.0_CAPABILITY_MATRIX.md) | Version 10.0 capabilities |
| [Verification](docs/FAEDRA_10.0_VERIFICATION.md) | Verification information |
| [Gap Closure](docs/FAEDRA_10.0.0_GAP_CLOSURE.md) | Release improvements |
| [Changelog](CHANGELOG.md) | Version history |

---

## Roadmap

Faedra is being developed with a focus on:

- Improving security engine accuracy and validation.
- Expanding cloud and identity integrations.
- Strengthening evidence handling and reporting.
- Improving modular extensibility.
- Expanding automated testing.
- Enhancing enterprise assessment workflows.
- Improving documentation and deployment reliability.

Future capabilities will be documented as they become implemented and validated.

---

## Contributing

Contributions, bug reports, security feedback, and architectural suggestions are welcome.

Before submitting a contribution:

1. Review the project documentation.
2. Keep changes modular and maintainable.
3. Add or update tests where appropriate.
4. Avoid including credentials, private keys, or sensitive assessment data.
5. Clearly document limitations and assumptions.

Please use GitHub Issues and Pull Requests for project discussions and contributions.

---

## License

Faedra is distributed under the **GNU General Public License v3.0**.

See [LICENSE](LICENSE) for details.

---

<div align="center">

## FAEDRA 10.0.0

**Defensive Security & Exposure Management**

Developed by **Uras AKAS**

[Website](https://urasakas.com) · [GitHub](https://github.com/UrasA-Cyber) · [Repository](https://github.com/UrasA-Cyber/Faedra)

*Build securely. Assess responsibly. Improve continuously.*

</div>
