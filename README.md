# Faedra 5.0.1 — Batch Mode Maintenance Release

**Modular security assessment toolkit for authorized reconnaissance.**

[Features](#features) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Configuration](#configuration) · [Responsible use](#responsible-use)

---

## Overview

Faedra connects common assessment stages into a single workflow: passive and active reconnaissance, asset inventory, web and API checks, secrets detection, prioritization, and reporting.

Results are stored as structured data and exported to **HTML**, **PDF**, and **JSON**. The 4.0 development line adds risk scoring, finding correlation, offline evidence integrity checks, passive asset intelligence, vulnerability lifecycle management, role-based API access, a hash-linked audit journal, a SQLite WAL job queue foundation and deterministic evidence-grounded triage.

> **Project scope**
> This is an experimental security assessment framework. Tool availability, target configuration, permissions, and individual module behavior can affect results. Always validate findings independently.

**Author:** [Uras AKAS](https://urasakas.com) · **Lab:** [urasec-labs](https://github.com/urasec-labs)

---

## Features

> **5.0.1 status:** single-node final distribution for authorized security research. Optional Playwright and external Interactsh collector integrations require separate setup. Multi-tenant enterprise deployment, distributed HA and signed native installers are not included in this release. See [Faedra 5.0 release notes](docs/FAEDRA_5.0_FINAL.md).


| Area | Capabilities |
|------|----------------|
| **Passive recon** | DNS, Certificate Transparency (crt.sh), HackerTarget, AlienVault OTX, Wayback CDX, WHOIS; optional **subfinder** / **amass** |
| **Asset inventory** | Persistent tracking of discovered assets with new / disappeared detection |
| **Bug bounty pipeline** | Live host probing (**httpx**), light path discovery, optional **ffuf** and **nuclei** |
| **OSINT & footprint** | WAF/CDN hints, security headers, tech disclosure; optional **wafw00f** / **whatweb** |
| **Pentest** | Controlled **nmap** scanning; optional **naabu** fallback |
| **Cloud & secrets** | High-signal secret patterns, optional **gitleaks**, sensitive path checks |
| **API security** | OpenAPI/Swagger discovery, GraphQL + introspection checks, JavaScript route inventory |
| **JavaScript / SPA** | JS bundles, source-map route extraction, optional Playwright DOM and XHR/Fetch inventory |
| **Monitoring** | SQLite snapshot store and scan-to-scan asset/endpoint diffs |
| **OAST** | Per-finding correlation tokens and authenticated event ingestion endpoint |
| **Takeover review** | CNAME provider fingerprint candidates; human verification required |
| **Parameter discovery** | Passive URL/JS parameters and opt-in Wayback CDX lookups |
| **Race review** | Bounded HTTP/2 response consistency probe; state-changing actions not enabled by default |
| **Auth & session** | Login form discovery, cookie flag analysis |
| **Container & config** | Header/misconfig checks, exposure paths; optional **nikto** |
| **Analysis** | Severity-based prioritization, OWASP-oriented mapping |
| **Reporting** | HTML + PDF + JSON reports; local web dashboard |
| **Operations** | Safe mode by default, explicit scope allowlist, exclusions, port restrictions, interactive menu, profile presets, batch orchestration with shared rate limiting |
| **API** | FastAPI service for authenticated desktop/mobile clients; async scan jobs and JSON results |
| **Mobile + Desktop** | Flutter client source for Android, iOS, Windows, macOS, Linux and web builds |

---

## Batch mode (5.0.1)

Run all concrete hosts in a scope file in one process, with bounded target concurrency and a shared global request limiter:

```bash
python faedra.py full --from-scope config/scope.yaml --profile deep --safe --concurrency 5
```

Or supply one concrete target per line (comments beginning with `#` are allowed):

```bash
python faedra.py full --targets-file targets.txt --scope-file config/scope.yaml --profile deep --safe --concurrency 5
```

Wildcard scope entries are not expanded. Every target must be explicitly listed or be an exact domain/origin in the allowlist. See [batch mode documentation](docs/BATCH_MODE.md) for target routing, rate-limit behavior and report outputs.

## Architecture

```
                    TARGET
                      │
          ┌───────────┴───────────┐
          ▼                       ▼
   PASSIVE RECON            STEALTH / CONFIG
   (CT, OTX, subfinder…)           │
          │                       │
          └───────────┬───────────┘
                      ▼
              ASSET INVENTORY
                      │
        ┌─────────────┼─────────────┐
        ▼             ▼             ▼
   BUG BOUNTY    OSINT/WAF     PENTEST (nmap)
   (httpx/ffuf/  (headers/     API / AUTH
    nuclei)       wafw00f)     SECRETS / CONFIG
        │             │             │
        └─────────────┴─────────────┘
                      ▼
            PRIORITIZATION + COMPLIANCE
                      │
                      ▼
              HTML / PDF / JSON
                 + DASHBOARD
```

### Project structure

```
Faedra-3.0/
├── faedra.py                 # CLI entry (interactive menu + subcommands)
├── dashboard.py              # Local report dashboard
├── api_server.py              # Authenticated desktop/mobile API
├── apps/faedra_app/           # Flutter mobile + desktop client
├── config/default.yaml       # Profiles, scan, stealth, notifications
├── config/scope.example.yaml # Example authorized target allowlist
├── requirements.txt
├── core/
│   ├── orchestrator.py       # Module runner and job aggregation
│   ├── models.py             # Asset, Finding, ScanJob schemas
│   ├── plugin_base.py        # Module interface
│   ├── config.py             # Config loader
│   └── report.py             # HTML + PDF generators
├── modules/                  # Built-in analysis modules
├── utils/                    # HTTP helpers, external tool detection
├── data/
│   ├── assets/               # Persistent inventories
│   ├── reports/              # Generated reports
│   └── logs/
├── DISCLAIMER.md
└── LICENSE
```

---

## Installation

### 1. Get the project

```bash
git clone https://github.com/urasec-labs/Faedra
cd Faedra
```

If you use a source archive, extract it and enter the project directory.

### 2. Python environment

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt
# Optional browser engine:
pip install -r requirements-optional.txt
playwright install chromium
```

Requires **Python 3.10+** (3.12 tested).

### 3. Optional external tools

Faedra runs without them; missing tools are skipped. Install only what you need:

| Tool | Role |
|------|------|
| nmap | Port / service scan |
| naabu | Port scan fallback |
| subfinder / amass | Subdomain enumeration |
| httpx (ProjectDiscovery) | HTTP probing |
| ffuf | Directory discovery |
| nuclei | Template-based checks |
| gitleaks | Secrets scanning |
| wafw00f / whatweb | WAF / tech fingerprint |
| nikto | Web misconfiguration scan |

Check what is available:

```bash
python faedra.py tools
```

---

## Help command

Türkçe kullanım rehberini terminalden açmak için:

```bash
python faedra.py /help
# Alternatifler
python faedra.py help
python faedra.py --help
```

İnteraktif ana menüde de `9` seçeneği yardım ekranını açar. `/help`, `help` ve `--help` farklı ayrıntı seviyelerinde komutları ve kullanım notlarını gösterir.

## Usage

**Only test systems you own or have explicit authorization to assess.**

### Interactive menu (recommended)

```bash
python faedra.py
```

```
Ana Menü

1  Hızlı Recon          (quick)
2  Bug Bounty Tarama    (bugbounty)
3  Derin Analiz         (deep)
4  Sürekli İzleme       (monitor)
5  Modülleri Listele
6  Dış Araç Durumu
7  Web Dashboard
8  Özel Modül Seçimi
0  Çıkış
```

### Command-line mode

```bash
# Quick passive + light footprint
python faedra.py recon example.com

# Bug bounty pipeline (default: exact target host only)
python faedra.py full example.com --profile bugbounty

# Use the program's explicit allowlist
cp config/scope.example.yaml config/scope.yaml
# Edit config/scope.yaml to match the program's published scope first
python faedra.py scope-check example.com --scope-file config/scope.yaml
python faedra.py full example.com --profile bugbounty --scope-file config/scope.yaml

# Deep assessment (only when explicitly authorized)
python faedra.py full example.com --profile deep --no-safe --scope-file config/scope.yaml

# List modules / tools
python faedra.py modules
python faedra.py tools

# Local dashboard for reports
python faedra.py dashboard
# → http://127.0.0.1:8787

# API for the Flutter app (local-only by default)
python faedra.py api
# → http://127.0.0.1:8765

# LAN access for a phone: configure a strong token first, then bind to LAN
export FAEDRA_API_TOKEN="replace-with-a-long-random-secret"
python faedra.py api --host 0.0.0.0 --port 8765
# Use HTTPS through a trusted reverse proxy before exposing outside a trusted LAN.

# Flutter client (from apps/faedra_app)
flutter pub get
flutter run -d linux       # or: android, ios, windows, macos, chrome
```

### New in 3.1

```bash
# Leaving safe mode requires an explicit confirmation
python faedra.py full example.com --profile deep --no-safe --scope-file config/scope.yaml --confirm-authorized

# Metadata-only evidence validator (target is mandatory, scope-enforced)
python faedra.py scope-check app.example.com --scope-file config/scope.yaml
python faedra_validator.py --target https://app.example.com --scope-file config/scope.yaml --confirm-authorized

# Docker (API on loopback)
docker build -t faedra . && docker run --rm -e FAEDRA_API_TOKEN="long-random-secret" -p 127.0.0.1:8765:8765 faedra api --host 0.0.0.0
```

Every request to a target is checked against your scope, rate limited, and logged to `data/logs/requests-<job>.jsonl`. Put program-required identification headers in `scan.extra_headers`. Secrets (webhooks, tokens) can be supplied through `FAEDRA_*` environment variables instead of the YAML file — see [docs/FAEDRA_3.1_RELEASE_NOTES.md](docs/FAEDRA_3.1_RELEASE_NOTES.md).

### Trendyol HackerOne (policy-restricted)

The supplied Trendyol policy disallows high-frequency automated scans and generic scanner-only findings. Faedra includes a restricted preset that performs passive discovery and local evidence/inventory analysis only. It enforces the exact four listed web hosts, the required HackerOne identification header, safe mode, and an approved module allowlist.

```bash
export FAEDRA_H1_USERNAME='your-hackerone-username'
python faedra.py scope-check www.trendyol.com --scope-file config/trendyol.scope.yaml
python faedra.py full www.trendyol.com --profile trendyol --safe --scope-file config/trendyol.scope.yaml
```

The preset intentionally does not run active vulnerability scanners or automatically validate vulnerabilities. Findings require manual, minimum-impact verification. See [Trendyol scope and policy notes](docs/SCOPE.md#trendyol-hackerone-policy-restricted-preset).

### Profiles

| Profile | Intent |
|---------|--------|
| `quick` | Passive recon + inventory + footprint |
| `bugbounty` | Full recon, live hosts, API, secrets, config |
| `deep` | Includes controlled port scanning |
| `monitor` | Periodic inventory / change detection |
| `trendyol` | Restricted passive research + local analysis for the supplied Trendyol policy |

Safe mode is **enabled by default**. Aggressive steps (full ffuf, nikto, broad port scans) stay limited until you explicitly disable it with authorization.

---

## Configuration

Primary config: `config/default.yaml`

Target authorization is controlled separately by a scope file. If `--scope-file` is omitted, Faedra uses a strict single-target allowlist and does not automatically scan discovered sibling subdomains. See [`docs/SCOPE.md`](docs/SCOPE.md) and `config/scope.example.yaml` for domain, wildcard, IP/CIDR, exclusion, and port rules.

| Section | Purpose |
|---------|---------|
| `app.safe_mode` | Global safe-mode default |
| `scan` | Timeouts, concurrency, user-agent |
| `profiles` | Module lists per profile |
| `stealth` | UA rotation, rate limit, proxy |
| `notification` | Discord / webhook hooks |
| `apis` | Optional API keys (Shodan, Censys, …) |
| `paths` | assets / reports / logs / db locations |

### Outputs

| Path | Content |
|------|---------|
| `data/reports/` | HTML, PDF, JSON reports |
| `data/assets/` | Persistent asset inventories |
| `data/logs/` | Runtime logs |

Treat reports and inventories as sensitive. They may contain hostnames, paths, and vulnerability details.

---

## Cross-platform client

The Flutter client is in `apps/faedra_app`. It connects to the Python API; it does not duplicate the scanning engine on a phone. The API defaults to loopback. To connect a phone, run the API on a trusted LAN with `FAEDRA_API_TOKEN` set and configure the computer's LAN IP in the app. Use TLS for untrusted networks. On iOS, building and signing the App Store release requires macOS with Xcode; source code alone is not an App Store release.

The API currently exposes health, module inventory, scan submission, scan listing, and scan detail endpoints. Scan jobs are held in process memory while running and persisted as JSON after state updates; this initial service is intended for a single-operator deployment, not multi-tenant production hosting.

## Responsible use

Faedra is intended for **authorized security testing, controlled labs, and education**.

- Test only systems you own or have **explicit written permission** to assess.
- Confirm scope, permitted techniques, and testing window before starting.
- Prefer non-invasive options first; understand each module before enabling aggressive modes.
- Do not disable safe mode unless you understand the impact and are authorized.
- Validate findings manually — automation produces false positives and false negatives.
- Follow applicable laws, program rules, and [`DISCLAIMER.md`](DISCLAIMER.md).

**You are responsible for your use of this software.** The presence of a feature does not imply permission to use it against a given target.

---

## Project status

Faedra is provided as-is for learning, lab work, and authorized assessments. It is not a certified scanner and is not a substitute for a professional security review.

Before any production-facing use: review third-party tool invocations, confirm safe-mode enforcement, and validate results on known targets.

---

## Contributing

Improvements to reliability, documentation, tests, and safe defaults are welcome.

1. Open an issue describing the problem or proposal.
2. Keep changes focused; document behavior changes.
3. Add tests where practical.
4. Never include real credentials, private targets, or sensitive scan output in issues or PRs.

---

## License

See [`LICENSE`](LICENSE) for terms (MIT). Review it before redistribution or modification.

---

**FAEDRA** · Reconnaissance with context. Findings with purpose.

[urasakas.com](https://urasakas.com) · [urasec-labs](https://github.com/urasec-labs)

## Desktop console (v2.5.0)

Start the local desktop console:

```bash
python faedra.py desktop
```

This starts the API on `127.0.0.1:8765` and opens the responsive operations console in your default browser. Use `Ctrl+C` in the terminal to stop it. For headless use, pass `--no-browser`.

The console supports API connection, authorized scan submission with an explicit allowlist, module inventory, scan history, and evidence/finding detail views. It is a local web-based desktop interface, not a separately signed native Windows/macOS installer.

## Android / iOS client source

Flutter source is in `apps/faedra_app`. Build an Android APK on a machine with Flutter and Android SDK installed:

```bash
cd apps/faedra_app
flutter pub get
flutter build apk --release
```

Build an iOS IPA on macOS with Xcode and Flutter installed:

```bash
cd apps/faedra_app
flutter pub get
flutter build ipa --release
```

An IPA must be signed with a provisioning profile accepted by the target iPhone. Free personal-device signing is for limited testing and is not a general-purpose public distribution channel.


See [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md) for APK/IPA and desktop build requirements.


## Intelligence & scan memory (v2.5.0)

Faedra can now compare completed scans, aggregate a historical asset graph, and summarize local scan-record health. These are read-only analyses of persisted results; they do not trigger new network requests. A finding absent from a later scan is reported as `not_observed_in_newer_scan`, not as remediated.

```bash
python faedra.py diagnostics
python faedra.py asset-graph --output data/reports/asset-graph.json
python faedra.py compare <older-scan-id> <newer-scan-id>
```

The same intelligence is available through `GET /api/diagnostics`, `GET /api/intelligence/asset-graph`, and `GET /api/intelligence/compare/{older_id}/{newer_id}`. See [docs/INTELLIGENCE.md](docs/INTELLIGENCE.md).


## Intelligence Plus (v2.6.0)

See [docs/FAEDRA_2.6.0_INTELLIGENCE_PLUS.md](docs/FAEDRA_2.6.0_INTELLIGENCE_PLUS.md) for offline threat-intelligence correlation, advisory remediation plans, measured Trust Score, plugin manifest validation, local Purple Team scenario catalogue, API endpoints and CLI commands.


## Release notes

- 3.1 — hardening & reliability: [docs/FAEDRA_3.1_RELEASE_NOTES.md](docs/FAEDRA_3.1_RELEASE_NOTES.md)
- 3.0 — [docs/FAEDRA_3.0_RELEASE_NOTES.md](docs/FAEDRA_3.0_RELEASE_NOTES.md)
- Validation record: [BUILD_VALIDATION.json](BUILD_VALIDATION.json)


## Operations and release hardening

API request IDs, operational logging, response security headers, error redaction, production deployment guidance, and remaining platform release gates are documented in [`docs/OPERATIONS_HARDENING.md`](docs/OPERATIONS_HARDENING.md).


## Scope-aware Recon Planner (5.0.1 update)

Faedra now includes a nested external-tool catalog and a scope-derived recon report:

```bash
# Show tool categories, installed state, and scope/policy gates
python faedra.py scope-tools --scope-file config/scope.yaml

# Build JSON + Markdown plan and perform one HTTP technology fingerprint request
# per explicitly listed host, unless the scope policy blocks automated testing
python faedra.py recon-report --scope-file config/scope.yaml

# Plan only; no HTTP requests
python faedra.py recon-report --scope-file config/scope.yaml --no-probe
```

The report lists 12 categories, including Recon/Subdomain Enumeration, Technology
Fingerprinting, Port/Service Discovery, Screenshots, JavaScript/URL discovery,
Parameter/API discovery, Content Discovery, specialized vulnerability checks,
Secrets/Git/Cloud, CMS checks, and Manual Proxy workflows.
Wildcard scope entries are not expanded. The nested launcher executes passive enumerators and a bounded Nmap preset only
when the operator explicitly confirms it; Nmap is restricted to ports already listed
in `allow.ports`. Other active scanners and vulnerability scanners remain
manual-approval/plan-only, and a policy declaring automated testing prohibited blocks
execution. Technology fingerprints are informational observations, not vulnerability
findings. Inventory deltas are also separated from vulnerability findings. INFO and
UNKNOWN records are separated from LOW/MEDIUM/HIGH/CRITICAL finding candidates in
terminal, HTML, PDF, and HackerOne Markdown drafts; they are not treated as report-ready
vulnerabilities without demonstrated impact.

HTML/PDF scan reports include a **Used Commands** section containing captured argv,
exit status, and duration for external tools. Common secret-bearing header/token
arguments are redacted. This log is an execution record, not a guarantee that all
commands are suitable for reproducing against a different program or scope.
