# Faedra Pro — Quick Start

**Author:** Uras AKAS | urasakas.com

## 1. Install

```bash
cd Faedra-Pro
pip install -r requirements.txt

# Optional system tools (recommended)
# sudo apt install nmap
# go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
# go install github.com/ffuf/ffuf/v2@latest
```

## 2. Basic Usage

```bash
python faedra.py /help   # Türkçe kullanım rehberi
python faedra.py         # İnteraktif menü
```


```bash
# List modules
python faedra.py modules

# Quick passive + light recon
python faedra.py recon example.com

# Bug bounty oriented profile (exact target only by default)
python faedra.py full example.com --profile bugbounty

# Scope-aware run: first edit config/scope.yaml from the example template
cp config/scope.example.yaml config/scope.yaml
python faedra.py scope-check example.com --scope-file config/scope.yaml
python faedra.py full example.com --profile bugbounty --scope-file config/scope.yaml

# Deep assessment (authorized targets only)
python faedra.py full example.com --profile deep --no-safe

# Batch from explicit concrete hosts in scope.yaml
python faedra.py full --from-scope config/scope.yaml --profile deep --safe --concurrency 5

# Batch from targets.txt; every target is checked against scope.yaml first
python faedra.py full --targets-file targets.txt --scope-file config/scope.yaml --profile deep --safe --concurrency 5

# Continuous monitoring
python faedra.py monitor example.com --interval 24
```

## 3. Batch mode

Batch mode runs target jobs in one asyncio event loop. `--concurrency` limits simultaneous target jobs, while one shared global HTTP limiter applies across workers. The default is 0.4 seconds plus positive jitter (nominal 2.5 requests/second maximum). Wildcard scope patterns are not expanded; use explicit approved hosts. See `docs/BATCH_MODE.md`.

## 4. Profiles

| Profile    | Modules |
|------------|---------|
| `quick`    | passive_recon, asset_inventory, osint_footprint |
| `bugbounty`| passive_recon, asset_inventory, bug_bounty, osint_footprint, ai_analysis, notification |
| `deep`     | Almost everything (active modules included) |
| `monitor`  | passive_recon + asset_inventory + notification |

## 5. Configuration

Edit `config/default.yaml` for:
- API keys (Shodan, Censys, etc.)
- Notification webhooks
- Stealth / proxy settings
- Module enablement

## 6. Important

- **Safe Mode is ON by default**
- Only scan systems you are authorized to test
- See `DISCLAIMER.md`


### Desktop / Mobile API

```bash
python faedra.py api
```

Then open `apps/faedra_app` with Flutter. On a phone, set the API URL to the computer's LAN address. For LAN binding, set `FAEDRA_API_TOKEN` before starting the API. Do not expose an unauthenticated API to a network.


## Faedra 4.0 Dev 10 API additions

The API starts with loopback-only development access when no token is configured. For remote use, configure server-side tokens and terminate TLS at a trusted proxy.

```bash
export FAEDRA_API_TOKENS='{"analyst-01":{"token":"REPLACE_WITH_LONG_RANDOM_SECRET","role":"analyst"},"viewer-01":{"token":"REPLACE_WITH_ANOTHER_SECRET","role":"viewer"}}'
python faedra.py api
```

Supported roles: `viewer` (read), `analyst` (scan/lifecycle operations), `admin` (configuration and audit access). Store token maps in a secret manager; do not commit real tokens. The legacy `FAEDRA_API_TOKEN` remains an admin-equivalent compatibility setting.

New API capabilities include offline evidence verification, passive asset intelligence, vulnerability lifecycle, deterministic local triage, readiness diagnostics, audit-chain verification and durable queue diagnostics. See `docs/FAEDRA_4.0_DEV4-10.md` for API routes and limitations. OIDC/MFA and PostgreSQL row-level tenant isolation are not yet implemented.
