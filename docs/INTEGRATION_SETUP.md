# Faedra integration setup and verification boundaries

This document separates code availability from a live, credentialed integration. A connector reporting `not_configured`, `unavailable`, or `error` is not a successful provider assessment.

## Optional dependencies

Install only the integrations you intend to use:

```bash
pip install -e '.[sast,browser,iac]'
pip install -e '.[cloud-aws]'
pip install -e '.[cloud-azure]'
pip install -e '.[cloud-gcp]'
pip install -e '.[active-directory]'
pip install -e '.[all-integrations]'
```

External executables must also be installed where required:

- Semgrep CLI for `faedra sast`.
- Chromium browser binaries for authenticated DAST: `playwright install chromium`.
- Checkov CLI for IaC scanning (the Python extra installs the CLI package).

## SAST

```bash
faedra sast ./source --ruleset ./rules/sast/faedra-polyglot.yml
```

The bundled rules include Python, JavaScript, TypeScript, Java, C#, Go, PHP and Rust. Rule coverage is intentionally conservative. A finding is a rule match, not proof of exploitability. Interprocedural and whole-program coverage depends on the selected Semgrep edition, language support and rules. The Community adapter does not claim compiler-grade whole-program analysis.

## Authenticated browser DAST

Create a Playwright storage-state file from a test account in an authorized environment. Treat it as a credential: keep it out of source control and reports. Use one exact origin per run and an explicit scope file:

```bash
playwright install chromium
faedra dast-authenticated ./urls.txt --scope ./config/scope.yaml --storage-state ./private/test-session.json
```

The browser journey is same-origin and read-only. Non-GET/HEAD requests are blocked. It does not submit forms, mutate application state, test cross-account authorization or perform exploit validation. Do not use production sessions containing personal or privileged data.

## IAST

The current IAST component is an opt-in Python instrumentation library. Application code must mark untrusted sources with `taint_source()` and call `observe_sink()` at sensitive boundaries. Taint metadata propagates through the explicitly supported `TaintedString` operations; f-string assembly and arbitrary third-party transformations require explicit re-marking. It is not an automatic bytecode agent and does not instrument Java, .NET, Node.js, Go, PHP or Rust runtimes.

## Cloud inventory

All provider adapters are read-only and use official SDK credential chains. Use least-privilege roles and short-lived credentials. They currently inventory selected resources and IAM metadata; they do not enumerate every cloud service, policy inheritance path or effective permission. Set provider environment variables and run:

```bash
faedra cloud-inventory aws
faedra cloud-inventory azure
faedra cloud-inventory gcp
```

AWS uses the boto3 default credential chain. Azure requires `AZURE_SUBSCRIPTION_ID` and `DefaultAzureCredential`. GCP requires `GOOGLE_CLOUD_PROJECT` and Application Default Credentials.

## Active Directory

The connector requires LDAPS with certificate validation and a dedicated read-only account:

```bash
export FAEDRA_AD_LDAPS_URI='ldaps://dc.example.test:636'
export FAEDRA_AD_BIND_USER='CN=faedra-reader,OU=Service Accounts,DC=example,DC=test'
export FAEDRA_AD_BIND_PASSWORD='use-a-secret-manager'
export FAEDRA_AD_SEARCH_BASE='DC=example,DC=test'
faedra ad-inventory
```

The current inventory and posture checks examine selected user attributes, direct `memberOf` values, delegation flags, SPNs, `adminCount`, and password-expiration flags. Nested group resolution, effective ACLs, AD CS templates, trusts, GPOs and full BloodHound-equivalent path analysis remain outside the implemented coverage.

## Threat intelligence

The live client supports OSV, CISA KEV, FIRST EPSS, NVD CVE API and GitHub Advisory Database with a local cache. Network access is required for a fresh feed. Offline mode can use cached records but does not interpret a missing cache as a clean bill of health. The periodic scheduler is opt-in:

```bash
export FAEDRA_INTEL_SCHEDULER_ENABLED=1
export FAEDRA_INTEL_REFRESH_SECONDS=21600
```

The scheduler refreshes the KEV catalog periodically. To include package and identifier feeds in each scheduled cycle, provide local input files:

- `FAEDRA_INTEL_CVE_FILE`: newline-separated CVE IDs.
- `FAEDRA_INTEL_COMPONENTS_FILE`: JSON array of `{ "name": "requests", "version": "2.31.0", "ecosystem": "pypi" }` records for OSV.
- `FAEDRA_INTEL_ADVISORY_IDS_FILE`: newline-separated GHSA or CVE IDs for GitHub Advisory Database.

The one-shot command accepts the same input types:

```bash
faedra intel-refresh --cves ./cves.txt --components ./components.json --advisories ./advisories.txt
```

## Mobile builds

The repository includes a Flutter client and a GitHub Actions workflow that compiles an Android APK and an unsigned iOS app on native runners. An iOS IPA requires macOS/Xcode plus a valid Apple signing certificate, provisioning profile and export configuration. Android distribution signing likewise requires a release keystore. No private signing keys are included in this repository.

## Ed25519 release signature

Generate a release keypair locally and keep the private key offline or in a secrets manager:

```bash
openssl genpkey -algorithm ED25519 -out faedra-release-private.pem
openssl pkey -in faedra-release-private.pem -pubout -out faedra-release-public.pem
scripts/create_release_manifest.sh dist/Faedra.zip
FAEDRA_SIGNING_KEY=faedra-release-private.pem \
FAEDRA_VERIFY_KEY=faedra-release-public.pem \
scripts/sign_release.sh SHA256SUMS
```

Publish the public key fingerprint through an independent trusted channel. The project attribution line is not a cryptographic identity signature.

## Enterprise deployment status

The existing enterprise store and queue code are useful local building blocks, not a validated high-availability deployment. PostgreSQL, Redis, OIDC, TLS termination, worker failover, tenant isolation under load, backup/restore and disaster recovery require deployment-specific implementation and operational tests. Environment-variable declarations alone do not establish production readiness.
