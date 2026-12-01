# Faedra 3.1 — Hardening & Reliability

See [CHANGELOG.md](../CHANGELOG.md) for the full list. Highlights:

## New operational features

| Feature | How |
|---------|-----|
| Request audit trail | Every target request → `data/logs/requests-<job>.jsonl` (`scan.audit_log`) |
| Scope enforced at the HTTP layer | Out-of-scope URLs raise `OutOfScopeRequest` and are never sent |
| Program identification header | `scan.extra_headers: {X-Bug-Bounty: handle}` in `config/default.yaml` |
| Per-module timeout | `scan.module_timeout` (seconds) |
| Secrets via environment | `FAEDRA_DISCORD_WEBHOOK`, `FAEDRA_TELEGRAM_BOT_TOKEN`, `FAEDRA_TELEGRAM_CHAT_ID`, `FAEDRA_SLACK_WEBHOOK`, `FAEDRA_SHODAN_KEY`, `FAEDRA_PROXY`, `FAEDRA_OPERATOR` |
| API scan cap | `FAEDRA_MAX_CONCURRENT_SCANS` (default 2) |
| Docker | `docker build -t faedra .` — non-root, API on loopback by default |

## Evidence validator

```bash
python faedra_validator.py --target https://app.example.com --confirm-authorized
python faedra_validator.py --target https://app.example.com --scope-file config/scope.yaml --confirm-authorized
```

## Leaving safe mode

```bash
python faedra.py full example.com --profile deep --no-safe --scope-file config/scope.yaml --confirm-authorized
```

## Known limitations

- Native Windows/macOS/Android/iOS builds and the Flutter client were not built or tested in this release.
- Scope is checked against the host *name*; a hostname that resolves to an out-of-scope IP is not detected (planned: resolve-and-check).
- Modules still log with `print`; structured logging is planned.
- Test results are for the build environment only; the synthetic benchmark is not a measure of real-world detection accuracy.
