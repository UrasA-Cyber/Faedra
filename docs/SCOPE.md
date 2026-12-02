# Faedra Pro Scope Enforcement

Faedra applies a fail-closed allowlist before active modules receive discovered assets.

## CLI

```bash
python faedra.py full example.com --profile bugbounty --safe --scope-file config/scope.yaml
python faedra.py recon example.com --scope-file config/scope.yaml
python faedra.py monitor example.com --interval 24 --scope-file config/scope.yaml
```

If `--scope-file` is omitted, Faedra uses a **single-target-only** policy: only the exact host/IP supplied on the command line is in scope. Discovered sibling subdomains are not automatically authorized.

## YAML format

Copy `config/scope.example.yaml` to `config/scope.yaml`, then replace its entries with the exact assets and ports allowed by the relevant program.

- `allow.domains`: exact domains; `*.example.com` permits subdomains but not the apex.
- `allow.hosts`: exact hostnames.
- `allow.ips`: exact IP addresses.
- `allow.cidrs`: IP networks in CIDR notation.
- `allow.urls`: exact URL origins (host and optional port).
- `allow.ports`: optional port allowlist. If present, HTTP/HTTPS probes and Nmap are restricted to these ports.
- `deny.*`: exclusions always override allow rules.

An empty allowlist, invalid CIDR/port, or out-of-scope command-line target stops the job before modules run. Redirect following is disabled in host-fanout HTTP modules to avoid leaving scope. Findings/assets are filtered again by the orchestrator as a defense-in-depth check.

**Important:** This is a technical scope guard, not proof of authorization. Confirm the program's current written scope, exclusions, rate limits, and permitted test types before scanning. Third-party services, SaaS/CDN infrastructure, and vendor-hosted assets must not be assumed in scope just because a hostname resolves to them.


Keep program-specific scope files out of shared source archives. Store them locally, review them against the current written authorization, and never reuse a stale program scope.
