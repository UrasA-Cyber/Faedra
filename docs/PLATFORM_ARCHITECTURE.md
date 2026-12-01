# Faedra Pro — Multi-platform architecture

**Maintainer:** Uras AKAS | urasakas.com

## Product surfaces

- **Desktop console:** responsive local web UI at `/`, launched with `python faedra.py desktop`; the Python API and scan engine remain local.

- **Python core:** existing discovery, assessment modules, evidence classification, scope policy, and report generation.
- **CLI:** `python faedra.py ...` for terminal use and automation.
- **Local dashboard:** existing HTML report viewer.
- **HTTP API:** `api_server.py` exposes scan lifecycle and module metadata to first-party clients.
- **Flutter client:** `apps/faedra_app` targets Android/iOS and desktop from one Dart UI codebase.

The Flutter application is a client, not a second scanning implementation. The Python core remains the single source of truth for scope, scan execution, evidence, and findings.

## API security model

1. The CLI binds to `127.0.0.1` by default.
2. Non-loopback binding through the CLI is rejected unless `FAEDRA_API_TOKEN` is configured.
3. Protected routes accept `Authorization: Bearer <token>` and compare tokens in constant time.
4. Scan submission requires an explicit authorization confirmation and a non-empty allowlist.
5. Scope is checked before a scan is queued and again by the orchestrator.
6. Safe mode is enabled by default in the mobile client.
7. For network deployment, use a trusted TLS reverse proxy, firewall rules, a strong secret, and a dedicated service account. Do not expose the development server directly to the public internet.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Responsive desktop operations console |
| GET | `/api/health` | Health and version |
| GET | `/api/modules` | Registered modules |
| POST | `/api/scans` | Queue an authorized scan |
| GET | `/api/scans` | Recent in-process jobs |
| GET | `/api/scans/{id}` | Job state and result |
| POST | `/api/scans/{id}/cancel` | Request cancellation of an active scan |

## Current limitations

- Scan snapshots and history are restored from JSON on API startup. Active jobs found after a restart are marked `interrupted`; they are not automatically resumed. Queue rows left in `running` are moved to `failed` with an explicit recoverable interruption reason so stale worker ownership is not retained. The queue is not a durable external worker system.
- Scan runs with one or more failed/skipped modules are reported as `partial`; an empty execution is `failed`. Only runs with all requested modules successfully executed are `completed`.
- API role-based access control is server-configured through `FAEDRA_API_TOKENS`; it is token-to-role authorization, not a user-account or OIDC/MFA system. Tenant-scoped tokens are rejected until persisted records and every read/write path support tenant isolation. The current JSON/SQLite stores are shared and must not be treated as multi-tenant storage.
- No remote notification service is implemented as a managed production service.
- Flutter source and native build scripts are provided; release binaries require the native platform SDKs. iOS IPA builds require macOS/Xcode and valid signing/provisioning. iOS release builds require macOS/Xcode.
- Mobile connectivity to a desktop API requires a reachable LAN/VPN address. `127.0.0.1` on a phone refers to the phone itself.
- A scope allowlist is a policy control, not proof of authorization. The operator must have permission for every target and technique.

## Planned engineering sequence

1. Persisted scan queue, cancellation, worker recovery, and event streaming.
2. Asset graph and change-detection timeline.
3. Evidence correlation and confidence calibration with fixture-based tests.
4. API schema versioning, user identity, RBAC, audit log, and rate limits.
5. Advanced recon and passive certificate/DNS intelligence.
6. AI analyst with evidence citations and no autonomous exploit claims.
7. CI/CD integration and signed desktop/mobile releases.
