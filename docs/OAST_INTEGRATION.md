# OAST integration

Faedra 5.0 provides a correlation registry and an authenticated event-ingestion endpoint. It intentionally does not start an unsolicited public listener or send finding data to a third-party OAST service by default.

1. Create correlation tokens through `OASTRegistry.create_token(scan_id, finding_id)`.
2. Associate the token with an authorized manual test payload using your approved Interactsh client/server.
3. Forward the resulting interaction event to `POST /api/oast/events` with the Faedra API bearer token and JSON fields `token`, `protocol`, and `source`.
4. The API accepts only previously issued tokens and writes an audit event.
5. Review the event against the exact test request and target. A callback proves an interaction, not vulnerability impact; do not automatically promote a finding to CONFIRMED.

For production deployments, use a self-hosted Interactsh server, TLS, a dedicated API token, access controls and retention limits. Do not place credentials or sensitive customer data in correlation labels.
