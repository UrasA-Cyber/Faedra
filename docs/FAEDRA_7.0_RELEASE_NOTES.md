# Faedra 7.0.0 — Defensive Security Platform

## What's new

- Offline Project Audit engine for user-supplied source/configuration text.
- Heuristic checks for disabled TLS verification, unsafe deserialization, shell-enabled subprocess calls, weak hashes, likely hard-coded credentials, SQL interpolation, unsafe YAML loading, wildcard CORS and debug mode.
- Bounded input processing: maximum 500 files, 512 KB per file and 8 MB total per request.
- JSON CLI report via `scripts/faedra_project_audit.py`.
- API endpoint `POST /api/project-audit` accepts source text in the request body; it does not accept filesystem paths.
- Version metadata upgraded to 7.0.0; 6.1 analytics and innovation features retained.

## Run

```bash
pip install -r requirements.txt
python scripts/faedra_project_audit.py ./your-project --output faedra-report.json
uvicorn enterprise_console:app --host 127.0.0.1 --port 8788
```

API example:

```json
{
  "files": [
    {"path": "app.py", "content": "requests.get(url, verify=False)"}
  ]
}
```

## Important limitations

This release adds a real offline static source/configuration review engine. It does not perform network discovery, penetration testing, exploit validation, dynamic execution, or live CVE lookups. Findings are heuristic indicators and require manual verification. No finding does not mean a project is secure. Keep the local API bound to localhost; the analytics console does not yet provide production-grade authentication.
