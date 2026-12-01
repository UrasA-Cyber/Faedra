# Uras AKAS | urasakas.com
"""Safe local validation catalogue. Scenarios describe fixtures; they do not attack networks."""
from __future__ import annotations
from typing import Any

SCENARIOS = [
    {"id": "headers-missing-hsts", "name": "Missing HSTS header", "category": "http_headers",
     "fixture": "fixtures/http/missing_hsts.json", "expected_title_contains": "hsts",
     "network": False, "purpose": "Verify deterministic HTTP header finding logic."},
    {"id": "api-debug-error", "name": "Verbose API error response", "category": "api_security",
     "fixture": "fixtures/api/debug_error.json", "expected_title_contains": "debug",
     "network": False, "purpose": "Verify error disclosure detection against a local fixture."},
    {"id": "cookie-flags", "name": "Session cookie security flags", "category": "session_security",
     "fixture": "fixtures/http/cookie_flags.json", "expected_title_contains": "cookie",
     "network": False, "purpose": "Verify cookie attribute analysis."},
]

def list_scenarios() -> dict[str, Any]:
    return {"scenarios": SCENARIOS, "count": len(SCENARIOS),
            "execution": "catalogue_only", "network_access": False,
            "note": "Fixtures must be implemented and run locally before scenario pass/fail can be reported."}
