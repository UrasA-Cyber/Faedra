"""Offline metadata registry for integrations; no credentials or network actions."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Iterable

@dataclass(frozen=True)
class IntegrationSpec:
    slug: str
    name: str
    category: str
    direction: str
    status: str = "planned"
    data_flow: str = "metadata_only"
    requires_credentials: bool = True

SPECS = [
    IntegrationSpec("jira", "Jira", "ticketing", "outbound"),
    IntegrationSpec("github", "GitHub", "issues_and_scm", "bidirectional"),
    IntegrationSpec("gitlab", "GitLab", "issues_and_scm", "bidirectional"),
    IntegrationSpec("slack", "Slack", "notifications", "outbound"),
    IntegrationSpec("teams", "Microsoft Teams", "notifications", "outbound"),
    IntegrationSpec("siem", "SIEM", "event_export", "outbound"),
    IntegrationSpec("webhook", "Generic Webhook", "event_export", "outbound"),
    IntegrationSpec("smtp", "SMTP", "email_reports", "outbound"),
    IntegrationSpec("oidc", "OIDC / SSO", "identity", "inbound"),
]
def list_integrations(status: str | None = None) -> list[dict]:
    return [asdict(s) for s in SPECS if status is None or s.status == status]
def integration_health() -> dict:
    return {"configured": 0, "connected": 0, "needs_setup": len(SPECS), "items": list_integrations(), "note": "Registry is a planning surface only. No external connection is made."}
