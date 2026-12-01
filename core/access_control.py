# Uras AKAS | urasakas.com
"""Role-based API authorization primitives.

Token identities are configured server-side via FAEDRA_API_TOKENS JSON. Never
accept a role or tenant claim from an untrusted request header/body.
"""
from __future__ import annotations
import hmac, json, os
from dataclasses import dataclass
from typing import Iterable

ROLE_PERMISSIONS = {
    "viewer": {"read"},
    "analyst": {"read", "scan:create", "scan:cancel", "finding:transition"},
    "admin": {"read", "scan:create", "scan:cancel", "finding:transition", "admin:configure", "audit:read"},
}

@dataclass(frozen=True)
class Principal:
    subject: str
    role: str
    tenant_id: str | None = None


def resolve_principal(token: str | None) -> Principal | None:
    if not token: return None
    try:
        configured = json.loads(os.getenv("FAEDRA_API_TOKENS", "{}"))
    except json.JSONDecodeError:
        return None
    if not isinstance(configured, dict): return None
    for subject, item in configured.items():
        if not isinstance(item, dict): continue
        candidate = str(item.get("token", ""))
        if candidate and hmac.compare_digest(candidate.encode(), token.encode()):
            role = str(item.get("role", "viewer")).lower()
            if role not in ROLE_PERMISSIONS: return None
            tenant = item.get("tenant_id")
            return Principal(str(subject), role, str(tenant) if tenant else None)
    legacy = os.getenv("FAEDRA_API_TOKEN", "")
    if legacy and hmac.compare_digest(legacy.encode(), token.encode()):
        return Principal("legacy-token", "admin")
    return None


def has_permission(principal: Principal, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(principal.role, set())


def require_permission(principal: Principal | None, permission: str) -> None:
    from fastapi import HTTPException
    if principal is None or not has_permission(principal, permission):
        raise HTTPException(status_code=403, detail="Insufficient role permissions")
