# Uras AKAS | urasakas.com
"""Tenant context primitives; identity and membership must be server-validated."""
from __future__ import annotations
from contextvars import ContextVar, Token
from contextlib import contextmanager
from typing import Iterable, Iterator

_current_tenant: ContextVar[str | None] = ContextVar("faedra_tenant_id", default=None)

class TenantAccessError(PermissionError):
    pass

@contextmanager
def tenant_context(tenant_id: str, *, subject: str, memberships: Iterable[tuple[str, str]]) -> Iterator[str]:
    if not tenant_id or not subject:
        raise TenantAccessError("Tenant and subject are required")
    if (subject, tenant_id) not in set(memberships):
        raise TenantAccessError("Subject is not a member of the requested tenant")
    token: Token = _current_tenant.set(tenant_id)
    try:
        yield tenant_id
    finally:
        _current_tenant.reset(token)


def current_tenant_id() -> str:
    value = _current_tenant.get()
    if value is None:
        raise TenantAccessError("Tenant context is not established")
    return value


def assert_tenant_match(record_tenant_id: str) -> None:
    if current_tenant_id() != record_tenant_id:
        raise TenantAccessError("Cross-tenant record access denied")
