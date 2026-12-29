"""Authenticated request identity. Build it from verified auth claims, never request bodies."""
from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Final, Iterator

from ..models.discovery_error import TenantIsolationError

_ID_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


@dataclass(frozen=True, slots=True)
class TenantContext:
    tenant_id: str
    principal_id: str
    permissions: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not _ID_PATTERN.fullmatch(self.tenant_id) or not self.principal_id:
            raise TenantIsolationError("Invalid tenant or principal identifier")

    def require_tenant(self, tenant_id: str) -> None:
        if tenant_id != self.tenant_id:
            raise TenantIsolationError("Cross-tenant access denied")


_current: ContextVar[TenantContext | None] = ContextVar("tenant_context", default=None)


@contextmanager
def tenant_scope(context: TenantContext) -> Iterator[TenantContext]:
    active = _current.get()
    if active is not None:
        active.require_tenant(context.tenant_id)
    token = _current.set(context)
    try:
        yield context
    finally:
        _current.reset(token)


def current_tenant() -> TenantContext:
    context = _current.get()
    if context is None:
        raise TenantIsolationError("No tenant context is active")
    return context
