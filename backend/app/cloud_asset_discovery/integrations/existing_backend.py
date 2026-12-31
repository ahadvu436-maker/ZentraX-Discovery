"""Seams to the host platform. Replace these with adapters onto your real backend."""
from __future__ import annotations

import hmac
from typing import Mapping, Protocol

from models.discovery_error import AuthorizationError, CredentialError
from security.tenant_context import TenantContext


class IdentityProvider(Protocol):
    async def authenticate(self, bearer_token: str) -> TenantContext: ...

    async def permissions_for(self, tenant_id: str, principal_id: str) -> frozenset[str]:
        """Current permissions, so queued work honours revocation."""
        ...


class StaticIdentityProvider:
    """For tests and local development only."""

    def __init__(self, tokens: Mapping[str, TenantContext]) -> None:
        self._tokens = dict(tokens)

    async def authenticate(self, bearer_token: str) -> TenantContext:
        for token, context in self._tokens.items():
            if hmac.compare_digest(token.encode(), bearer_token.encode()):
                return context
        raise AuthorizationError("Invalid credentials")

    async def permissions_for(self, tenant_id: str, principal_id: str) -> frozenset[str]:
        for context in self._tokens.values():
            if (context.tenant_id, context.principal_id) == (tenant_id, principal_id):
                return context.permissions
        return frozenset()


class UnconfiguredSecretResolver:
    """Fails closed until a real vault adapter is supplied."""

    async def resolve(self, ref: str) -> Mapping[str, str]:
        raise CredentialError("No secret resolver is configured")
