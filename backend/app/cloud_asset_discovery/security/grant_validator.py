"""Verifies that the tenant has been granted access to a cloud account."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone

from models.discovery_error import GrantError
from models.provider_account import ProviderAccount
from security.tenant_context import TenantContext


@dataclass(frozen=True, slots=True)
class AccessGrant:
    tenant_id: str
    account_id: str
    permissions: frozenset[str]  # exact cloud permission strings, no wildcards
    expires_at: datetime  # timezone-aware
    revoked: bool = False


class GrantStore(ABC):
    @abstractmethod
    async def get_grant(self, tenant_id: str, account_id: str) -> AccessGrant | None: ...


class GrantValidator:
    def __init__(self, store: GrantStore) -> None:
        self._store = store

    async def validate(self, context: TenantContext, account: ProviderAccount,
                       required_permissions: frozenset[str]) -> AccessGrant:
        context.require_tenant(account.tenant_id)
        grant = await self._store.get_grant(context.tenant_id, account.account_id)
        if grant is None:
            raise GrantError("No access grant for account")
        context.require_tenant(grant.tenant_id)
        if grant.account_id != account.account_id:
            raise GrantError("Grant does not match account")
        if grant.revoked or grant.expires_at <= datetime.now(timezone.utc):
            raise GrantError("Grant is revoked or expired")
        missing = required_permissions - grant.permissions
        if missing:
            raise GrantError("Grant lacks required permissions",
                             details={"missing": ",".join(sorted(missing))})
        return grant
