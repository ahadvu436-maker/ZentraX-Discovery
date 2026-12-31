from __future__ import annotations

from datetime import datetime, timedelta, timezone

from config.resource_registry import ResourceRegistry
from core.asset_registry import AssetRegistry
from models.discovery_error import NotFoundError
from models.provider_account import ProviderAccount
from repositories.account_repository import SqlAccountRepository
from schemas.provider_schema import ProviderAccountCreate
from security.authorization import AuthorizationService, Permission
from security.grant_validator import AccessGrant
from security.tenant_context import TenantContext
from services.audit_service import AuditService


class ProviderService:
    def __init__(self, accounts: SqlAccountRepository, resources: ResourceRegistry,
                 authorization: AuthorizationService, audit: AuditService) -> None:
        self._accounts = accounts
        self._resources = resources
        self._authorization = authorization
        self._audit = audit

    def _manage(self, context: TenantContext) -> None:
        self._authorization.require(context, Permission.PROVIDER_MANAGE)

    def _read(self, context: TenantContext) -> None:
        self._authorization.require(context, Permission.DISCOVERY_READ)

    async def create(self, context: TenantContext, body: ProviderAccountCreate) -> ProviderAccount:
        self._manage(context)
        account = body.to_model(context)
        await self._accounts.add(account)
        await self._audit.record(context, "provider.account.created", account.account_id)
        return account

    async def list(self, context: TenantContext) -> tuple[ProviderAccount, ...]:
        self._read(context)
        return await self._accounts.list_accounts(context.tenant_id)

    async def get(self, context: TenantContext, account_id: str) -> ProviderAccount:
        self._read(context)
        account = await self._accounts.get_account(context.tenant_id, account_id)
        if account is None:
            raise NotFoundError("Provider account not found")
        context.require_tenant(account.tenant_id)
        return account

    async def grant(self, context: TenantContext, account_id: str, *,
                    resource_types: tuple[str, ...] = (), valid_days: int = 90) -> AccessGrant:
        self._manage(context)
        account = await self.get_for_manage(context, account_id)
        specs = (self._resources.get(key) for key in resource_types) if resource_types else self._resources.list_for(account.provider)
        selected = tuple(specs)
        if any(spec.provider is not account.provider for spec in selected):
            from models.discovery_error import NotFoundError
            raise NotFoundError("Resource type not found")
        permissions = frozenset(permission for spec in selected for permission in spec.required_permissions)
        if not permissions:
            from models.discovery_error import NotFoundError
            raise NotFoundError("No supported resource permissions")
        grant = AccessGrant(context.tenant_id, account_id, permissions,
                            datetime.now(timezone.utc) + timedelta(days=valid_days))
        await self._accounts.save_grant(grant)
        await self._audit.record(context, "provider.grant.created", account_id)
        return grant

    async def revoke(self, context: TenantContext, account_id: str) -> None:
        self._manage(context)
        account = await self.get_for_manage(context, account_id)
        current = await self._accounts.get_grant(context.tenant_id, account_id)
        if current is None:
            raise NotFoundError("Access grant not found")
        await self._accounts.save_grant(AccessGrant(
            context.tenant_id, account_id, current.permissions, current.expires_at, True))
        await self._audit.record(context, "provider.grant.revoked", account.account_id)

    async def get_for_manage(self, context: TenantContext, account_id: str) -> ProviderAccount:
        account = await self._accounts.get_account(context.tenant_id, account_id)
        if account is None:
            raise NotFoundError("Provider account not found")
        context.require_tenant(account.tenant_id)
        return account
