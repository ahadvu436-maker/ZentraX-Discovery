from __future__ import annotations

from enum import Enum

from models.discovery_error import AuthorizationError
from security.tenant_context import TenantContext


class Permission(str, Enum):
    DISCOVERY_RUN = "discovery:run"
    DISCOVERY_READ = "discovery:read"
    DISCOVERY_CANCEL = "discovery:cancel"
    PROVIDER_MANAGE = "provider:manage"


class AuthorizationService:
    def require(self, context: TenantContext, permission: Permission,
                *, tenant_id: str | None = None) -> None:
        if tenant_id is not None:
            context.require_tenant(tenant_id)
        if permission.value not in context.permissions:
            raise AuthorizationError(f"Missing permission: {permission.value}")
