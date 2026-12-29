from __future__ import annotations

from uuid import uuid4

from pydantic import Field

from ..config.provider_config import CloudProvider
from ..models.discovery_error import InvalidRequestError
from ..models.provider_account import ProviderAccount
from .asset_schema import StrictSchema
from ..security.tenant_context import TenantContext


class ProviderAccountCreate(StrictSchema):
    provider: CloudProvider
    external_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=128)
    credential_ref: str = Field(min_length=1, max_length=512,
                                pattern=r"^[a-z][a-z0-9+.-]*://[A-Za-z0-9_-]+/[A-Za-z0-9_./-]+$")
    regions: tuple[str, ...] = Field(default=(), max_length=100)

    def to_model(self, context: TenantContext) -> ProviderAccount:
        if not self.credential_ref.split("://", 1)[1].startswith(f"{context.tenant_id}/"):
            raise InvalidRequestError("credential_ref must be under the tenant's own path")
        return ProviderAccount(
            context.tenant_id, str(uuid4()), self.provider, self.external_id,
            self.display_name, self.credential_ref, self.regions)


class ProviderAccountResponse(StrictSchema):
    """Deliberately omits credential_ref."""
    account_id: str
    provider: CloudProvider
    external_id: str
    display_name: str
    regions: tuple[str, ...]
    enabled: bool

    @classmethod
    def from_model(cls, account: ProviderAccount) -> ProviderAccountResponse:
        return cls(account_id=account.account_id, provider=account.provider,
                   external_id=account.external_id, display_name=account.display_name,
                   regions=account.regions, enabled=account.enabled)
