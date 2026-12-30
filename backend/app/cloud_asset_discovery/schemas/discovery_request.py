from __future__ import annotations

from pydantic import Field

from schemas.asset_schema import StrictSchema


class DiscoveryRequest(StrictSchema):
    """No tenant_id on purpose: it comes from the authenticated TenantContext."""
    account_id: str = Field(min_length=1, max_length=64)
    regions: tuple[str, ...] = Field(default=(), max_length=100)
    resource_types: tuple[str, ...] = Field(default=(), max_length=200)
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=128)
