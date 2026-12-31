from __future__ import annotations

from dataclasses import dataclass

from core.asset_registry import AssetRegistry
from models.discovery_error import AuthorizationError
from security.authorization import AuthorizationService, Permission
from security.tenant_context import TenantContext


@dataclass(frozen=True, slots=True)
class InventorySummary:
    total: int
    by_provider: dict[str, int]
    by_resource_type: dict[str, int]
    by_region: dict[str, int]


class InventoryService:
    def __init__(self, assets: AssetRegistry,
                 authorization: AuthorizationService) -> None:
        self._assets = assets
        self._authorization = authorization

    async def summary(self, context: TenantContext) -> InventorySummary:
        self._authorization.require(context, Permission.DISCOVERY_READ)
        counts = getattr(self._assets, "counts", None)
        if counts is None:
            page = await self._assets.list_assets(context.tenant_id, limit=1000)
            rows = [(a.provider.value, a.resource_type, a.region) for a in page.items]
        else:
            rows = await counts(context.tenant_id)
        providers: dict[str, int] = {}
        resource_types: dict[str, int] = {}
        regions: dict[str, int] = {}
        total = 0
        for provider, resource_type, region, count in (
            (p, t, r, n) for p, t, r, n in rows
        ) if rows and len(rows[0]) == 4 else (
            (p, t, r, 1) for p, t, r in rows
        ):
            total += count
            providers[provider] = providers.get(provider, 0) + count
            resource_types[resource_type] = resource_types.get(resource_type, 0) + count
            regions[region] = regions.get(region, 0) + count
        return InventorySummary(total, providers, resource_types, regions)
