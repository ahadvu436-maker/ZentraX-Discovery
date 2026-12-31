from __future__ import annotations

from config.provider_config import CloudProvider
from core.asset_registry import AssetRegistry
from core.pagination import Page
from models.asset import Asset
from models.asset_relationship import AssetRelationship
from models.asset_metadata import AssetMetadata
from models.discovery_error import NotFoundError
from repositories.metadata_repository import MetadataRepository
from security.authorization import AuthorizationService, Permission
from security.tenant_context import TenantContext


class AssetService:
    def __init__(self, assets: AssetRegistry, metadata: MetadataRepository,
                 authorization: AuthorizationService) -> None:
        self._assets = assets
        self._metadata = metadata
        self._authorization = authorization

    def _read(self, context: TenantContext) -> None:
        self._authorization.require(context, Permission.DISCOVERY_READ)

    async def search(self, context: TenantContext, *, limit: int = 100,
                     cursor: str | None = None, provider: CloudProvider | None = None,
                     resource_type: str | None = None,
                     account_id: str | None = None) -> Page[Asset]:
        self._read(context)
        search = getattr(self._assets, "search", None)
        if search is not None:
            return await search(context.tenant_id, limit=limit, cursor=cursor,
                                provider=provider, resource_type=resource_type,
                                account_id=account_id)
        return await self._assets.list_assets(context.tenant_id, limit=limit, cursor=cursor)

    async def get(self, context: TenantContext, asset_id: str) -> Asset:
        self._read(context)
        return await self._assets.get_asset(context.tenant_id, asset_id)

    async def relationships(self, context: TenantContext,
                            asset_id: str) -> tuple[AssetRelationship, ...]:
        self._read(context)
        await self._assets.get_asset(context.tenant_id, asset_id)
        return await self._assets.list_relationships(context.tenant_id, asset_id)

    async def history(self, context: TenantContext, asset_id: str) -> tuple[AssetMetadata, ...]:
        self._read(context)
        await self._assets.get_asset(context.tenant_id, asset_id)
        return await self._metadata.history(context.tenant_id, asset_id)
