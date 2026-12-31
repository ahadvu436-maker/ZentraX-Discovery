from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from api.routes import Context, Services
from config.provider_config import CloudProvider
from schemas.asset_schema import (AssetListResponse, AssetRelationshipResponse, AssetResponse,
                                  StrictSchema)

router = APIRouter(tags=["assets"])


class InventoryResponse(StrictSchema):
    total: int
    by_provider: dict[str, int]
    by_resource_type: dict[str, int]
    by_region: dict[str, int]


@router.get("/assets")
async def search(context: Context, services: Services,
                 limit: Annotated[int, Query(ge=1, le=1000)] = 100,
                 cursor: str | None = None, provider: CloudProvider | None = None,
                 resource_type: str | None = None,
                 account_id: str | None = None) -> AssetListResponse:
    page = await services.assets.search(
        context, limit=limit, cursor=cursor, provider=provider,
        resource_type=resource_type, account_id=account_id)
    return AssetListResponse(items=tuple(AssetResponse.from_model(a) for a in page.items),
                             next_cursor=page.next_token)


@router.get("/assets/{asset_id}")
async def get(asset_id: str, context: Context, services: Services) -> AssetResponse:
    return AssetResponse.from_model(await services.assets.get(context, asset_id))


@router.get("/assets/{asset_id}/relationships")
async def relationships(asset_id: str, context: Context,
                        services: Services) -> list[AssetRelationshipResponse]:
    return [AssetRelationshipResponse.from_model(r)
            for r in await services.assets.relationships(context, asset_id)]


@router.get("/inventory/summary")
async def summary(context: Context, services: Services) -> InventoryResponse:
    s = await services.inventory.summary(context)
    return InventoryResponse(total=s.total, by_provider=s.by_provider,
                             by_resource_type=s.by_resource_type, by_region=s.by_region)
