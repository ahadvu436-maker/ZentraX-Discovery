from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from ..config.provider_config import CloudProvider
from ..models.asset import Asset
from ..models.asset_metadata import JsonValue
from ..models.asset_relationship import AssetRelationship, RelationshipType


class StrictSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AssetResponse(StrictSchema):
    asset_id: str
    tenant_id: str
    provider: CloudProvider
    account_id: str
    resource_type: str
    native_id: str
    name: str
    region: str
    tags: dict[str, str]
    properties: dict[str, object]
    first_seen_at: datetime
    last_seen_at: datetime

    @classmethod
    def from_model(cls, asset: Asset) -> AssetResponse:
        properties: dict[str, JsonValue] = dict(asset.metadata.properties)
        return cls(
            asset_id=asset.asset_id, tenant_id=asset.tenant_id, provider=asset.provider,
            account_id=asset.account_id, resource_type=asset.resource_type,
            native_id=asset.native_id, name=asset.name, region=asset.region,
            tags=dict(asset.metadata.tags), properties=dict(properties),
            first_seen_at=asset.first_seen_at, last_seen_at=asset.last_seen_at)


class AssetRelationshipResponse(StrictSchema):
    source_asset_id: str
    target_asset_id: str
    relationship_type: RelationshipType

    @classmethod
    def from_model(cls, rel: AssetRelationship) -> AssetRelationshipResponse:
        return cls(source_asset_id=rel.source_asset_id, target_asset_id=rel.target_asset_id,
                   relationship_type=rel.relationship_type)


class AssetListResponse(StrictSchema):
    items: tuple[AssetResponse, ...]
    next_cursor: str | None = None
