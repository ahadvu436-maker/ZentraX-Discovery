from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from .metadata_collector import MetadataCollector
from ..models.asset import Asset, compute_asset_id
from ..models.asset_relationship import AssetRelationship, RelationshipType
from ..models.provider_account import ProviderAccount


@dataclass(frozen=True, slots=True)
class RawRelation:
    """Edge from the emitting resource to a target in the same account."""
    relationship_type: RelationshipType
    target_resource_type: str
    target_native_id: str


@dataclass(frozen=True, slots=True)
class RawResource:
    """The only shape scanners emit."""
    native_id: str
    name: str
    region: str
    tags: Mapping[str, str] = field(default_factory=dict)
    properties: Mapping[str, object] = field(default_factory=dict)
    relations: tuple[RawRelation, ...] = ()


class AssetNormalizer:
    def __init__(self, collector: MetadataCollector) -> None:
        self._collector = collector

    def normalize(self, raw: RawResource, *, account: ProviderAccount,
                  resource_type: str) -> tuple[Asset, tuple[AssetRelationship, ...]]:
        metadata = self._collector.collect(
            source=resource_type, tags=raw.tags, properties=raw.properties)
        asset = Asset(account.tenant_id, account.provider, account.account_id, resource_type,
                      raw.native_id, raw.name or raw.native_id, raw.region, metadata)
        edges = tuple(
            AssetRelationship(
                account.tenant_id, asset.asset_id,
                compute_asset_id(account.tenant_id, account.provider, account.account_id,
                                 r.target_resource_type, r.target_native_id),
                r.relationship_type)
            for r in raw.relations)
        return asset, edges
