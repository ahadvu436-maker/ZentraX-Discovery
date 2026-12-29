"""Tenant-partitioned asset persistence."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import replace
from typing import Sequence

from .pagination import Page
from ..models.asset import Asset
from ..models.asset_relationship import AssetRelationship
from ..models.discovery_error import InvalidRequestError, NotFoundError, TenantIsolationError


class AssetRegistry(ABC):
    @abstractmethod
    async def upsert_assets(self, tenant_id: str, assets: Sequence[Asset]) -> None: ...

    @abstractmethod
    async def upsert_relationships(self, tenant_id: str,
                                   relationships: Sequence[AssetRelationship]) -> None: ...

    @abstractmethod
    async def get_asset(self, tenant_id: str, asset_id: str) -> Asset: ...

    @abstractmethod
    async def list_assets(self, tenant_id: str, *, limit: int = 100,
                          cursor: str | None = None) -> Page[Asset]: ...

    @abstractmethod
    async def list_relationships(self, tenant_id: str,
                                 asset_id: str) -> tuple[AssetRelationship, ...]: ...


class InMemoryAssetRegistry(AssetRegistry):
    def __init__(self) -> None:
        self._assets: dict[str, dict[str, Asset]] = {}
        self._edges: dict[str, set[AssetRelationship]] = {}

    async def upsert_assets(self, tenant_id: str, assets: Sequence[Asset]) -> None:
        if any(a.tenant_id != tenant_id for a in assets):
            raise TenantIsolationError("Asset tenant mismatch")
        bucket = self._assets.setdefault(tenant_id, {})
        for asset in assets:
            old = bucket.get(asset.asset_id)
            bucket[asset.asset_id] = (
                replace(asset, first_seen_at=old.first_seen_at) if old else asset)

    async def upsert_relationships(self, tenant_id: str,
                                   relationships: Sequence[AssetRelationship]) -> None:
        if any(r.tenant_id != tenant_id for r in relationships):
            raise TenantIsolationError("Relationship tenant mismatch")
        self._edges.setdefault(tenant_id, set()).update(relationships)

    async def get_asset(self, tenant_id: str, asset_id: str) -> Asset:
        asset = self._assets.get(tenant_id, {}).get(asset_id)
        if asset is None:
            raise NotFoundError("Asset not found")
        return asset

    async def list_assets(self, tenant_id: str, *, limit: int = 100,
                          cursor: str | None = None) -> Page[Asset]:
        if not 1 <= limit <= 1000:
            raise InvalidRequestError("limit must be between 1 and 1000")
        bucket = self._assets.get(tenant_id, {})
        ids = sorted(i for i in bucket if cursor is None or i > cursor)
        chosen = ids[:limit]
        return Page(tuple(bucket[i] for i in chosen), chosen[-1] if len(ids) > limit else None)

    async def list_relationships(self, tenant_id: str,
                                 asset_id: str) -> tuple[AssetRelationship, ...]:
        return tuple(r for r in self._edges.get(tenant_id, set())
                     if asset_id in (r.source_asset_id, r.target_asset_id))
