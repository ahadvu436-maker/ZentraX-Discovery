from __future__ import annotations

import sqlite3
from typing import Sequence

from config.provider_config import CloudProvider
from core.asset_registry import AssetRegistry
from core.pagination import Page
from integrations.database import Database, from_text, to_text
from models.asset import Asset
from models.asset_relationship import AssetRelationship, RelationshipType
from models.discovery_error import InvalidRequestError, NotFoundError, TenantIsolationError
from repositories.metadata_repository import MetadataRepository, deserialize, serialize

_UPSERT = """
INSERT INTO assets VALUES (?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT (tenant_id, asset_id) DO UPDATE SET
  name=excluded.name, region=excluded.region, metadata=excluded.metadata,
  last_seen_at=excluded.last_seen_at
WHERE excluded.last_seen_at >= assets.last_seen_at
"""


def _asset(row: sqlite3.Row) -> Asset:
    seen = from_text(row["last_seen_at"])
    return Asset(row["tenant_id"], CloudProvider(row["provider"]), row["account_id"],
                 row["resource_type"], row["native_id"], row["name"], row["region"],
                 deserialize(row["metadata"], seen), from_text(row["first_seen_at"]), seen)


class SqlAssetRepository(AssetRegistry):
    def __init__(self, database: Database) -> None:
        self._db = database

    async def upsert_assets(self, tenant_id: str, assets: Sequence[Asset]) -> None:
        if any(a.tenant_id != tenant_id for a in assets):
            raise TenantIsolationError("Asset tenant mismatch")

        def work(c: sqlite3.Connection) -> None:
            for a in assets:
                c.execute(_UPSERT, (
                    tenant_id, a.asset_id, a.provider.value, a.account_id, a.resource_type,
                    a.native_id, a.name, a.region, serialize(a.metadata),
                    to_text(a.first_seen_at), to_text(a.last_seen_at)))
                MetadataRepository.record(c, a)

        await self._db.transaction(work)

    async def upsert_relationships(self, tenant_id: str,
                                   relationships: Sequence[AssetRelationship]) -> None:
        if any(r.tenant_id != tenant_id for r in relationships):
            raise TenantIsolationError("Relationship tenant mismatch")
        rows = [(tenant_id, r.source_asset_id, r.target_asset_id, r.relationship_type.value)
                for r in relationships]
        await self._db.transaction(lambda c: c.executemany(
            "INSERT INTO relationships VALUES (?,?,?,?) ON CONFLICT DO NOTHING", rows))

    async def get_asset(self, tenant_id: str, asset_id: str) -> Asset:
        row = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM assets WHERE tenant_id=? AND asset_id=?",
            (tenant_id, asset_id)).fetchone())
        if row is None:
            raise NotFoundError("Asset not found")
        return _asset(row)

    async def list_assets(self, tenant_id: str, *, limit: int = 100,
                          cursor: str | None = None) -> Page[Asset]:
        return await self.search(tenant_id, limit=limit, cursor=cursor)

    async def search(self, tenant_id: str, *, limit: int = 100, cursor: str | None = None,
                     provider: CloudProvider | None = None, resource_type: str | None = None,
                     account_id: str | None = None) -> Page[Asset]:
        if not 1 <= limit <= 1000:
            raise InvalidRequestError("limit must be between 1 and 1000")
        sql = ("SELECT * FROM assets WHERE tenant_id=? "
               "AND (? IS NULL OR asset_id>?) "
               "AND (? IS NULL OR provider=?) "
               "AND (? IS NULL OR resource_type=?) "
               "AND (? IS NULL OR account_id=?) "
               "ORDER BY asset_id LIMIT ?")
        params = (tenant_id, cursor, cursor,
                  provider.value if provider else None, provider.value if provider else None,
                  resource_type, resource_type, account_id, account_id, limit + 1)
        rows = await self._db.transaction(
            lambda c: c.execute(sql, params).fetchall())
        found = tuple(_asset(r) for r in rows[:limit])
        return Page(found, found[-1].asset_id if len(rows) > limit else None)

    async def list_relationships(self, tenant_id: str,
                                 asset_id: str) -> tuple[AssetRelationship, ...]:
        rows = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM relationships WHERE tenant_id=?"
            " AND (source_asset_id=? OR target_asset_id=?)",
            (tenant_id, asset_id, asset_id)).fetchall())
        return tuple(AssetRelationship(tenant_id, r["source_asset_id"], r["target_asset_id"],
                                       RelationshipType(r["relationship_type"])) for r in rows)

    async def counts(self, tenant_id: str) -> tuple[tuple[str, str, str, int], ...]:
        rows = await self._db.transaction(lambda c: c.execute(
            "SELECT provider, resource_type, region, COUNT(*) FROM assets WHERE tenant_id=?"
            " GROUP BY provider, resource_type, region ORDER BY 1,2,3", (tenant_id,)).fetchall())
        return tuple((r[0], r[1], r[2], r[3]) for r in rows)
