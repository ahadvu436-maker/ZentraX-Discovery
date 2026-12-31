"""Distinct metadata versions per asset (change history)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from types import MappingProxyType

from integrations.database import Database, from_text, to_text
from models.asset import Asset
from models.asset_metadata import AssetMetadata


def serialize(metadata: AssetMetadata) -> str:
    return json.dumps({"source": metadata.source, "tags": dict(metadata.tags),
                       "properties": dict(metadata.properties)}, sort_keys=True)


def deserialize(raw: str, collected_at: datetime) -> AssetMetadata:
    data = json.loads(raw)
    return AssetMetadata(data["source"], MappingProxyType(data["tags"]),
                         MappingProxyType(data["properties"]), collected_at)


class MetadataRepository:
    def __init__(self, database: Database) -> None:
        self._db = database

    @staticmethod
    def record(connection: sqlite3.Connection, asset: Asset) -> None:
        """Runs inside the caller's asset transaction."""
        raw = serialize(asset.metadata)
        connection.execute(
            "INSERT INTO asset_metadata_history VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING",
            (asset.tenant_id, asset.asset_id, hashlib.sha256(raw.encode()).hexdigest(), raw,
             to_text(asset.metadata.collected_at)))

    async def history(self, tenant_id: str, asset_id: str) -> tuple[AssetMetadata, ...]:
        rows = await self._db.transaction(lambda c: c.execute(
            "SELECT metadata, recorded_at FROM asset_metadata_history"
            " WHERE tenant_id=? AND asset_id=? ORDER BY recorded_at",
            (tenant_id, asset_id)).fetchall())
        return tuple(deserialize(r["metadata"], from_text(r["recorded_at"])) for r in rows)
