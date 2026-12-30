"""SQL databases are listed per server; the server's location decides the region."""
from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.azure.common import in_region, resource
from providers.azure.connector import AzureReader
from providers.common.normalization import required, text
from providers.common.scanner import Definition, spec

_VERSION = "2021-11-01"


async def _databases(azure: AzureReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    servers = [s async for s in azure.list(
        f"{azure.subscription_path}/providers/Microsoft.Sql/servers", _VERSION)
        if in_region(s, ctx)]
    for server in servers:
        server_id = required(server, "id")
        if not server_id.lower().startswith(azure.subscription_path.lower() + "/"):
            continue
        async for db in azure.list(f"{server_id}/databases", _VERSION):
            if text(db, "name") != "master":
                yield resource(db, ctx.region, ("sku.name", "sku.tier", "properties.status",
                                                "properties.maxSizeBytes"))


DEFINITIONS = (Definition(spec("azure.sql.database", AssetCategory.DATABASE,
                               "Microsoft.Sql/servers/read",
                               "Microsoft.Sql/servers/databases/read"), _databases),)
