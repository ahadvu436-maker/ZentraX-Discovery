from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.common.normalization import get_path, pick, required, text
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_mapping
from providers.gcp.connector import GcpReader


async def _instances(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    url = f"https://sqladmin.googleapis.com/v1/projects/{gcp.project}/instances"
    async for db in gcp.list(url, maxResults=str(ctx.page_size)):
        if text(db, "region") == ctx.region:
            name = required(db, "name")
            yield RawResource(
                f"projects/{gcp.project}/instances/{name}", name, ctx.region,
                tags_from_mapping(get_path(db, "settings.userLabels")),
                pick(db, "databaseVersion", "state", "settings.tier",
                     "settings.availabilityType", "settings.ipConfiguration.ipv4Enabled",
                     "createTime"))


DEFINITIONS = (Definition(spec("gcp.sql.instance", AssetCategory.DATABASE,
                               "cloudsql.instances.list"), _instances),)
