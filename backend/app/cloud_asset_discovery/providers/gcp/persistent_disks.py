"""Zonal disks. Regional (replicated) disks are not covered."""
from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from models.asset_relationship import RelationshipType
from providers.common.scanner import Definition, spec
from providers.gcp.common import relation, resource, zone_in_region
from providers.gcp.connector import GcpReader


async def _disks(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for scope, disk in gcp.aggregated("disks", ctx.page_size):
        if zone_in_region(scope, ctx.region):
            users = disk.get("users")
            yield resource(
                disk, ctx.region, ("sizeGb", "type", "status", "zone", "creationTimestamp"),
                tuple(relation(RelationshipType.ATTACHED_TO, "gcp.compute.instance", u)
                      for u in (users if isinstance(users, list) else []) if isinstance(u, str)))


DEFINITIONS = (Definition(spec("gcp.compute.disk", AssetCategory.STORAGE,
                               "compute.disks.list"), _disks),)
