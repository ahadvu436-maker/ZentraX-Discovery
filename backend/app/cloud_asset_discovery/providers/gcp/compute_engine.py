from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from models.asset_relationship import RelationshipType
from providers.common.normalization import items, text
from providers.common.scanner import Definition, spec
from providers.gcp.common import relation, resource, zone_in_region
from providers.gcp.connector import GcpReader


async def _instances(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for scope, vm in gcp.aggregated("instances", ctx.page_size):
        if zone_in_region(scope, ctx.region):
            yield resource(
                vm, ctx.region,
                ("machineType", "status", "zone", "creationTimestamp", "canIpForward"),
                tuple(relation(RelationshipType.MEMBER_OF, "gcp.compute.network",
                               text(n, "network"))
                      for n in items(vm, "networkInterfaces") if text(n, "network")))


DEFINITIONS = (Definition(spec("gcp.compute.instance", AssetCategory.COMPUTE,
                               "compute.instances.list"), _instances),)
