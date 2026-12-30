from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.common.scanner import Definition, spec
from providers.gcp.common import resource
from providers.gcp.connector import COMPUTE, GcpReader


async def _networks(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for net in gcp.list(f"{COMPUTE}/{gcp.project}/global/networks",
                              maxResults=str(ctx.page_size)):
        yield resource(net, ctx.region, ("autoCreateSubnetworks", "routingConfig.routingMode",
                                         "creationTimestamp"))


DEFINITIONS = (Definition(spec("gcp.compute.network", AssetCategory.NETWORK,
                               "compute.networks.list", is_global=True), _networks),)
