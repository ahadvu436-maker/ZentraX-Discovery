from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from models.asset_relationship import RelationshipType
from providers.common.normalization import text
from providers.common.scanner import Definition, spec
from providers.gcp.common import relation, resource
from providers.gcp.connector import COMPUTE, GcpReader


async def _firewalls(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for rule in gcp.list(f"{COMPUTE}/{gcp.project}/global/firewalls",
                               maxResults=str(ctx.page_size)):
        network = text(rule, "network")
        yield resource(
            rule, ctx.region,
            ("direction", "priority", "disabled", "allowed", "denied", "sourceRanges",
             "destinationRanges", "targetTags"),
            (relation(RelationshipType.MEMBER_OF, "gcp.compute.network", network),)
            if network else ())


DEFINITIONS = (Definition(spec("gcp.compute.firewall_rule", AssetCategory.NETWORK,
                               "compute.firewalls.list", is_global=True), _firewalls),)
