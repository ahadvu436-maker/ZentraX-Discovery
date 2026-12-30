"""Load balancer front ends are forwarding rules (regional and global)."""
from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.common.scanner import Definition, spec
from providers.gcp.common import resource
from providers.gcp.connector import COMPUTE, GcpReader

_PROPERTIES = ("IPAddress", "IPProtocol", "portRange", "ports", "loadBalancingScheme", "target",
               "backendService")


async def _regional(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for scope, rule in gcp.aggregated("forwardingRules", ctx.page_size):
        if scope == f"regions/{ctx.region}":
            yield resource(rule, ctx.region, _PROPERTIES)


async def _global(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for rule in gcp.list(f"{COMPUTE}/{gcp.project}/global/forwardingRules",
                               maxResults=str(ctx.page_size)):
        yield resource(rule, ctx.region, _PROPERTIES)


DEFINITIONS = (
    Definition(spec("gcp.compute.forwarding_rule", AssetCategory.NETWORK,
                    "compute.forwardingRules.list"), _regional),
    Definition(spec("gcp.compute.global_forwarding_rule", AssetCategory.NETWORK,
                    "compute.globalForwardingRules.list", is_global=True), _global),
)
