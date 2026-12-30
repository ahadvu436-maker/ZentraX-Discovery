from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.common.normalization import pick, required
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_mapping
from providers.gcp.connector import GcpReader


async def _buckets(gcp: GcpReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for b in gcp.list("https://storage.googleapis.com/storage/v1/b",
                            project=gcp.project, maxResults=str(ctx.page_size)):
        name = required(b, "name")
        yield RawResource(
            name, name, ctx.region, tags_from_mapping(b.get("labels")),
            pick(b, "location", "storageClass", "timeCreated",
                 "iamConfiguration.publicAccessPrevention",
                 "iamConfiguration.uniformBucketLevelAccess.enabled"))


DEFINITIONS = (Definition(spec("gcp.storage.bucket", AssetCategory.STORAGE,
                               "storage.buckets.list", is_global=True), _buckets),)
