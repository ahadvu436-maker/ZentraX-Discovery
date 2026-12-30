from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.aws.connector import AwsReader
from providers.common.normalization import pick, required
from providers.common.scanner import Definition, spec


async def _buckets(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for b in aws.pages("s3", "us-east-1", "list_buckets", "Buckets",
                             request_token="ContinuationToken",
                             response_token="ContinuationToken", MaxBuckets=ctx.page_size):
        name = required(b, "Name")
        yield RawResource(name, name, ctx.region,
                          properties=pick(b, "CreationDate", "BucketRegion"))


DEFINITIONS = (Definition(spec("aws.s3.bucket", AssetCategory.STORAGE,
                               "s3:ListAllMyBuckets", is_global=True), _buckets),)
