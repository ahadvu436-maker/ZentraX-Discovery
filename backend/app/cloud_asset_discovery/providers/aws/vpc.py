from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.aws.connector import AwsReader
from providers.common.normalization import pick, required
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_pairs


async def _vpcs(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for v in aws.pages("ec2", ctx.region, "describe_vpcs", "Vpcs",
                             MaxResults=ctx.page_size):
        tags = tags_from_pairs(v.get("Tags"))
        yield RawResource(required(v, "VpcId"), tags.get("Name", ""), ctx.region, tags,
                          pick(v, "CidrBlock", "State", "IsDefault"))


DEFINITIONS = (Definition(spec("aws.ec2.vpc", AssetCategory.NETWORK, "ec2:DescribeVpcs"), _vpcs),)
