from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawRelation, RawResource
from core.scan_manager import ScanContext
from models.asset_relationship import RelationshipType
from providers.aws.connector import AwsReader
from providers.common.normalization import items, pick, required
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_pairs


async def _volumes(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for v in aws.pages("ec2", ctx.region, "describe_volumes", "Volumes",
                             MaxResults=ctx.page_size):
        tags = tags_from_pairs(v.get("Tags"))
        yield RawResource(
            required(v, "VolumeId"), tags.get("Name", ""), ctx.region, tags,
            pick(v, "Size", "VolumeType", "State", "Encrypted", "AvailabilityZone", "CreateTime"),
            tuple(RawRelation(RelationshipType.ATTACHED_TO, "aws.ec2.instance",
                              required(a, "InstanceId"))
                  for a in items(v, "Attachments") if a.get("InstanceId")))


DEFINITIONS = (Definition(spec("aws.ec2.volume", AssetCategory.STORAGE,
                               "ec2:DescribeVolumes"), _volumes),)
