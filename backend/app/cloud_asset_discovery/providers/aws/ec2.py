from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawRelation, RawResource
from core.scan_manager import ScanContext
from models.asset_relationship import RelationshipType
from providers.aws.connector import AwsReader
from providers.common.normalization import get_path, items, pick, required, text
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_pairs


async def _instances(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for reservation in aws.pages("ec2", ctx.region, "describe_instances", "Reservations",
                                       MaxResults=ctx.page_size):
        for i in items(reservation, "Instances"):
            tags = tags_from_pairs(i.get("Tags"))
            relations = [RawRelation(RelationshipType.DEPENDS_ON, "aws.ec2.security_group",
                                     required(g, "GroupId")) for g in items(i, "SecurityGroups")]
            if vpc := text(i, "VpcId"):
                relations.append(RawRelation(RelationshipType.MEMBER_OF, "aws.ec2.vpc", vpc))
            yield RawResource(
                required(i, "InstanceId"), tags.get("Name", ""), ctx.region, tags,
                pick(i, "InstanceType", "State.Name", "LaunchTime", "PrivateIpAddress",
                     "PublicIpAddress", "SubnetId", "ImageId")
                | {"ImdsV2": get_path(i, "MetadataOptions.HttpTokens") == "required"},
                tuple(relations))


DEFINITIONS = (Definition(spec("aws.ec2.instance", AssetCategory.COMPUTE,
                               "ec2:DescribeInstances"), _instances),)
