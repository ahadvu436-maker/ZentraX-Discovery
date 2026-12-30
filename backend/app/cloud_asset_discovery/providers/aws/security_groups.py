from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawRelation, RawResource
from core.scan_manager import ScanContext
from models.asset_relationship import RelationshipType
from providers.aws.connector import AwsReader
from providers.common.normalization import pick, required, text
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_pairs


async def _groups(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for g in aws.pages("ec2", ctx.region, "describe_security_groups", "SecurityGroups",
                             MaxResults=ctx.page_size):
        vpc = text(g, "VpcId")
        yield RawResource(
            required(g, "GroupId"), text(g, "GroupName"), ctx.region,
            tags_from_pairs(g.get("Tags")),
            pick(g, "Description", "IpPermissions", "IpPermissionsEgress"),
            (RawRelation(RelationshipType.MEMBER_OF, "aws.ec2.vpc", vpc),) if vpc else ())


DEFINITIONS = (Definition(spec("aws.ec2.security_group", AssetCategory.NETWORK,
                               "ec2:DescribeSecurityGroups"), _groups),)
