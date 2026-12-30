from __future__ import annotations

from typing import AsyncIterator

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawRelation, RawResource
from core.scan_manager import ScanContext
from models.asset_relationship import RelationshipType
from providers.aws.connector import AwsReader
from providers.common.normalization import items, pick, required, text
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_pairs


async def _databases(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    async for db in aws.pages("rds", ctx.region, "describe_db_instances", "DBInstances",
                              request_token="Marker", response_token="Marker",
                              MaxRecords=max(20, min(ctx.page_size, 100))):
        relations = [RawRelation(RelationshipType.DEPENDS_ON, "aws.ec2.security_group",
                                 required(g, "VpcSecurityGroupId"))
                     for g in items(db, "VpcSecurityGroups")]
        if vpc := text(db, "DBSubnetGroup.VpcId"):
            relations.append(RawRelation(RelationshipType.MEMBER_OF, "aws.ec2.vpc", vpc))
        name = required(db, "DBInstanceIdentifier")
        yield RawResource(
            name, name, ctx.region, tags_from_pairs(db.get("TagList")),
            pick(db, "Engine", "EngineVersion", "DBInstanceClass", "DBInstanceStatus",
                 "StorageEncrypted", "PubliclyAccessible", "MultiAZ", "DBInstanceArn"),
            tuple(relations))


DEFINITIONS = (Definition(spec("aws.rds.db_instance", AssetCategory.DATABASE,
                               "rds:DescribeDBInstances"), _databases),)
