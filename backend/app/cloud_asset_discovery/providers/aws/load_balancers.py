"""ALB/NLB/GWLB (elbv2). Classic load balancers are not covered."""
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


async def _load_balancers(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
    found = [lb async for lb in aws.pages(
        "elbv2", ctx.region, "describe_load_balancers", "LoadBalancers",
        request_token="Marker", response_token="NextMarker",
        PageSize=min(ctx.page_size, 400))]
    for start in range(0, len(found), 20):  # DescribeTags accepts 20 ARNs
        batch = found[start:start + 20]
        data = await aws.call("elbv2", ctx.region, "describe_tags",
                              ResourceArns=[required(lb, "LoadBalancerArn") for lb in batch])
        tags = {text(d, "ResourceArn"): tags_from_pairs(d.get("Tags"))
                for d in items(data, "TagDescriptions")}
        for lb in batch:
            arn = required(lb, "LoadBalancerArn")
            groups = lb.get("SecurityGroups")
            relations = [RawRelation(RelationshipType.DEPENDS_ON, "aws.ec2.security_group", g)
                         for g in (groups if isinstance(groups, list) else [])
                         if isinstance(g, str)]
            if vpc := text(lb, "VpcId"):
                relations.append(RawRelation(RelationshipType.MEMBER_OF, "aws.ec2.vpc", vpc))
            yield RawResource(arn, text(lb, "LoadBalancerName"), ctx.region, tags.get(arn, {}),
                              pick(lb, "Type", "Scheme", "DNSName", "State.Code", "CreatedTime"),
                              tuple(relations))


DEFINITIONS = (Definition(spec(
    "aws.elbv2.load_balancer", AssetCategory.NETWORK,
    "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTags"),
    _load_balancers),)
