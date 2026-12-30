"""IAM users and roles. Policies, keys and tags need extra calls and are not collected."""
from __future__ import annotations

from typing import AsyncIterator, Callable

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext
from providers.aws.connector import AwsReader
from providers.common.normalization import pick, required
from providers.common.scanner import Definition, spec


def _lister(operation: str, result_key: str, name_key: str
            ) -> Callable[[AwsReader, ScanContext], AsyncIterator[RawResource]]:
    async def collect(aws: AwsReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
        async for entry in aws.pages("iam", "us-east-1", operation, result_key,
                                     request_token="Marker", response_token="Marker",
                                     MaxItems=ctx.page_size):
            yield RawResource(required(entry, "Arn"), required(entry, name_key), ctx.region,
                              properties=pick(entry, "Path", "CreateDate", "MaxSessionDuration"))

    return collect


DEFINITIONS = (
    Definition(spec("aws.iam.user", AssetCategory.IDENTITY, "iam:ListUsers", is_global=True),
               _lister("list_users", "Users", "UserName")),
    Definition(spec("aws.iam.role", AssetCategory.IDENTITY, "iam:ListRoles", is_global=True),
               _lister("list_roles", "Roles", "RoleName")),
)
