"""Every Azure ARM list shares this shape: filter by region, then map."""
from __future__ import annotations

from typing import AsyncIterator, Callable, Mapping

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawRelation, RawResource
from core.scan_manager import ScanContext
from providers.azure.connector import AzureReader, arm_id
from providers.common.normalization import pick, text
from providers.common.scanner import Definition, spec
from providers.common.tagging import tags_from_mapping

Payload = Mapping[str, object]


def resource(item: Payload, region: str, properties: tuple[str, ...],
             relations: tuple[RawRelation, ...] = ()) -> RawResource:
    return RawResource(arm_id(item), text(item, "name"), region,
                       tags_from_mapping(item.get("tags")), pick(item, *properties), relations)


def in_region(item: Payload, ctx: ScanContext) -> bool:
    return text(item, "location").lower().replace(" ", "") == ctx.region


def subscription_list(key: str, category: AssetCategory, permission: str, provider_path: str,
                      api_version: str, properties: tuple[str, ...],
                      relations: Callable[[Payload], tuple[RawRelation, ...]] = lambda _: ()
                      ) -> Definition[AzureReader]:
    async def collect(azure: AzureReader, ctx: ScanContext) -> AsyncIterator[RawResource]:
        path = f"{azure.subscription_path}/providers/{provider_path}"
        async for item in azure.list(path, api_version):
            if in_region(item, ctx):
                yield resource(item, ctx.region, properties, relations(item))

    return Definition(spec(key, category, permission), collect)
