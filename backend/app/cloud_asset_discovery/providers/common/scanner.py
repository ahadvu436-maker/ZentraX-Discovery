"""Generic Scanner: each service file only declares a spec and a collect function."""
from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncIterator, Callable, Generic, TypeVar

from config.resource_registry import AssetCategory, ResourceTypeSpec
from config.provider_config import CloudProvider
from core.asset_normalizer import RawResource
from core.scan_manager import ScanContext, Scanner
from models.discovery_error import TenantIsolationError

C = TypeVar("C")


@dataclass(frozen=True)
class Definition(Generic[C]):
    spec: ResourceTypeSpec
    collect: Callable[[C, ScanContext], AsyncIterator[RawResource]]


def spec(key: str, category: AssetCategory, *permissions: str,
         is_global: bool = False) -> ResourceTypeSpec:
    return ResourceTypeSpec(key, CloudProvider(key.split(".")[0]), category,
                            frozenset(permissions), is_global)


class ResourceScanner(Scanner, Generic[C]):
    def __init__(self, definition: Definition[C],
                 client_factory: Callable[[ScanContext], C]) -> None:
        self.resource_type = definition.spec.key
        self._collect = definition.collect
        self._factory = client_factory

    async def scan(self, context: ScanContext) -> AsyncIterator[RawResource]:
        owners = (context.account.tenant_id, context.credential.tenant_id)
        if (any(o != context.tenant_id for o in owners)
                or context.credential.account_id != context.account.account_id):
            raise TenantIsolationError("Scan context mixes tenants or accounts")
        async for resource in self._collect(self._factory(context), context):
            yield resource
