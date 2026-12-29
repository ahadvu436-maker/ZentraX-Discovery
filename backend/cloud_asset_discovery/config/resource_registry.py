"""Catalogue of resource types. Scanners (Batch 2) are keyed by ResourceTypeSpec.key."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from config.provider_config import CloudProvider
from models.discovery_error import ConfigurationError, NotFoundError


class AssetCategory(str, Enum):
    COMPUTE = "compute"
    STORAGE = "storage"
    DATABASE = "database"
    NETWORK = "network"
    IDENTITY = "identity"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class ResourceTypeSpec:
    key: str  # "<provider>.<service>.<kind>"
    provider: CloudProvider
    category: AssetCategory
    required_permissions: frozenset[str]
    is_global: bool = False  # listed once per account, region "global"


class ResourceRegistry:
    def __init__(self, specs: Iterable[ResourceTypeSpec] = ()) -> None:
        self._specs: dict[str, ResourceTypeSpec] = {}
        for spec in specs:
            self.register(spec)

    def register(self, spec: ResourceTypeSpec) -> None:
        if spec.key in self._specs:
            raise ConfigurationError(f"Duplicate resource type: {spec.key}")
        if not spec.key.startswith(f"{spec.provider.value}."):
            raise ConfigurationError(f"Key must start with provider prefix: {spec.key}")
        self._specs[spec.key] = spec

    def get(self, key: str) -> ResourceTypeSpec:
        try:
            return self._specs[key]
        except KeyError:
            raise NotFoundError(f"Unknown resource type: {key}") from None

    def list_for(self, provider: CloudProvider) -> tuple[ResourceTypeSpec, ...]:
        return tuple(s for _, s in sorted(self._specs.items()) if s.provider is provider)


def _spec(key: str, category: AssetCategory, permission: str, is_global: bool = False) -> ResourceTypeSpec:
    return ResourceTypeSpec(key, CloudProvider(key.split(".")[0]), category,
                            frozenset({permission}), is_global)


def default_resource_registry() -> ResourceRegistry:
    return ResourceRegistry((
        _spec("aws.ec2.instance", AssetCategory.COMPUTE, "ec2:DescribeInstances"),
        _spec("aws.s3.bucket", AssetCategory.STORAGE, "s3:ListAllMyBuckets", is_global=True),
        _spec("azure.compute.virtual_machine", AssetCategory.COMPUTE,
              "Microsoft.Compute/virtualMachines/read"),
        _spec("azure.storage.account", AssetCategory.STORAGE,
              "Microsoft.Storage/storageAccounts/read"),
        _spec("gcp.compute.instance", AssetCategory.COMPUTE, "compute.instances.list"),
        _spec("gcp.storage.bucket", AssetCategory.STORAGE, "storage.buckets.list", is_global=True),
    ))
