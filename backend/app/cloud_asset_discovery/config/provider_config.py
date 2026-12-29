"""Static, non-secret provider defaults."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Final, Mapping


class CloudProvider(str, Enum):
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"


@dataclass(frozen=True, slots=True)
class ProviderConfig:
    provider: CloudProvider
    default_regions: tuple[str, ...]
    max_concurrency: int = 5
    page_size: int = 100
    timeout_seconds: float = 120.0


PROVIDER_CONFIGS: Final[Mapping[CloudProvider, ProviderConfig]] = MappingProxyType({
    CloudProvider.AWS: ProviderConfig(CloudProvider.AWS, ("us-east-1",), max_concurrency=8),
    CloudProvider.AZURE: ProviderConfig(CloudProvider.AZURE, ("eastus",)),
    CloudProvider.GCP: ProviderConfig(CloudProvider.GCP, ("us-central1",)),
})


def get_provider_config(provider: CloudProvider) -> ProviderConfig:
    return PROVIDER_CONFIGS[provider]
