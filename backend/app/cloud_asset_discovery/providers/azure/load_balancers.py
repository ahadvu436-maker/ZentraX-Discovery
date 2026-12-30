from __future__ import annotations

from config.resource_registry import AssetCategory
from providers.azure.common import subscription_list

DEFINITIONS = (subscription_list(
    "azure.network.load_balancer", AssetCategory.NETWORK,
    "Microsoft.Network/loadBalancers/read", "Microsoft.Network/loadBalancers", "2024-05-01",
    ("sku.name", "properties.provisioningState")),)
