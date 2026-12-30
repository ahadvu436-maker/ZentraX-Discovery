from __future__ import annotations

from config.resource_registry import AssetCategory
from providers.azure.common import subscription_list

DEFINITIONS = (subscription_list(
    "azure.network.virtual_network", AssetCategory.NETWORK,
    "Microsoft.Network/virtualNetworks/read", "Microsoft.Network/virtualNetworks", "2024-05-01",
    ("properties.addressSpace.addressPrefixes", "properties.provisioningState")),)
