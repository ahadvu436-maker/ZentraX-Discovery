from __future__ import annotations

from config.resource_registry import AssetCategory
from providers.azure.common import subscription_list

DEFINITIONS = (subscription_list(
    "azure.network.security_group", AssetCategory.NETWORK,
    "Microsoft.Network/networkSecurityGroups/read", "Microsoft.Network/networkSecurityGroups",
    "2024-05-01", ("properties.securityRules", "properties.provisioningState")),)
