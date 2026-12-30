from __future__ import annotations

from config.resource_registry import AssetCategory
from providers.azure.common import subscription_list

DEFINITIONS = (subscription_list(
    "azure.compute.virtual_machine", AssetCategory.COMPUTE,
    "Microsoft.Compute/virtualMachines/read", "Microsoft.Compute/virtualMachines", "2024-07-01",
    ("properties.hardwareProfile.vmSize", "properties.storageProfile.osDisk.osType",
     "properties.provisioningState", "zones")),)
