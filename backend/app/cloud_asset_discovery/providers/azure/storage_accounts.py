from __future__ import annotations

from config.resource_registry import AssetCategory
from providers.azure.common import subscription_list

DEFINITIONS = (subscription_list(
    "azure.storage.account", AssetCategory.STORAGE,
    "Microsoft.Storage/storageAccounts/read", "Microsoft.Storage/storageAccounts", "2023-05-01",
    ("kind", "sku.name", "properties.supportsHttpsTrafficOnly", "properties.minimumTlsVersion",
     "properties.allowBlobPublicAccess", "properties.publicNetworkAccess")),)
