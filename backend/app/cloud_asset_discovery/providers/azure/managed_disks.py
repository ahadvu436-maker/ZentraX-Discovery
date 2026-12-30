from __future__ import annotations

from config.resource_registry import AssetCategory
from core.asset_normalizer import RawRelation
from models.asset_relationship import RelationshipType
from providers.azure.common import Payload, subscription_list
from providers.common.normalization import text


def _attached(disk: Payload) -> tuple[RawRelation, ...]:
    vm = text(disk, "managedBy").lower()
    return (RawRelation(RelationshipType.ATTACHED_TO, "azure.compute.virtual_machine", vm),
            ) if vm else ()


DEFINITIONS = (subscription_list(
    "azure.compute.managed_disk", AssetCategory.STORAGE, "Microsoft.Compute/disks/read",
    "Microsoft.Compute/disks", "2024-03-02",
    ("sku.name", "properties.diskSizeGB", "properties.diskState", "properties.encryption.type",
     "properties.publicNetworkAccess"), _attached),)
