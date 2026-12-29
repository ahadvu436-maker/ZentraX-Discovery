from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RelationshipType(str, Enum):
    CONTAINS = "contains"
    ATTACHED_TO = "attached_to"
    MEMBER_OF = "member_of"
    DEPENDS_ON = "depends_on"


@dataclass(frozen=True, slots=True)
class AssetRelationship:
    tenant_id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: RelationshipType
