from __future__ import annotations

from typing import Mapping

from core.asset_normalizer import RawRelation, RawResource
from models.asset_relationship import RelationshipType
from providers.common.normalization import pick, required, text
from providers.common.tagging import tags_from_mapping
from providers.gcp.connector import resource_path

Payload = Mapping[str, object]


def resource(item: Payload, region: str, properties: tuple[str, ...],
             relations: tuple[RawRelation, ...] = ()) -> RawResource:
    """For Compute objects, identified by selfLink."""
    return RawResource(resource_path(required(item, "selfLink")), text(item, "name"), region,
                       tags_from_mapping(item.get("labels")), pick(item, *properties), relations)


def relation(kind: RelationshipType, resource_type: str, url: str) -> RawRelation:
    return RawRelation(kind, resource_type, resource_path(url))


def zone_in_region(scope: str, region: str) -> bool:
    """'zones/us-central1-a' belongs to 'us-central1'."""
    return scope.startswith("zones/") and scope[6:].rsplit("-", 1)[0] == region
