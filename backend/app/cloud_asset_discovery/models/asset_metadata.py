from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Mapping, Union

JsonValue = Union[str, int, float, bool, None, list["JsonValue"], dict[str, "JsonValue"]]


@dataclass(frozen=True, slots=True)
class AssetMetadata:
    """Build through MetadataCollector so redaction is applied."""
    source: str
    tags: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    properties: Mapping[str, JsonValue] = field(default_factory=lambda: MappingProxyType({}))
    collected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
