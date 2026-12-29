from __future__ import annotations

import math
import re
from datetime import date
from types import MappingProxyType
from typing import Final, Mapping

from ..models.asset_metadata import AssetMetadata, JsonValue

_SENSITIVE: Final = re.compile(
    r"passw|secret|token|credential|private.?key|access.?key|api.?key|"
    r"connection.?string|user.?data|startup.?script|env(ironment)?.?var", re.IGNORECASE)
REDACTED: Final = "[REDACTED]"


class MetadataCollector:
    """Key-name redaction is a safety net; scanners should allow-list the fields they send."""

    def __init__(self, *, max_depth: int = 6, max_string_length: int = 4096) -> None:
        self._max_depth = max_depth
        self._max_len = max_string_length

    def collect(self, *, source: str, tags: Mapping[str, str],
                properties: Mapping[str, object]) -> AssetMetadata:
        clean_tags = {k: REDACTED if _SENSITIVE.search(k) else str(v)[:self._max_len]
                      for k, v in tags.items()}
        clean = {k: self._clean(k, v, 1) for k, v in properties.items()}
        return AssetMetadata(source, MappingProxyType(clean_tags), MappingProxyType(clean))

    def _clean(self, key: str, value: object, depth: int) -> JsonValue:
        if _SENSITIVE.search(key) or (key.lower() == "environment" and isinstance(value, Mapping)):
            return REDACTED
        if value is None or isinstance(value, (bool, int)):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        if isinstance(value, str):
            return value[:self._max_len]
        if isinstance(value, date):
            return value.isoformat()
        if depth >= self._max_depth:
            return "[TRUNCATED]"
        if isinstance(value, Mapping):
            # Cloud APIs often encode settings as {"Key": "DB_PASSWORD", "Value": "..."}.
            label = value.get("Key", value.get("key", value.get("name", value.get("Name"))))
            hide = isinstance(label, str) and bool(_SENSITIVE.search(label))
            return {str(k): REDACTED if hide and str(k).lower() == "value"
                    else self._clean(str(k), v, depth + 1) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._clean(key, v, depth + 1) for v in value]
        return "[UNSUPPORTED]"
