"""Safe access to loosely typed provider payloads."""
from __future__ import annotations

from typing import Mapping


def get_path(data: object, path: str) -> object:
    for part in path.split("."):
        if not isinstance(data, Mapping):
            return None
        data = data.get(part)
    return data


def text(data: object, path: str) -> str:
    value = get_path(data, path)
    return value if isinstance(value, str) else ""


def items(data: object, path: str) -> list[Mapping[str, object]]:
    value = get_path(data, path)
    return [v for v in value if isinstance(v, Mapping)] if isinstance(value, list) else []


def required(data: object, path: str) -> str:
    value = text(data, path)
    if not value:
        from models.discovery_error import ProviderError
        raise ProviderError("Provider response is missing an identifier", details={"field": path})
    return value


def pick(data: object, *paths: str) -> dict[str, object]:
    """Allow-list properties; only listed fields ever leave a provider."""
    found = {p: get_path(data, p) for p in paths}
    return {p: v for p, v in found.items() if v is not None}
