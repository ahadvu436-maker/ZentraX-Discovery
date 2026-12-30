from __future__ import annotations

from typing import Mapping


def tags_from_pairs(pairs: object) -> dict[str, str]:
    """AWS style: [{"Key": k, "Value": v}]."""
    if not isinstance(pairs, list):
        return {}
    return {str(p["Key"]): str(p.get("Value", "")) for p in pairs
            if isinstance(p, Mapping) and "Key" in p}


def tags_from_mapping(tags: object) -> dict[str, str]:
    """Azure tags and GCP labels."""
    if not isinstance(tags, Mapping):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in tags.items()}
