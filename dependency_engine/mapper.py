"""Build conservative dependency edges from discovered asset metadata.

Only explicit references create edges; names and proximity are never treated as proof.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Any, Iterable

REFERENCE_FIELDS = {
    "depends_on": "depends_on",
    "dependency_ids": "depends_on",
    "attached_to": "attached_to",
    "attached_instance_ids": "attached_to",
    "network_id": "network",
    "subnet_id": "network",
    "vpc_id": "network",
    "security_group_ids": "network",
    "backup_vault_id": "backup",
    "backup_plan_id": "backup",
    "source_resource_id": "backup",
    "source_resource_arn": "backup",
    "backup_vault_arn": "backup",
    "backup_plan_arn": "backup",
}


def _values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if item]
    return [str(value)] if value else []


def build_dependency_map(assets: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Return nodes, evidence-backed edges, unresolved references and impact counts."""
    records = [dict(asset) for asset in assets]
    by_id: dict[str, dict[str, Any]] = {}
    for index, asset in enumerate(records):
        asset_id = str(asset.get("id") or asset.get("resource_id") or asset.get("arn") or asset.get("selfLink") or f"asset-{index}")
        if asset_id in by_id:
            raise ValueError(f"duplicate asset identifier: {asset_id}")
        asset["id"] = asset_id
        by_id[asset_id] = asset

    edges: list[dict[str, str]] = []
    unresolved: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for source_id, asset in by_id.items():
        for field, relation in REFERENCE_FIELDS.items():
            for target_id in _values(asset.get(field)):
                if target_id == source_id:
                    continue
                key = (source_id, target_id, relation)
                if key in seen:
                    continue
                seen.add(key)
                if target_id in by_id:
                    edges.append({"source": source_id, "target": target_id, "relation": relation, "evidence_field": field})
                else:
                    unresolved.append({"source": source_id, "target": target_id, "relation": relation, "evidence_field": field})

    dependents: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        dependents[edge["target"]].add(edge["source"])

    impact: dict[str, int] = {}
    for asset_id in by_id:
        visited: set[str] = set()
        queue = deque(dependents[asset_id])
        while queue:
            current = queue.popleft()
            if current in visited or current == asset_id:
                continue
            visited.add(current)
            queue.extend(dependents[current])
        impact[asset_id] = len(visited)

    return {
        "nodes": [{"id": key, "name": value.get("name", key), "type": value.get("type") or value.get("category", "unknown"), "provider": value.get("provider", "unknown")} for key, value in by_id.items()],
        "edges": edges,
        "unresolved_references": unresolved,
        "blast_radius": impact,
        "limitations": ["Edges are created only from explicit identifier references in collected metadata.", "Missing references do not prove that no dependency exists.", "This graph is not a validated application call graph."],
    }
