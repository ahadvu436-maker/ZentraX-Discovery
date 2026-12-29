"""Safe graph-based attack-path exposure simulation; no exploitation is performed."""
from __future__ import annotations
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

@dataclass(frozen=True)
class AttackPathReport:
    status: str
    paths: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]
    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "paths": [dict(x) for x in self.paths], "limitations": list(self.limitations)}

class AttackPathSimulator:
    """Find graph paths from explicitly exposed entry nodes to critical assets.

    Edges mean a supplied dependency/reachability relationship. The simulator
    does not probe, exploit, authenticate to, or modify any infrastructure.
    """
    def simulate(self, *, nodes: list[dict[str, Any]], edges: list[dict[str, str]],
                 max_paths: int = 100, max_depth: int = 12) -> AttackPathReport:
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValueError("nodes and edges must be lists")
        if len(nodes) > 5000 or len(edges) > 20000:
            raise ValueError("graph exceeds configured limits")
        if not 1 <= max_paths <= 500 or not 1 <= max_depth <= 32:
            raise ValueError("max_paths or max_depth is outside the allowed range")
        by_id: dict[str, dict[str, Any]] = {}
        for node in nodes:
            if not isinstance(node, dict): raise ValueError("each node must be an object")
            node_id = node.get("id")
            if not isinstance(node_id, str) or not node_id.strip() or len(node_id) > 256 or node_id in by_id:
                raise ValueError("node IDs must be unique, non-empty bounded strings")
            by_id[node_id] = node
        graph: dict[str, list[str]] = defaultdict(list)
        for edge in edges:
            if not isinstance(edge, dict): raise ValueError("each edge must be an object")
            source, target = edge.get("source"), edge.get("target")
            if source not in by_id or target not in by_id:
                raise ValueError("edge references an unknown node")
            if source == target: continue
            graph[source].append(target)
        entries = sorted(k for k,v in by_id.items() if v.get("internet_exposed") is True)
        crowns = {k for k,v in by_id.items() if v.get("critical_asset") is True}
        paths: list[dict[str, Any]] = []
        for start in entries:
            queue = deque([(start, [start])])
            while queue and len(paths) < max_paths:
                current, path = queue.popleft()
                if current in crowns:
                    paths.append({"entry_node": start, "critical_asset": current,
                        "node_path": path, "hop_count": len(path)-1,
                        "evidence_refs": list(dict.fromkeys(
                            ref
                            for node_id in path
                            for ref in (
                                (by_id[node_id].get("evidence_refs") if isinstance(by_id[node_id].get("evidence_refs"), list) else [])
                                + ([by_id[node_id].get("evidence_ref")] if isinstance(by_id[node_id].get("evidence_ref"), str) else [])
                            )
                            if isinstance(ref, str) and ref.strip()
                        )),
                        "explanation": "A supplied exposure/dependency graph contains a path from an internet-exposed node to a critical asset.",
                        "confidence": "depends_on_graph_quality", "status": "simulated_path_requires_validation"})
                    continue
                if len(path)-1 >= max_depth: continue
                for nxt in sorted(graph.get(current, [])):
                    if nxt not in path: queue.append((nxt, path+[nxt]))
        paths.sort(key=lambda p:(p["hop_count"],p["entry_node"],p["critical_asset"],p["node_path"]))
        return AttackPathReport("simulation_only", tuple(paths[:max_paths]), (
            "Paths reflect only supplied graph edges; they do not prove network reachability or exploitability.",
            "No scanning, exploit attempts, credential use, cloud API calls or infrastructure changes occur.",
            "Caller must provide tenant-authorized inventory and evidence references.",
            "Missing or stale dependency edges can hide paths or create false paths.",
        ))
