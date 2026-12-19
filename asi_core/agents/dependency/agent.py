from asi_core.agents.common import Finding, records, ref, result

class DependencyAgent:
    """Validate a supplied dependency graph without contacting any asset."""
    name = "dependency"

    def analyze(self, payload: dict):
        assets = records(payload, "assets")
        edges = records(payload, "edges")
        ids = {str(a.get("id")) for a in assets if a.get("id")}
        findings = []
        seen = set()
        adjacency = {asset_id: [] for asset_id in ids}
        for index, edge in enumerate(edges):
            edge_ref = ref(edge, f"edge-{index}")
            source, target = str(edge.get("source_asset_id", "")), str(edge.get("target_asset_id", ""))
            if not source or not target or source not in ids or target not in ids:
                findings.append(Finding("DEPENDENCY_DANGLING_EDGE", "medium", "Dependency references an unknown asset",
                    "At least one endpoint is absent from the supplied inventory.", (edge_ref,), "high"))
                continue
            pair = (source, target, str(edge.get("relationship", "depends_on")))
            if pair in seen:
                findings.append(Finding("DEPENDENCY_DUPLICATE_EDGE", "low", "Duplicate dependency relationship",
                    "The same directed relationship appears more than once.", (edge_ref,), "high"))
            seen.add(pair)
            adjacency[source].append(target)
            if source == target:
                findings.append(Finding("DEPENDENCY_SELF_REFERENCE", "medium", "Asset depends on itself",
                    "A self-referential dependency may indicate malformed inventory data.", (edge_ref,), "high"))
        # Bounded DFS identifies cycles in the supplied graph only.
        visiting, visited, cycle_nodes = set(), set(), set()
        def visit(node):
            if node in visiting:
                cycle_nodes.add(node)
                return
            if node in visited:
                return
            visiting.add(node)
            for child in adjacency.get(node, []):
                if child in visiting:
                    cycle_nodes.update((node, child))
                else:
                    visit(child)
            visiting.remove(node)
            visited.add(node)
        if len(ids) <= 5000:
            for node in ids:
                visit(node)
        for node in sorted(cycle_nodes):
            findings.append(Finding("DEPENDENCY_CYCLE", "medium", "Dependency cycle detected",
                "A cycle exists in the supplied directed dependency graph; confirm whether it reflects a real dependency.", (node,), "medium"))
        return result(self.name, f"Validated {len(assets)} assets and {len(edges)} dependency edges.", findings,
                      metrics={"assets": len(assets), "edges": len(edges), "cycle_nodes": len(cycle_nodes)})
