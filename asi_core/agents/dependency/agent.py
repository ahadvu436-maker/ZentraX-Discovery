from asi_core.agents.registry import AgentResult
class DependencyAgent:
    name = "dependency"
    def analyze(self, payload: dict) -> AgentResult:
        edges = payload.get("edges", [])
        if not isinstance(edges, list): raise ValueError("edges must be a list")
        return AgentResult(self.name, f"Received {len(edges)} dependency edges for relationship review.")