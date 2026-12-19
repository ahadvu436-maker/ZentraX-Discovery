from asi_core.agents.registry import AgentResult
class InfrastructureAgent:
    name = "infrastructure"
    def analyze(self, payload: dict) -> AgentResult:
        assets = payload.get("assets", [])
        if not isinstance(assets, list): raise ValueError("assets must be a list")
        return AgentResult(self.name, f"Received {len(assets)} inventory assets for authorized review.")