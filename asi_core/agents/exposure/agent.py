from asi_core.agents.registry import AgentResult
class ExposureAgent:
    name = "exposure"
    def analyze(self, payload: dict) -> AgentResult:
        observations = payload.get("observations", [])
        if not isinstance(observations, list): raise ValueError("observations must be a list")
        return AgentResult(self.name, f"Received {len(observations)} exposure observations; public reachability alone is not proof of vulnerability.")