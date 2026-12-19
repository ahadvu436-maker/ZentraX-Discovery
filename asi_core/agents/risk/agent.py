from asi_core.agents.registry import AgentResult
class RiskAgent:
    name = "risk"
    def analyze(self, payload: dict) -> AgentResult:
        findings = payload.get("findings", [])
        if not isinstance(findings, list): raise ValueError("findings must be a list")
        return AgentResult(self.name, f"Received {len(findings)} findings. Risk scoring requires evidence and validated context.")