from asi_core.agents.registry import AgentResult
class RecoveryAgent:
    name = "recovery"
    def analyze(self, payload: dict) -> AgentResult:
        backups = payload.get("backups", [])
        if not isinstance(backups, list): raise ValueError("backups must be a list")
        return AgentResult(self.name, f"Received {len(backups)} backup records. No restore action is performed by this agent.")