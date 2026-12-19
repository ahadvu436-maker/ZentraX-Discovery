from asi_core.agents.registry import AgentRegistry, AgentResult

class SupervisorAgent:
    name = "supervisor"
    def __init__(self, registry: AgentRegistry): self.registry = registry
    def dispatch_analysis(self, name: str, payload: dict) -> AgentResult:
        # Dispatch is limited to explicitly registered analysis methods.
        return self.registry.get(name).analyze(payload)