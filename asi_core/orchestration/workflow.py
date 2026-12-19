from dataclasses import dataclass
from asi_core.agents.registry import AgentRegistry, AgentResult
@dataclass(frozen=True)
class WorkflowResult:
    tenant_id: str
    results: tuple[AgentResult, ...]
class AnalysisWorkflow:
    """Runs only explicitly selected specialist analyses; never executes remediation."""
    def __init__(self, registry: AgentRegistry): self._registry = registry
    def run(self, tenant_id: str, tasks: dict[str, dict]) -> WorkflowResult:
        if not tenant_id: raise ValueError("tenant_id is required")
        if not tasks or len(tasks) > 6: raise ValueError("workflow requires 1..6 tasks")
        results = tuple(self._registry.get(name).analyze(payload) for name, payload in tasks.items())
        return WorkflowResult(tenant_id, results)