"""Synchronous, bounded specialist orchestration. No autonomous tool execution."""
from dataclasses import dataclass
from asi_core.agents.registry import AgentRegistry, AgentResult

@dataclass(frozen=True)
class WorkflowResult:
    tenant_id: str
    results: tuple[AgentResult, ...]

class AnalysisWorkflow:
    def __init__(self, registry: AgentRegistry):
        self._registry = registry

    def run(self, tenant_id: str, tasks: dict[str, dict]) -> WorkflowResult:
        if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 128:
            raise ValueError("valid tenant_id is required")
        if not isinstance(tasks, dict) or not 1 <= len(tasks) <= 6:
            raise ValueError("workflow requires 1..6 specialist tasks")
        results = []
        for name, payload in tasks.items():
            if not isinstance(name, str) or not isinstance(payload, dict):
                raise ValueError("each task must map a specialist name to an object payload")
            results.append(self._registry.get(name).analyze(payload))
        return WorkflowResult(tenant_id, tuple(results))
