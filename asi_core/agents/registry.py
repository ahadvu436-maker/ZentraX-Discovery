from dataclasses import dataclass
from typing import Protocol

@dataclass(frozen=True)
class AgentResult:
    agent: str
    summary: str
    evidence_refs: tuple[str, ...] = ()
    status: str = "analysis_only"

class SpecialistAgent(Protocol):
    name: str
    def analyze(self, payload: dict) -> AgentResult: ...

class AgentRegistry:
    def __init__(self): self._agents: dict[str, SpecialistAgent] = {}
    def register(self, agent: SpecialistAgent) -> None:
        if not agent.name or agent.name in self._agents: raise ValueError("agent name must be unique and non-empty")
        self._agents[agent.name] = agent
    def get(self, name: str) -> SpecialistAgent:
        try: return self._agents[name]
        except KeyError: raise LookupError("unknown specialist agent") from None
    def names(self) -> tuple[str, ...]: return tuple(sorted(self._agents))