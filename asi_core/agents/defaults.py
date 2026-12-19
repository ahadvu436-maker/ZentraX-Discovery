"""Construct the standard six-service analysis registry."""
from asi_core.agents.registry import AgentRegistry
from asi_core.agents.infrastructure.agent import InfrastructureAgent
from asi_core.agents.exposure.agent import ExposureAgent
from asi_core.agents.historical.agent import HistoricalAgent
from asi_core.agents.risk.agent import RiskAgent
from asi_core.agents.dependency.agent import DependencyAgent
from asi_core.agents.recovery.agent import RecoveryAgent

def build_default_registry() -> AgentRegistry:
    registry = AgentRegistry()
    for agent in (InfrastructureAgent(), ExposureAgent(), HistoricalAgent(),
                  RiskAgent(), DependencyAgent(), RecoveryAgent()):
        registry.register(agent)
    return registry
