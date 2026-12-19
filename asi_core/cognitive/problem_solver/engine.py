from dataclasses import dataclass
from asi_core.cognitive.planning.engine import PlanningEngine, Plan

@dataclass
class ProblemSolver:
    planner: PlanningEngine
    def decompose(self, problem: str) -> Plan:
        return self.planner.create(problem)