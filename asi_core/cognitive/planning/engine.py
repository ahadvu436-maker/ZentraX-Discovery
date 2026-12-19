from dataclasses import dataclass

@dataclass(frozen=True)
class Plan:
    goal: str
    steps: tuple[str, ...]
    requires_human_approval: bool = True

class PlanningEngine:
    """Creates a bounded, reviewable plan; never runs the plan."""
    def create(self, goal: str, constraints: list[str] | None = None) -> Plan:
        if not goal.strip() or len(goal) > 2000: raise ValueError("goal must be 1..2000 characters")
        constraints = constraints or []
        steps = (f"Confirm authorization and scope for: {goal}", "Collect read-only evidence",
                 "Analyze evidence and record uncertainty", "Present recommendations for human review",
                 "Obtain explicit approval before any state-changing action", "Verify outcome and audit it")
        return Plan(goal, steps)