from dataclasses import dataclass

@dataclass(frozen=True)
class Plan:
    goal: str
    steps: tuple[str, ...]
    constraints: tuple[str, ...] = ()
    requires_human_approval: bool = True

class PlanningEngine:
    """Creates a bounded, reviewable plan; never runs the plan."""
    def create(self, goal: str, constraints: list[str] | None = None) -> Plan:
        if not isinstance(goal, str) or not goal.strip() or len(goal) > 2000:
            raise ValueError("goal must be 1..2000 characters")
        constraints = constraints or []
        if not isinstance(constraints, list) or len(constraints) > 30:
            raise ValueError("constraints must be a list of at most 30 items")
        cleaned = []
        for item in constraints:
            if not isinstance(item, str) or not item.strip() or len(item) > 500:
                raise ValueError("each constraint must be 1..500 characters")
            cleaned.append(item.strip())
        steps = (
            "Confirm authorization, ownership and scope.",
            "Collect only explicitly permitted read-only evidence.",
            "Analyze evidence and record facts, assumptions and unknowns.",
            "Present recommendations, impact and rollback considerations.",
            "Obtain authenticated human approval before state-changing work.",
            "Verify the approved outcome and retain audit evidence.",
        )
        return Plan(goal.strip(), steps, tuple(cleaned))
