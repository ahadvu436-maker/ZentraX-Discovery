from dataclasses import dataclass

@dataclass(frozen=True)
class Decision:
    recommendation: str
    rationale: str
    confidence: float
    needs_human_review: bool = True

class DecisionEngine:
    def recommend(self, recommendation: str, rationale: str, confidence: float) -> Decision:
        if not 0.0 <= confidence <= 1.0: raise ValueError("confidence must be between 0 and 1")
        if not recommendation.strip() or not rationale.strip(): raise ValueError("recommendation and rationale are required")
        return Decision(recommendation, rationale, confidence)