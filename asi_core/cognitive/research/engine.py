from dataclasses import dataclass

@dataclass(frozen=True)
class ResearchBrief:
    question: str
    evidence_items: tuple[str, ...]
    gaps: tuple[str, ...]

class ResearchEngine:
    """Organizes supplied sources; it does not browse or assert source truth."""
    def compile(self, question: str, sources: list[str]) -> ResearchBrief:
        if not question.strip(): raise ValueError("question is required")
        cleaned = tuple(s.strip()[:4000] for s in sources if s and s.strip())
        return ResearchBrief(question, cleaned, ("Independent source verification", "Check recency and provenance"))