from dataclasses import dataclass

@dataclass(frozen=True)
class ResearchBrief:
    question: str
    evidence_items: tuple[str, ...]
    gaps: tuple[str, ...]

class ResearchEngine:
    """Organizes supplied sources; it does not browse or assert source truth."""
    def compile(self, question: str, sources: list[str]) -> ResearchBrief:
        if not isinstance(question, str) or not question.strip() or len(question) > 2000:
            raise ValueError("question must be 1..2000 characters")
        if not isinstance(sources, list) or len(sources) > 100:
            raise ValueError("sources must be a list of at most 100 items")
        cleaned = []
        for source in sources:
            if not isinstance(source, str):
                raise ValueError("every source must be text")
            if source.strip():
                cleaned.append(source.strip()[:4000])
        gaps = ("Independent source verification", "Check recency and provenance")
        if not cleaned:
            gaps += ("No source material was supplied",)
        return ResearchBrief(question.strip(), tuple(cleaned), gaps)
