"""Small deterministic output checks; not a substitute for expert evaluation."""
from dataclasses import dataclass

@dataclass(frozen=True)
class EvaluationResult:
    passed: bool
    checks: dict[str, bool]
    score: float

def evaluate_answer(answer: str, required_phrases: list[str] | None = None) -> EvaluationResult:
    if not isinstance(answer, str):
        raise TypeError("answer must be text")
    required_phrases = required_phrases or []
    if not isinstance(required_phrases, list) or len(required_phrases) > 100:
        raise ValueError("required_phrases must contain at most 100 items")
    text = answer.strip().lower()
    checks = {"non_empty": bool(text)}
    for phrase in required_phrases:
        if not isinstance(phrase, str) or not phrase.strip():
            raise ValueError("required phrases must be non-empty strings")
        checks[f"contains:{phrase[:60]}"] = phrase.lower() in text
    score = sum(checks.values()) / len(checks)
    return EvaluationResult(all(checks.values()), checks, round(score, 4))
