from dataclasses import dataclass
@dataclass(frozen=True)
class EvaluationResult:
    passed: bool
    checks: dict[str, bool]
def evaluate_answer(answer: str, required_phrases: list[str] | None = None):
    text = answer.strip().lower(); checks = {"non_empty": bool(text)}
    for phrase in required_phrases or []: checks[f"contains:{phrase[:60]}"] = phrase.lower() in text
    return EvaluationResult(all(checks.values()), checks)