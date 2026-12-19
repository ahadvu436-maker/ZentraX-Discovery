"""Shared validation and evidence helpers for defensive, offline analysis agents."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any

@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    title: str
    description: str
    evidence_refs: tuple[str, ...] = ()
    confidence: str = "medium"
    recommendation: str = "Validate the evidence with the system owner."

def records(payload: dict[str, Any], key: str, *, maximum: int = 5000) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    value = payload.get(key, [])
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{key} must be a list with at most {maximum} records")
    if any(not isinstance(item, dict) for item in value):
        raise ValueError(f"every {key} entry must be an object")
    return value

def ref(item: dict[str, Any], fallback: str) -> str:
    value = item.get("id") or item.get("asset_id") or item.get("event_id") or fallback
    return str(value)[:200]

def result(agent: str, summary: str, findings: list[Finding], *, status: str = "analysis_only", metrics: dict[str, Any] | None = None):
    from asi_core.agents.registry import AgentResult
    refs = tuple(sorted({r for f in findings for r in f.evidence_refs}))
    return AgentResult(agent=agent, summary=summary, evidence_refs=refs, status=status,
                       findings=tuple(findings), metrics=metrics or {})
