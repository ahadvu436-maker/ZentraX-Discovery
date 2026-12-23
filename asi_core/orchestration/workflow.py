"""Synchronous, bounded specialist orchestration with output validation.

This workflow analyzes only caller-supplied, already-authorized evidence. It never
executes tools, retrieves cloud data, or performs response actions.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from typing import Any

from asi_core.agents.common import Finding
from asi_core.agents.registry import AgentRegistry, AgentResult


@dataclass(frozen=True)
class WorkflowFailure:
    agent: str
    code: str


@dataclass(frozen=True)
class WorkflowResult:
    tenant_id: str
    results: tuple[AgentResult, ...]
    errors: tuple[WorkflowFailure, ...] = ()


class AnalysisWorkflow:
    MAX_TASKS = 6
    MAX_TOTAL_PAYLOAD_BYTES = 1_000_000
    MAX_FINDINGS_PER_AGENT = 5000
    MAX_EVIDENCE_REFS = 1000

    def __init__(self, registry: AgentRegistry):
        self._registry = registry

    @staticmethod
    def _validate_result(agent_name: str, result: Any) -> AgentResult:
        if not isinstance(result, AgentResult) or result.agent != agent_name:
            raise ValueError("specialist returned an invalid result identity")
        if result.status != "analysis_only":
            raise ValueError("specialist result status is not permitted")
        if not isinstance(result.summary, str) or not result.summary.strip() or len(result.summary) > 4000:
            raise ValueError("specialist summary is invalid")
        if not isinstance(result.evidence_refs, tuple) or len(result.evidence_refs) > AnalysisWorkflow.MAX_EVIDENCE_REFS:
            raise ValueError("specialist evidence references are invalid")
        if any(not isinstance(ref, str) or not ref.strip() or len(ref) > 500 for ref in result.evidence_refs):
            raise ValueError("specialist evidence reference is invalid")
        if not isinstance(result.findings, tuple) or len(result.findings) > AnalysisWorkflow.MAX_FINDINGS_PER_AGENT:
            raise ValueError("specialist findings are invalid")
        allowed_severity = {"critical", "high", "medium", "low", "info"}
        for finding in result.findings:
            if not isinstance(finding, Finding):
                raise ValueError("specialist finding has an invalid schema")
            if not isinstance(finding.code, str) or not finding.code.strip() or len(finding.code) > 128:
                raise ValueError("specialist finding code is invalid")
            if finding.severity not in allowed_severity:
                raise ValueError("specialist finding severity is invalid")
            if not isinstance(finding.title, str) or not finding.title.strip() or len(finding.title) > 300:
                raise ValueError("specialist finding title is invalid")
            if not isinstance(finding.description, str) or len(finding.description) > 4000:
                raise ValueError("specialist finding description is invalid")
            if not isinstance(finding.evidence_refs, tuple) or len(finding.evidence_refs) > 100:
                raise ValueError("specialist finding evidence references are invalid")
            if any(not isinstance(ref, str) or not ref.strip() or len(ref) > 500 for ref in finding.evidence_refs):
                raise ValueError("specialist finding evidence reference is invalid")
            if not isinstance(finding.recommendation, str) or len(finding.recommendation) > 2000:
                raise ValueError("specialist recommendation is invalid")
        try:
            metrics = json.dumps(result.metrics, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError):
            raise ValueError("specialist metrics are not JSON-safe") from None
        if len(metrics.encode("utf-8")) > 20000:
            raise ValueError("specialist metrics exceed the configured limit")
        return result

    def run(self, tenant_id: str, tasks: dict[str, dict]) -> WorkflowResult:
        if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 128:
            raise ValueError("valid tenant_id is required")
        if not isinstance(tasks, dict) or not 1 <= len(tasks) <= self.MAX_TASKS:
            raise ValueError("workflow requires 1..6 specialist tasks")
        allowed = set(self._registry.names())
        if any(not isinstance(name, str) or name not in allowed for name in tasks):
            raise ValueError("workflow contains an unknown specialist")
        if any(not isinstance(payload, dict) for payload in tasks.values()):
            raise ValueError("each task must map a specialist name to an object payload")
        try:
            encoded = json.dumps(tasks, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            raise ValueError("workflow payload must contain JSON-safe values") from None
        if len(encoded.encode("utf-8")) > self.MAX_TOTAL_PAYLOAD_BYTES:
            raise ValueError("workflow payload exceeds the configured size limit")

        results: list[AgentResult] = []
        errors: list[WorkflowFailure] = []
        for name, payload in tasks.items():
            try:
                agent_result = self._registry.get(name).analyze(payload)
                results.append(self._validate_result(name, agent_result))
            except Exception:
                # A specialist failure must not erase other validated findings.
                # Raw exception text is intentionally not returned to API clients.
                errors.append(WorkflowFailure(agent=name, code="SPECIALIST_FAILED_OR_INVALID_OUTPUT"))
        return WorkflowResult(tenant_id, tuple(results), tuple(errors))
