from asi_core.agents.registry import AgentRegistry, AgentResult
from asi_core.orchestration.workflow import AnalysisWorkflow


class GoodAgent:
    name = "good"
    def analyze(self, payload):
        return AgentResult(agent=self.name, summary="Validated supplied evidence.")


class BrokenAgent:
    name = "broken"
    def analyze(self, payload):
        raise RuntimeError("must not leak internal exception text")


class InvalidAgent:
    name = "invalid"
    def analyze(self, payload):
        return AgentResult(agent=self.name, summary="bad", status="completed")


def registry(*agents):
    value = AgentRegistry()
    for agent in agents:
        value.register(agent)
    return value


def test_workflow_isolates_specialist_failure_and_keeps_validated_results():
    outcome = AnalysisWorkflow(registry(GoodAgent(), BrokenAgent())).run(
        "tenant-a", {"good": {"assets": []}, "broken": {"events": []}}
    )
    assert [item.agent for item in outcome.results] == ["good"]
    assert len(outcome.errors) == 1
    assert outcome.errors[0].agent == "broken"
    assert outcome.errors[0].code == "SPECIALIST_FAILED_OR_INVALID_OUTPUT"


def test_workflow_rejects_invalid_specialist_output():
    outcome = AnalysisWorkflow(registry(InvalidAgent())).run("tenant-a", {"invalid": {}})
    assert outcome.results == ()
    assert outcome.errors[0].agent == "invalid"


def test_workflow_rejects_unknown_specialist_and_oversized_or_non_json_payloads():
    workflow = AnalysisWorkflow(registry(GoodAgent()))
    try:
        workflow.run("tenant-a", {"unknown": {}})
    except ValueError as exc:
        assert "unknown specialist" in str(exc)
    else:
        raise AssertionError("unknown specialists must be rejected")

    try:
        workflow.run("tenant-a", {"good": {"blob": "x" * 1_000_001}})
    except ValueError as exc:
        assert "size limit" in str(exc)
    else:
        raise AssertionError("oversized payloads must be rejected")

    try:
        workflow.run("tenant-a", {"good": {"unsafe": object()}})
    except ValueError as exc:
        assert "JSON-safe" in str(exc)
    else:
        raise AssertionError("non-JSON payloads must be rejected")
