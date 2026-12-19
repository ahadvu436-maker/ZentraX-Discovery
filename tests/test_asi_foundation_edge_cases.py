import json
import tempfile
import unittest
from pathlib import Path

from asi_core.agents.defaults import build_default_registry
from asi_core.cognitive.planning.engine import PlanningEngine
from asi_core.cognitive.research.engine import ResearchEngine
from asi_core.evaluation.metrics import evaluate_answer
from asi_core.memory.store import InMemoryStore
from model_training.datasets.validate import validate_jsonl

class FoundationEdgeCaseTests(unittest.TestCase):
    def test_default_registry_contains_all_six_specialists(self):
        registry = build_default_registry()
        self.assertEqual(set(registry.names()), {"infrastructure", "exposure", "historical", "risk", "dependency", "recovery"})

    def test_planner_preserves_constraints_and_requires_approval(self):
        plan = PlanningEngine().create("review cloud inventory", ["read only", "tenant scoped"])
        self.assertEqual(plan.constraints, ("read only", "tenant scoped"))
        self.assertTrue(plan.requires_human_approval)

    def test_research_rejects_non_text_sources(self):
        with self.assertRaises(ValueError):
            ResearchEngine().compile("question", ["valid", 42])

    def test_evaluation_score_is_deterministic(self):
        result = evaluate_answer("Evidence was checked", ["evidence", "checked"])
        self.assertTrue(result.passed)
        self.assertEqual(result.score, 1.0)

    def test_memory_rejects_non_text_values(self):
        with self.assertRaises(ValueError):
            InMemoryStore().put("tenant-a", "key", None)

    def test_jsonl_dataset_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "dataset.jsonl"
            path.write_text(json.dumps({"prompt": "question", "completion": "answer"}) + "\n", encoding="utf-8")
            self.assertEqual(validate_jsonl(str(path)), 1)

    def test_jsonl_rejects_blank_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "dataset.jsonl"
            path.write_text("\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                validate_jsonl(str(path))

if __name__ == "__main__":
    unittest.main()
