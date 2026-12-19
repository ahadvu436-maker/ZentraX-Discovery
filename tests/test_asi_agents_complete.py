import unittest
from asi_core.agents.infrastructure.agent import InfrastructureAgent
from asi_core.agents.exposure.agent import ExposureAgent
from asi_core.agents.historical.agent import HistoricalAgent
from asi_core.agents.risk.agent import RiskAgent
from asi_core.agents.dependency.agent import DependencyAgent
from asi_core.agents.recovery.agent import RecoveryAgent
from asi_core.agents.registry import AgentRegistry

class SpecialistAgentTests(unittest.TestCase):
    def test_infrastructure_flags_missing_owner(self):
        result = InfrastructureAgent().analyze({"assets": [{"id": "db1", "name": "db", "criticality": "critical"}]})
        self.assertIn("INFRA_CRITICAL_OWNER_MISSING", {f.code for f in result.findings})

    def test_exposure_requires_authorized_scope_and_evidence(self):
        result = ExposureAgent().analyze({"observations": [{"id": "o1", "exposure_type": "public_admin", "in_authorized_scope": True, "evidence": "owner-provided record"}]})
        self.assertEqual(result.metrics["network_actions"], 0)
        self.assertIn("EXPOSURE_REVIEW_REQUIRED", {f.code for f in result.findings})

    def test_historical_does_not_assume_missing_telemetry_is_clean(self):
        result = HistoricalAgent().analyze({"events": [{"id": "e1"}]})
        self.assertIn("HISTORY_TIMESTAMP_MISSING", {f.code for f in result.findings})

    def test_risk_unknown_severity_not_scored(self):
        result = RiskAgent().analyze({"findings": [{"id": "f1", "severity": "mystery"}]})
        self.assertEqual(result.metrics["weighted_average_severity_indicator"], 0)
        self.assertIn("RISK_SEVERITY_UNKNOWN", {f.code for f in result.findings})

    def test_dependency_dangling_edge(self):
        result = DependencyAgent().analyze({"assets": [{"id": "a"}], "edges": [{"id": "e", "source_asset_id": "a", "target_asset_id": "missing"}]})
        self.assertIn("DEPENDENCY_DANGLING_EDGE", {f.code for f in result.findings})

    def test_recovery_requires_measured_rto_rpo_and_restore_evidence(self):
        result = RecoveryAgent().analyze({"backups": [{"id": "b1"}]})
        codes = {f.code for f in result.findings}
        self.assertIn("RECOVERY_RESTORE_EVIDENCE_MISSING", codes)
        self.assertIn("RECOVERY_OBJECTIVES_UNMEASURED", codes)

    def test_agents_reject_malformed_payloads(self):
        for agent, key in [(InfrastructureAgent(), "assets"), (ExposureAgent(), "observations"), (HistoricalAgent(), "events"), (RiskAgent(), "findings"), (DependencyAgent(), "assets"), (RecoveryAgent(), "backups")]:
            with self.subTest(agent=agent.name), self.assertRaises(ValueError):
                agent.analyze({key: "not-a-list"})

    def test_registry_rejects_duplicate_agent(self):
        registry = AgentRegistry()
        agent = InfrastructureAgent()
        registry.register(agent)
        with self.assertRaises(ValueError):
            registry.register(agent)

if __name__ == "__main__":
    unittest.main()
