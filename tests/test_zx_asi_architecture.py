import unittest
from asi_core.agents.registry import AgentRegistry
from asi_core.agents.infrastructure.agent import InfrastructureAgent
from asi_core.agents.exposure.agent import ExposureAgent
from asi_core.orchestration.workflow import AnalysisWorkflow
from asi_core.memory.store import InMemoryStore
from asi_core.knowledge.documents import KnowledgeCatalog, KnowledgeDocument
from asi_core.learning.feedback import FeedbackLedger
from asi_core.evaluation.metrics import evaluate_answer
from asi_core.governance.approvals import ApprovalLedger
from safety.policy_engine.policy import ActionPolicy, authorize_action
from safety.access_control.tenant import require_tenant
from safety.audit.events import AuditLog

class ArchitectureTests(unittest.TestCase):
 def test_agent_workflow(self):
  r=AgentRegistry(); r.register(InfrastructureAgent()); r.register(ExposureAgent())
  result=AnalysisWorkflow(r).run("tenant-a", {"infrastructure":{"assets":[{"id":"asset-1","name":"fixture","provider":"demo","region":"test","criticality":"low"}]}, "exposure":{"observations":[]}})
  self.assertEqual(len(result.results),2)
 def test_memory_is_tenant_scoped(self):
  s=InMemoryStore(); s.put("a","k","secret"); self.assertIsNone(s.get("b","k"))
 def test_knowledge_is_tenant_scoped(self):
  c=KnowledgeCatalog(); c.add(KnowledgeDocument("a","1","cloud security","fixture")); self.assertEqual(c.search("b","cloud"),[])
 def test_feedback_rating(self):
  with self.assertRaises(ValueError): FeedbackLedger().record("a","run",9)
 def test_evaluation(self):
  self.assertTrue(evaluate_answer("Evidence reviewed",["evidence"]).passed)
  self.assertFalse(evaluate_answer("",[]).passed)
 def test_approval_tenant_binding(self):
  a=ApprovalLedger(); a.request("r1","a","change")
  with self.assertRaises(LookupError): a.approve("r1","b")
 def test_mutation_needs_approval(self):
  self.assertFalse(authorize_action(ActionPolicy("delete",False,True,False)))
  self.assertTrue(authorize_action(ActionPolicy("delete",False,True,True)))
 def test_tenant_required(self):
  with self.assertRaises(PermissionError): require_tenant("")
 def test_audit_tenant_filter(self):
  a=AuditLog(); a.append("a","analysis","user","ok"); self.assertEqual(a.for_tenant("b"),())

if __name__ == "__main__": unittest.main()