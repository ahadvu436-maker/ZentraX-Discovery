import unittest
from unittest.mock import patch
from asi_core.provider import ASIOneProvider, ProviderConfig, ProviderError
from asi_core.service import IntelligenceService
from asi_core.safety import build_messages

class FakeProvider:
    def complete(self, messages):
        self.messages = messages
        return "Evidence-based answer"

class ProviderServiceTests(unittest.TestCase):
    def test_tenant_is_not_injected_into_model_prompt(self):
        messages = build_messages("review these logs", "tenant-secret-id")
        self.assertNotIn("tenant-secret-id", str(messages))

    def test_service_returns_provider_identity(self):
        fake = FakeProvider()
        response = IntelligenceService(fake).ask(tenant_id="tenant-a", prompt="hello")
        self.assertEqual(response["answer"], "Evidence-based answer")
        self.assertEqual(response["model_role"], "external_model_adapter")

    def test_provider_rejects_invalid_messages_before_network(self):
        provider = ASIOneProvider(ProviderConfig(api_key="not-a-real-key"))
        with self.assertRaises(ValueError):
            provider.complete([])

    def test_prompt_validation(self):
        with self.assertRaises(ValueError):
            build_messages(" ", "tenant-a")
        with self.assertRaises(ValueError):
            build_messages("ok", "")

if __name__ == "__main__":
    unittest.main()
