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


    def test_model_tiers_route_only_to_approved_models(self):
        with patch.dict("os.environ", {"ASI_ONE_API_KEY": "test-key"}, clear=True):
            self.assertEqual(ProviderConfig.from_env(tier="fast").model, "asi1-mini")
            self.assertEqual(ProviderConfig.from_env(tier="standard").model, "asi1")
            self.assertEqual(ProviderConfig.from_env(tier="deep").model, "asi1-ultra")

    def test_model_tier_override_must_remain_in_allowlist(self):
        with patch.dict("os.environ", {"ASI_ONE_API_KEY": "test-key", "ASI_ONE_MODEL_DEEP": "unapproved"}, clear=True):
            with self.assertRaises(ProviderError):
                ProviderConfig.from_env(tier="deep")

    def test_output_token_budget_is_bounded(self):
        with patch.dict("os.environ", {"ASI_ONE_API_KEY": "test-key", "ASI_ONE_MAX_OUTPUT_TOKENS": "5000"}, clear=True):
            with self.assertRaises(ProviderError):
                ProviderConfig.from_env()

if __name__ == "__main__":
    unittest.main()
