import unittest
from unittest.mock import patch

from asi_core.provider import ASIOneProvider, ProviderConfig, ProviderError
from asi_core.safety import build_messages
from asi_core.service import IntelligenceService


class FakeProvider:
    def complete(self, messages):
        self.messages = messages
        return "Evidence-based answer"


class ASICoreTests(unittest.TestCase):
    def test_requires_tenant_and_nonempty_prompt(self):
        with self.assertRaises(ValueError):
            build_messages("hello", "")
        with self.assertRaises(ValueError):
            build_messages("  ", "tenant-a")

    def test_policy_and_user_prompt_are_separate_messages(self):
        messages = build_messages("Review this authorized inventory", "tenant-a")
        self.assertEqual([m["role"] for m in messages], ["system", "user"])
        self.assertIn("not artificial superintelligence", messages[0]["content"])

    def test_service_returns_provider_answer(self):
        provider = FakeProvider()
        result = IntelligenceService(provider).ask(tenant_id="tenant-a", prompt="Summarize evidence")
        self.assertEqual(result["answer"], "Evidence-based answer")
        self.assertEqual(result["provider"], "asi_one")

    def test_invalid_model_is_rejected(self):
        with patch.dict("os.environ", {"ASI_ONE_API_KEY": "test-key", "ASI_ONE_MODEL": "unknown"}):
            with self.assertRaises(ProviderError):
                ProviderConfig.from_env()

    def test_provider_rejects_tool_role(self):
        provider = ASIOneProvider(ProviderConfig(api_key="test-key"))
        with self.assertRaises(ValueError):
            provider.complete([{"role": "tool", "content": "run this"}])


if __name__ == "__main__":
    unittest.main()
