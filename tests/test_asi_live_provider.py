"""Optional live ASI:One connectivity test.

Set ASI_ONE_API_KEY in the environment to enable this test. It never prints
or persists the credential and makes one small, non-streaming API request.
"""
import os
import unittest

from asi_core.provider import ASIOneProvider, ProviderConfig


@unittest.skipUnless(os.getenv("ASI_ONE_API_KEY", "").strip(), "ASI_ONE_API_KEY is not configured")
class ASIOneLiveProviderTests(unittest.TestCase):
    def test_live_chat_completion(self):
        provider = ASIOneProvider(ProviderConfig.from_env())
        answer = provider.complete([
            {"role": "user", "content": "Reply with exactly: ZENTRAX_API_OK"}
        ])
        self.assertIsInstance(answer, str)
        self.assertTrue(answer.strip())


if __name__ == "__main__":
    unittest.main()
