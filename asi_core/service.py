"""Application service for the first, non-autonomous Intelligence Core slice."""
from __future__ import annotations

from .provider import ASIOneProvider
from .safety import build_messages


class IntelligenceService:
    def __init__(self, provider: ASIOneProvider):
        self._provider = provider

    def ask(self, *, tenant_id: str, prompt: str) -> dict[str, str]:
        messages = build_messages(prompt, tenant_id)
        answer = self._provider.complete(messages)
        return {
            "answer": answer,
            "provider": "asi_one",
            "model_role": "external_model_adapter",
            "status": "completed",
        }
