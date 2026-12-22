from types import SimpleNamespace
from unittest.mock import patch

from backend.app.asi_api import ChatRequest, chat


def test_chat_uses_approved_model_tier_and_does_not_require_a_scan():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="viewer", asi_user_id=None))
    payload = ChatRequest(prompt="Explain the difference between RTO and RPO.", model_tier="fast")
    with patch("backend.app.asi_api._enforce_rate_limit") as rate_limit,          patch("backend.app.asi_api.ProviderConfig.from_env", return_value=object()) as config,          patch("backend.app.asi_api.ASIOneProvider"),          patch("backend.app.asi_api.IntelligenceService") as service:
        service.return_value.ask.return_value = {
            "answer": "RTO is recovery time; RPO is recovery point.",
            "provider": "asi_one",
            "status": "completed",
        }
        result = chat(payload, request, tenant_id="tenant-a")
    assert result["status"] == "completed"
    config.assert_called_once_with(tier="fast")
    rate_limit.assert_called_once_with("tenant-a", "chat", limit=10)


def test_chat_rejects_blank_question():
    from pydantic import ValidationError
    import pytest

    with pytest.raises(ValidationError):
        ChatRequest(prompt="   ")
