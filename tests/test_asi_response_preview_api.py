from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from backend.app.asi_api import ResponsePreviewRequest, preview_response_plan


def _payload():
    return ResponsePreviewRequest(
        incident_id="inc-2026-001",
        actions=[
            {
                "action": "isolate_compute",
                "target_id": "i-0123456789",
                "reason": "Contain a suspected compromised workload.",
            }
        ],
        evidence_refs=["finding-1"],
    )


def test_response_preview_requires_configure_permission():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="viewer", asi_user_id="viewer-1"))
    with patch("backend.app.asi_api._enforce_rate_limit"):
        with pytest.raises(HTTPException) as error:
            preview_response_plan(_payload(), request, tenant_id="tenant-a")
    assert error.value.status_code == 403


def test_admin_can_create_preview_but_no_action_is_executed():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="admin", asi_user_id="admin-1"))
    with patch("backend.app.asi_api._enforce_rate_limit") as rate_limit:
        result = preview_response_plan(_payload(), request, tenant_id="tenant-a")
    assert result["status"] == "preview_only"
    assert result["execution_enabled"] is False
    assert result["production_mutations_enabled"] is False
    assert result["steps"][0]["requires_human_approval"] is True
    rate_limit.assert_called_once_with("tenant-a", "response-preview", limit=10)


def test_response_preview_rejects_unknown_action_at_request_validation():
    with pytest.raises(Exception):
        ResponsePreviewRequest(
            incident_id="inc-1",
            actions=[{"action": "execute_shell", "target_id": "host-1", "reason": "test"}],
        )
