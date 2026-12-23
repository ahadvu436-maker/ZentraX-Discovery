from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi import HTTPException

from backend.app.asi_api import (
    ResponseApprovalCreateRequest,
    ResponseApprovalDecisionRequest,
    create_response_approval,
    decide_response_approval,
    list_response_approvals,
)


TENANT = "12345678-1234-5678-1234-567812345678"
REQUESTER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
APPROVER = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


def test_response_approval_requires_authenticated_oidc_identity():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="admin", asi_user_id=None))
    payload = ResponseApprovalCreateRequest(
        incident_id="incident-1",
        actions=[{
            "action": "isolate_compute",
            "target_id": "i-123",
            "reason": "Contain suspected compromise.",
        }],
        evidence_refs=["finding-123"],
    )
    with pytest.raises(HTTPException) as error:
        create_response_approval(payload, request, tenant_id=TENANT)
    assert error.value.status_code == 403


def test_admin_can_create_preview_bound_approval_request():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="admin", asi_user_id=REQUESTER))
    payload = ResponseApprovalCreateRequest(
        incident_id="incident-1",
        actions=[{
            "action": "isolate_compute",
            "target_id": "i-123",
            "reason": "Contain suspected compromise.",
        }],
        evidence_refs=["finding-123"],
    )
    with patch("backend.app.asi_api._enforce_rate_limit"), patch(
        "backend.app.postgres_response_approval_repository.PostgresResponseApprovalRepository.create_request",
        return_value={"approval_id": "approval-1", "status": "pending", "execution_enabled": False},
    ) as create_request:
        result = create_response_approval(payload, request, tenant_id=TENANT)
    assert result["preview"]["execution_enabled"] is False
    assert result["approval"]["status"] == "pending"
    assert result["production_mutations_enabled"] is False
    assert create_request.call_args.kwargs["requested_by"] == REQUESTER


def test_independent_admin_can_record_decision_without_executing_action():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="admin", asi_user_id=APPROVER))
    payload = ResponseApprovalDecisionRequest(decision="approved")
    with patch("backend.app.asi_api._enforce_rate_limit"), patch(
        "backend.app.postgres_response_approval_repository.PostgresResponseApprovalRepository.decide",
        return_value={"approval_id": "approval-1", "status": "approved", "execution_enabled": False},
    ) as decide:
        result = decide_response_approval("approval-1", payload, request, tenant_id=TENANT)
    assert result["approval"]["status"] == "approved"
    assert result["execution_enabled"] is False
    decide.assert_called_once_with(
        tenant_id=TENANT,
        approval_id="approval-1",
        decision="approved",
        actor_user_id=APPROVER,
    )


def test_admin_can_list_pending_approval_queue():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="admin", asi_user_id=APPROVER))
    with patch("backend.app.asi_api._enforce_rate_limit"), patch(
        "backend.app.postgres_response_approval_repository.PostgresResponseApprovalRepository.list_requests",
        return_value=[{"approval_id": "approval-1", "status": "pending", "execution_enabled": False}],
    ) as list_requests:
        result = list_response_approvals(request, status="pending", limit=20, tenant_id=TENANT)
    assert result["count"] == 1
    assert result["approvals"][0]["status"] == "pending"
    list_requests.assert_called_once_with(tenant_id=TENANT, status="pending", limit=20)
