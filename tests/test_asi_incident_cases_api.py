from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi import HTTPException

from backend.app.asi_api import IncidentStatusRequest, list_incident_cases, update_incident_case_status


TENANT = "12345678-1234-5678-1234-567812345678"


def test_viewer_can_list_only_tenant_incident_cases():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="viewer", asi_user_id="viewer-1"))
    with patch("backend.app.asi_api._enforce_rate_limit"), patch(
        "backend.app.postgres_incident_repository.PostgresIncidentRepository.list_cases",
        return_value=[{"case_id": "case-1", "status": "open"}],
    ) as list_cases:
        result = list_incident_cases(request, limit=50, status="open", tenant_id=TENANT)
    assert result["count"] == 1
    list_cases.assert_called_once_with(tenant_id=TENANT, limit=50, status="open")


def test_admin_can_transition_incident_case_status():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="admin", asi_user_id="admin-1"))
    case_id = str(uuid4())
    with patch("backend.app.asi_api._enforce_rate_limit"), patch(
        "backend.app.postgres_incident_repository.PostgresIncidentRepository.update_case_status",
        return_value={"case_id": case_id, "status": "investigating"},
    ) as update_case:
        result = update_incident_case_status(
            case_id,
            IncidentStatusRequest(status="investigating"),
            request,
            tenant_id=TENANT,
        )
    assert result["case"]["status"] == "investigating"
    update_case.assert_called_once_with(
        tenant_id=TENANT,
        case_id=case_id,
        status="investigating",
        actor_user_id="admin-1",
    )


def test_viewer_cannot_change_incident_case_status():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="viewer", asi_user_id="viewer-1"))
    with patch("backend.app.asi_api._enforce_rate_limit"):
        with pytest.raises(HTTPException) as error:
            update_incident_case_status(
                str(uuid4()),
                IncidentStatusRequest(status="resolved"),
                request,
                tenant_id=TENANT,
            )
    assert error.value.status_code == 403


def test_case_status_change_requires_authenticated_oidc_actor():
    request = SimpleNamespace(state=SimpleNamespace(asi_role="admin", asi_user_id=None))
    with patch("backend.app.asi_api._enforce_rate_limit"):
        with pytest.raises(HTTPException) as error:
            update_incident_case_status(
                str(uuid4()),
                IncidentStatusRequest(status="resolved"),
                request,
                tenant_id=TENANT,
            )
    assert error.value.status_code == 403
