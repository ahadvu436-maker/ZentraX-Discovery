"""RBAC enforcement for cloud-discovery routes across API-key and OIDC identities."""
import pytest
from fastapi import HTTPException

from backend.app.cloud_discovery_api import _CURRENT_ROLE, _require_permission
from backend.app.security.rbac import Permission, Role


@pytest.mark.parametrize(
    ("role", "permission", "allowed"),
    [
        (Role.OWNER.value, Permission.SCAN_READ, True),
        (Role.ADMIN.value, Permission.SCAN_READ, True),
        (Role.ANALYST.value, Permission.SCAN_READ, True),
        (Role.VIEWER.value, Permission.SCAN_READ, True),
        (Role.OWNER.value, Permission.SECURITY_CONFIGURE, True),
        (Role.ADMIN.value, Permission.SECURITY_CONFIGURE, False),
        (Role.ANALYST.value, Permission.SECURITY_CONFIGURE, False),
        (Role.VIEWER.value, Permission.SECURITY_CONFIGURE, False),
        (Role.OWNER.value, Permission.AUDIT_READ, True),
        (Role.ADMIN.value, Permission.AUDIT_READ, True),
        (Role.ANALYST.value, Permission.AUDIT_READ, False),
        (Role.VIEWER.value, Permission.AUDIT_READ, False),
    ],
)
def test_cloud_api_oidc_role_permissions(role, permission, allowed):
    token = _CURRENT_ROLE.set(role)
    try:
        if allowed:
            _require_permission("11111111-1111-4111-8111-111111111111", permission)
        else:
            with pytest.raises(HTTPException) as error:
                _require_permission("11111111-1111-4111-8111-111111111111", permission)
            assert error.value.status_code == 403
    finally:
        _CURRENT_ROLE.reset(token)


@pytest.mark.parametrize("invalid_role", ["", "superuser", None])
def test_cloud_api_rejects_unknown_or_missing_role(invalid_role):
    token = _CURRENT_ROLE.set(invalid_role)
    try:
        with pytest.raises(HTTPException) as error:
            _require_permission("11111111-1111-4111-8111-111111111111", Permission.SECURITY_CONFIGURE)
        assert error.value.status_code == 403
    finally:
        _CURRENT_ROLE.reset(token)


def test_api_key_role_map_is_used_when_no_oidc_role(monkeypatch):
    monkeypatch.setenv(
        "ZENTRAX_TENANT_ROLES",
        '{"11111111-1111-4111-8111-111111111111":"analyst"}',
    )
    token = _CURRENT_ROLE.set(None)
    try:
        _require_permission("11111111-1111-4111-8111-111111111111", Permission.SCAN_READ)
        with pytest.raises(HTTPException) as error:
            _require_permission("11111111-1111-4111-8111-111111111111", Permission.SECURITY_CONFIGURE)
        assert error.value.status_code == 403
    finally:
        _CURRENT_ROLE.reset(token)
