import pytest
from backend.app.security.rbac import AuthorizationError, Permission, Role, authorize, has_permission

@pytest.mark.parametrize(("role","permission","allowed"), [
    (Role.OWNER, Permission.SECURITY_CONFIGURE, True),
    (Role.ADMIN, Permission.MEMBER_MANAGE, True),
    (Role.ADMIN, Permission.ASI_CONFIGURE, True),
    (Role.ANALYST, Permission.ASI_CONFIGURE, False),
    (Role.VIEWER, Permission.ASI_CONFIGURE, False),
    (Role.ADMIN, Permission.SECURITY_CONFIGURE, False),
    (Role.ANALYST, Permission.SCAN_CREATE, True),
    (Role.ANALYST, Permission.AUDIT_READ, False),
    (Role.VIEWER, Permission.REPORT_READ, True),
    (Role.VIEWER, Permission.SCAN_CREATE, False),
])
def test_role_permission_matrix(role, permission, allowed):
    assert has_permission(role, permission) is allowed

def test_unknown_role_fails_closed():
    assert not has_permission("superuser", Permission.SCAN_CREATE)
    with pytest.raises(AuthorizationError):
        authorize("superuser", Permission.SCAN_CREATE)
