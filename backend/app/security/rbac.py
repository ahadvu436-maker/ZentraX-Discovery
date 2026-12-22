"""Role-based access control with explicit, fail-closed permission checks."""
from __future__ import annotations
from enum import Enum

class Role(str, Enum):
    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"

class Permission(str, Enum):
    SCAN_CREATE = "scan:create"
    SCAN_READ = "scan:read"
    REPORT_READ = "report:read"
    AUDIT_READ = "audit:read"
    MEMBER_MANAGE = "member:manage"
    SECURITY_CONFIGURE = "security:configure"
    ASI_CONFIGURE = "asi:configure"

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset({Permission.SCAN_CREATE, Permission.SCAN_READ, Permission.REPORT_READ, Permission.AUDIT_READ, Permission.MEMBER_MANAGE, Permission.ASI_CONFIGURE}),
    Role.ANALYST: frozenset({Permission.SCAN_CREATE, Permission.SCAN_READ, Permission.REPORT_READ}),
    Role.VIEWER: frozenset({Permission.SCAN_READ, Permission.REPORT_READ}),
}

class AuthorizationError(Exception):
    """Raised when a role is unknown or lacks the requested permission."""

def has_permission(role: str | Role, permission: str | Permission) -> bool:
    try:
        normalized_role = Role(role)
        normalized_permission = Permission(permission)
    except ValueError:
        return False
    return normalized_permission in ROLE_PERMISSIONS[normalized_role]

def authorize(role: str | Role, permission: str | Permission) -> None:
    if not has_permission(role, permission):
        raise AuthorizationError("The assigned role does not permit this action")
