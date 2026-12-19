"""Tenant-scoped OIDC identity-to-membership lookup."""
from __future__ import annotations
from backend.app.persistence.postgres import tenant_connection, normalize_tenant_id

class MembershipNotFoundError(LookupError):
    pass

def resolve_membership(*, tenant_id: str, issuer: str, subject: str) -> dict:
    """Resolve an already-provisioned identity; never auto-enroll by email."""
    tenant_uuid = normalize_tenant_id(tenant_id)
    if not issuer.startswith("https://") or not subject:
        raise ValueError("validated OIDC issuer and subject are required")
    with tenant_connection(tenant_uuid) as db:
        row = db.execute(
            """SELECT u.id AS user_id,u.email,u.display_name,m.role
               FROM users u
               JOIN tenant_memberships m ON m.user_id=u.id
               WHERE m.tenant_id=%s AND u.identity_provider=%s
                 AND u.identity_subject=%s""",
            (tenant_uuid,issuer,subject),
        ).fetchone()
    if row is None:
        raise MembershipNotFoundError("user is not a member of this tenant")
    return dict(row)
