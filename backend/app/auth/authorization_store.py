"""Tenant-scoped access to registered scan authorization records."""
from __future__ import annotations
from typing import Any, Iterable

from backend.app.auth.authorization import verify_authorization_record
from backend.app.persistence.postgres import tenant_connection


def verify_registered_authorization(
    *, tenant_id: str, reference: str, provider: str,
    requested_scope: Iterable[str],
) -> dict[str, Any]:
    """Load authorization only inside the tenant's RLS context, then validate it."""
    with tenant_connection(tenant_id) as conn:
        record = conn.execute(
            """SELECT tenant_id::text AS tenant_id, reference, provider, scope,
                      status, approved_by, valid_from, valid_until, revoked_at
               FROM authorization_records
               WHERE tenant_id = %s AND reference = %s""",
            (tenant_id, reference),
        ).fetchone()
    return verify_authorization_record(
        dict(record) if record is not None else None,
        tenant_id=tenant_id,
        reference=reference,
        provider=provider,
        requested_scope=requested_scope,
    )
