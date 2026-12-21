"""Append-only, tenant-scoped hash-chained PostgreSQL audit events."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from typing import Any, Callable
from uuid import UUID


class PostgresAuditChainError(RuntimeError):
    """Raised when audit evidence cannot be safely appended or verified."""


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        default=lambda value: value.isoformat() if hasattr(value, "isoformat") else str(value),
    ).encode("utf-8")


def _event_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


def append_audit_event(
    cursor: Any, *, tenant_id: str, action: str, resource_type: str,
    resource_id: str | None, authorization_reference: str | None,
    event_data: dict[str, Any], actor_user_id: str | None = None,
) -> dict[str, Any]:
    """Append one event inside the caller's transaction, serializing a tenant's chain."""
    tenant_id = str(UUID(tenant_id))
    if not action or not resource_type:
        raise ValueError("Audit action and resource type are required.")
    if not isinstance(event_data, dict):
        raise ValueError("Audit event data must be an object.")

    # Transaction-scoped advisory lock prevents concurrent writers for this tenant
    # from observing the same predecessor hash.
    cursor.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (tenant_id,))
    cursor.execute(
        "SELECT event_hash FROM audit_events WHERE tenant_id=%s ORDER BY id DESC LIMIT 1",
        (tenant_id,),
    )
    previous = cursor.fetchone()
    previous_hash = previous[0] if previous else None
    cursor.execute("SELECT clock_timestamp()")
    created_at = cursor.fetchone()[0]
    actor = str(UUID(actor_user_id)) if actor_user_id else None
    payload = {
        "tenant_id": tenant_id,
        "actor_user_id": actor,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "authorization_reference": authorization_reference,
        "event_data": event_data,
        "previous_hash": previous_hash,
        "created_at": created_at.isoformat(),
    }
    event_hash = _event_hash(payload)
    cursor.execute(
        """INSERT INTO audit_events
        (tenant_id, actor_user_id, action, resource_type, resource_id,
         authorization_reference, event_data, previous_hash, event_hash, created_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)
        RETURNING id, created_at""",
        (tenant_id, actor, action, resource_type, resource_id,
         authorization_reference, json.dumps(event_data, sort_keys=True, default=str),
         previous_hash, event_hash, created_at),
    )
    row = cursor.fetchone()
    return {"id": row[0], "event_hash": event_hash, "previous_hash": previous_hash,
            "created_at": row[1].isoformat()}


def verify_audit_rows(rows: list[tuple[Any, ...]], tenant_id: str) -> dict[str, Any]:
    """Verify ordering, predecessor links, and each canonical event digest."""
    tenant_id = str(UUID(tenant_id))
    previous_hash = None
    for row in rows:
        # id, tenant_id, actor_user_id, action, resource_type, resource_id,
        # authorization_reference, event_data, previous_hash, event_hash, created_at
        (event_id, row_tenant, actor, action, resource_type, resource_id,
         authorization_reference, event_data, stored_previous, stored_hash, created_at) = row
        data = event_data if isinstance(event_data, dict) else json.loads(event_data)
        payload = {
            "tenant_id": str(row_tenant),
            "actor_user_id": str(actor) if actor else None,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "authorization_reference": authorization_reference,
            "event_data": data,
            "previous_hash": stored_previous,
            "created_at": created_at.isoformat(),
        }
        if str(row_tenant) != tenant_id:
            return {"valid": False, "checked_events": 0, "first_invalid_event_id": event_id}
        if stored_previous != previous_hash or _event_hash(payload) != stored_hash:
            return {"valid": False, "checked_events": 0, "first_invalid_event_id": event_id}
        previous_hash = stored_hash
    return {"valid": True, "checked_events": len(rows),
            "last_event_hash": previous_hash}


class PostgresAuditChainRepository:
    def __init__(self, *, dsn: str | None = None,
                 connect_factory: Callable[..., Any] | None = None) -> None:
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise PostgresAuditChainError("ZENTRAX_POSTGRES_DSN is required.")
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise PostgresAuditChainError("PostgreSQL pool support is not installed.") from exc
        return pooled_connection()

    def list_events(self, *, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        tenant_id = str(UUID(tenant_id))
        if not 1 <= limit <= 500:
            raise ValueError("Audit event limit must be between 1 and 500.")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cur.execute(
                    """SELECT id, actor_user_id, action, resource_type, resource_id,
                    authorization_reference, event_data, previous_hash, event_hash, created_at
                    FROM audit_events WHERE tenant_id=%s ORDER BY id DESC LIMIT %s""",
                    (tenant_id, limit),
                )
                rows = cur.fetchall()
        return [{
            "id": row[0], "actor_user_id": str(row[1]) if row[1] else None,
            "action": row[2], "resource_type": row[3], "resource_id": row[4],
            "authorization_reference": row[5], "event_data": row[6],
            "previous_hash": row[7], "event_hash": row[8],
            "created_at": row[9].isoformat(),
        } for row in rows]

    def verify(self, *, tenant_id: str) -> dict[str, Any]:
        tenant_id = str(UUID(tenant_id))
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cur.execute(
                    """SELECT id, tenant_id, actor_user_id, action, resource_type,
                    resource_id, authorization_reference, event_data, previous_hash,
                    event_hash, created_at
                    FROM audit_events WHERE tenant_id=%s ORDER BY id ASC""",
                    (tenant_id,),
                )
                rows = cur.fetchall()
        return verify_audit_rows(rows, tenant_id)
