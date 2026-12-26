"""Durable tenant-scoped ledger for sandbox-only response execution.

This repository records execution intent and outcomes. It does not call cloud
providers and does not authorize production mutations. Expired worker leases
are moved to needs_reconciliation rather than replayed automatically.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Callable
from uuid import UUID

from backend.app.postgres_audit_chain import append_audit_event


class SandboxExecutionStoreError(RuntimeError):
    """Raised when durable sandbox execution storage is unavailable."""


_ALLOWED_TERMINAL = {
    "succeeded", "failed", "rolled_back", "rollback_failed",
    "needs_reconciliation",
}
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class PostgresSandboxExecutionRepository:
    """PostgreSQL ledger; every operation sets transaction-local tenant context."""

    def __init__(self, *, dsn: str | None = None, connect_factory: Callable[..., Any] | None = None):
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise SandboxExecutionStoreError("ZENTRAX_POSTGRES_DSN is required.")
        from backend.app.postgres_runtime import pooled_connection
        return pooled_connection()

    @staticmethod
    def _tenant(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc

    @staticmethod
    def _hash(value: str, label: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 500:
            raise ValueError(f"{label} is invalid")
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    @staticmethod
    def _actor(value: str, label: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 200:
            raise ValueError(f"{label} is invalid")
        return value

    @staticmethod
    def _row(row: tuple[Any, ...]) -> dict[str, Any]:
        names = (
            "execution_id", "approval_id", "incident_id", "action_digest",
            "environment_id", "status", "worker_id", "lease_expires_at",
            "result", "error_code", "created_at", "started_at", "completed_at",
        )
        value = dict(zip(names, row))
        value["execution_id"] = str(value["execution_id"])
        value["approval_id"] = str(value["approval_id"])
        for key in ("lease_expires_at", "created_at", "started_at", "completed_at"):
            if value[key] is not None:
                value[key] = value[key].isoformat()
        return value

    def reserve(
        self, *, tenant_id: str, approval_id: str, incident_id: str,
        action_digest: str, idempotency_key: str, environment_id: str,
        authorization_reference: str, requested_by: str, approved_by: str,
    ) -> dict[str, Any]:
        tenant_id = self._tenant(tenant_id)
        try:
            approval_id = str(UUID(approval_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("approval_id must be a UUID") from exc
        if not isinstance(action_digest, str) or not _DIGEST_RE.fullmatch(action_digest):
            raise ValueError("action_digest must be a lowercase SHA-256 digest")
        if not isinstance(incident_id, str) or not incident_id.strip() or len(incident_id) > 128:
            raise ValueError("incident_id is invalid")
        if not isinstance(environment_id, str) or not environment_id.strip() or len(environment_id) > 128:
            raise ValueError("environment_id is invalid")
        requested_by = self._actor(requested_by, "requested_by")
        approved_by = self._actor(approved_by, "approved_by")
        if requested_by == approved_by:
            raise ValueError("independent approval is required")
        key_hash = self._hash(idempotency_key, "idempotency_key")
        grant_hash = self._hash(authorization_reference, "authorization_reference")

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """INSERT INTO asi_sandbox_executions
                       (tenant_id, approval_id, incident_id, action_digest,
                        idempotency_key_hash, environment_id, grant_reference_hash,
                        requested_by, approved_by)
                       SELECT %s, a.id, %s, %s, %s, %s, %s, %s, %s
                       FROM asi_response_approvals a
                       WHERE a.tenant_id=%s AND a.id=%s
                         AND a.status='approved' AND a.expires_at > now()
                         AND a.incident_id=%s AND a.action_digest=%s
                         AND a.requested_by=%s AND a.decided_by=%s
                       ON CONFLICT (tenant_id, idempotency_key_hash) DO NOTHING
                       RETURNING id, approval_id, incident_id, action_digest,
                                 environment_id, status, worker_id, lease_expires_at,
                                 result, error_code, created_at, started_at, completed_at""",
                    (tenant_id, incident_id, action_digest, key_hash, environment_id,
                     grant_hash, requested_by, approved_by, tenant_id, approval_id,
                     incident_id, action_digest, requested_by, approved_by),
                )
                row = cursor.fetchone()
                created = row is not None
                if row is None:
                    cursor.execute(
                        """SELECT id, approval_id, incident_id, action_digest,
                                  environment_id, status, worker_id, lease_expires_at,
                                  result, error_code, created_at, started_at, completed_at,
                                  idempotency_key_hash, grant_reference_hash
                           FROM asi_sandbox_executions
                           WHERE tenant_id=%s AND idempotency_key_hash=%s
                           FOR SHARE""",
                        (tenant_id, key_hash),
                    )
                    existing = cursor.fetchone()
                    if existing is None:
                        raise PermissionError("no matching unexpired approved sandbox authorization exists")
                    if (
                        existing[3] != action_digest or existing[4] != environment_id
                        or existing[13] != key_hash or existing[14] != grant_hash
                    ):
                        raise ValueError("idempotency key is already bound to different execution inputs")
                    row = existing[:13]
                execution = self._row(row)
                if created:
                    append_audit_event(
                        cursor, tenant_id=tenant_id,
                        action="asi.sandbox_execution_reserved",
                        resource_type="asi_sandbox_execution",
                        resource_id=execution["execution_id"],
                        authorization_reference=None,
                        event_data={"incident_id": incident_id, "action_digest": action_digest,
                                    "environment_id": environment_id},
                        actor_user_id=requested_by,
                    )
        return {**execution, "created": created, "execution_enabled": False,
                "production_mutations_enabled": False}

    def claim(self, *, tenant_id: str, execution_id: str, worker_id: str,
              lease_seconds: int = 60) -> dict[str, Any] | None:
        tenant_id = self._tenant(tenant_id)
        try:
            execution_id = str(UUID(execution_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("execution_id must be a UUID") from exc
        worker_id = self._actor(worker_id, "worker_id")
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or not 10 <= lease_seconds <= 300:
            raise ValueError("lease_seconds must be between 10 and 300")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """UPDATE asi_sandbox_executions
                       SET status='running', worker_id=%s,
                           lease_expires_at=now() + (%s * interval '1 second'),
                           started_at=COALESCE(started_at, now()), updated_at=now()
                       WHERE tenant_id=%s AND id=%s AND status='queued'
                       RETURNING id, approval_id, incident_id, action_digest,
                                 environment_id, status, worker_id, lease_expires_at,
                                 result, error_code, created_at, started_at, completed_at""",
                    (worker_id, lease_seconds, tenant_id, execution_id),
                )
                row = cursor.fetchone()
                if row is None:
                    cursor.execute(
                        """UPDATE asi_sandbox_executions
                           SET status='needs_reconciliation', completed_at=now(),
                               updated_at=now(), error_code='worker_lease_expired'
                           WHERE tenant_id=%s AND id=%s AND status='running'
                             AND lease_expires_at <= now()
                           RETURNING id""",
                        (tenant_id, execution_id),
                    )
                    if cursor.fetchone():
                        append_audit_event(
                            cursor, tenant_id=tenant_id,
                            action="asi.sandbox_execution_reconciliation_required",
                            resource_type="asi_sandbox_execution",
                            resource_id=execution_id, authorization_reference=None,
                            event_data={"reason": "worker_lease_expired_no_automatic_replay",
                                        "worker_id": worker_id},
                            actor_user_id=None,
                        )
                    return None
                result = self._row(row)
                append_audit_event(
                    cursor, tenant_id=tenant_id,
                    action="asi.sandbox_execution_started",
                    resource_type="asi_sandbox_execution",
                    resource_id=execution_id, authorization_reference=None,
                    event_data={"worker_id": worker_id},
                    actor_user_id=None,
                )
        return result

    def renew_lease(self, *, tenant_id: str, execution_id: str, worker_id: str,
                    lease_seconds: int = 60) -> dict[str, Any]:
        """Extend only the caller's still-live lease; expired work is never revived."""
        tenant_id = self._tenant(tenant_id)
        try:
            execution_id = str(UUID(execution_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("execution_id must be a UUID") from exc
        worker_id = self._actor(worker_id, "worker_id")
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or not 10 <= lease_seconds <= 300:
            raise ValueError("lease_seconds must be between 10 and 300")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """UPDATE asi_sandbox_executions
                       SET lease_expires_at=now() + (%s * interval '1 second'),
                           updated_at=now()
                       WHERE tenant_id=%s AND id=%s AND status='running'
                         AND worker_id=%s AND lease_expires_at > now()
                       RETURNING id, approval_id, incident_id, action_digest,
                                 environment_id, status, worker_id, lease_expires_at,
                                 result, error_code, created_at, started_at, completed_at""",
                    (lease_seconds, tenant_id, execution_id, worker_id),
                )
                row = cursor.fetchone()
                if row is None:
                    raise PermissionError("execution is not owned by this live worker lease")
                return self._row(row)

    def finish(self, *, tenant_id: str, execution_id: str, worker_id: str,
               status: str, result: dict[str, Any] | None = None,
               error_code: str | None = None) -> dict[str, Any]:
        tenant_id = self._tenant(tenant_id)
        try:
            execution_id = str(UUID(execution_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("execution_id must be a UUID") from exc
        worker_id = self._actor(worker_id, "worker_id")
        if status not in _ALLOWED_TERMINAL - {"needs_reconciliation"}:
            raise ValueError("terminal status is invalid")
        if error_code is not None and (not isinstance(error_code, str) or len(error_code) > 100):
            raise ValueError("error_code is invalid")
        payload = json.dumps(result or {}, sort_keys=True, separators=(",", ":"))
        if len(payload.encode("utf-8")) > 20000:
            raise ValueError("execution result exceeds 20 KB")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """UPDATE asi_sandbox_executions
                       SET status=%s, result=%s::jsonb, error_code=%s,
                           completed_at=now(), updated_at=now(),
                           lease_expires_at=NULL
                       WHERE tenant_id=%s AND id=%s AND status='running'
                         AND worker_id=%s AND lease_expires_at > now()
                       RETURNING id, approval_id, incident_id, action_digest,
                                 environment_id, status, worker_id, lease_expires_at,
                                 result, error_code, created_at, started_at, completed_at""",
                    (status, payload, error_code, tenant_id, execution_id, worker_id),
                )
                row = cursor.fetchone()
                if row is None:
                    raise PermissionError("execution is not owned by this live worker lease")
                record = self._row(row)
                append_audit_event(
                    cursor, tenant_id=tenant_id,
                    action="asi.sandbox_execution_finished",
                    resource_type="asi_sandbox_execution",
                    resource_id=execution_id, authorization_reference=None,
                    event_data={"status": status, "error_code": error_code,
                                "worker_id": worker_id},
                    actor_user_id=None,
                )
        return record
