"""Tenant-scoped PostgreSQL queue for durable cloud discovery jobs."""
from __future__ import annotations

import json
import os
from typing import Any, Callable
from uuid import UUID, uuid4

from backend.app.postgres_audit_chain import append_audit_event


class PostgresCloudJobStoreError(RuntimeError):
    """Raised when durable job storage is unavailable."""


class PostgresCloudJobRepository:
    def __init__(self, *, dsn: str | None = None,
                 connect_factory: Callable[..., Any] | None = None) -> None:
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise PostgresCloudJobStoreError("ZENTRAX_POSTGRES_DSN is required.")
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise PostgresCloudJobStoreError("PostgreSQL pool support is not installed.") from exc
        return pooled_connection()

    @staticmethod
    def _tenant_id(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Tenant ID must be a UUID.") from exc

    @staticmethod
    def _set_tenant(cursor: Any, tenant_id: str) -> None:
        cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))

    def enqueue(self, *, tenant_id: str, grant_id: str, authorization_reference: str,
                provider: str, scope: dict[str, Any], max_attempts: int = 3) -> dict[str, Any]:
        tenant_id = self._tenant_id(tenant_id)
        scan_id = str(uuid4())
        job_id = str(uuid4())
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                cur.execute(
                    """INSERT INTO scans (id, tenant_id, status, authorization_reference, scope)
                    VALUES (%s, %s, 'queued', %s, %s::jsonb)""",
                    (scan_id, tenant_id, authorization_reference, json.dumps(scope, sort_keys=True)),
                )
                cur.execute(
                    """INSERT INTO cloud_discovery_jobs
                    (id, tenant_id, scan_id, grant_id, provider, scope, status, max_attempts)
                    VALUES (%s, %s, %s, %s, %s, %s::jsonb, 'queued', %s)""",
                    (job_id, tenant_id, scan_id, grant_id, provider,
                     json.dumps(scope, sort_keys=True), max_attempts),
                )
                append_audit_event(
                    cur, tenant_id=tenant_id, action="cloud_discovery.job_queued",
                    resource_type="cloud_discovery_job", resource_id=job_id,
                    authorization_reference=authorization_reference,
                    event_data={"scan_id": scan_id, "provider": provider,
                                "scope": scope, "max_attempts": max_attempts},
                )
        return {"job_id": job_id, "scan_id": scan_id, "status": "queued"}

    def claim_next(self, *, tenant_id: str, worker_id: str) -> dict[str, Any] | None:
        """Claim one ready job for this tenant; concurrent workers use SKIP LOCKED."""
        tenant_id = self._tenant_id(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                # Recover jobs abandoned by a crashed worker after a bounded lease.
                cur.execute(
                    """UPDATE cloud_discovery_jobs
                    SET status=CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
                        locked_at=NULL, worker_id=NULL,
                        last_error='worker_lease_expired', updated_at=now(),
                        completed_at=CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END
                    WHERE tenant_id=%s AND status='running'
                      AND locked_at < now() - interval '10 minutes'
                    RETURNING id, scan_id, status, grant_id""",
                    (tenant_id,),
                )
                expired_jobs = cur.fetchall()
                for expired_id, expired_scan, expired_status, expired_grant in expired_jobs:
                    append_audit_event(
                        cur, tenant_id=tenant_id, action="cloud_discovery.worker_lease_expired",
                        resource_type="cloud_discovery_job", resource_id=str(expired_id),
                        authorization_reference=expired_grant,
                        event_data={"scan_id": str(expired_scan), "new_status": expired_status},
                    )
                cur.execute(
                    """UPDATE scans s SET
                        status=CASE WHEN j.status='failed' THEN 'failed' ELSE 'queued' END,
                        completed_at=CASE WHEN j.status='failed' THEN now() ELSE NULL END
                    FROM cloud_discovery_jobs j
                    WHERE s.tenant_id=%s AND j.tenant_id=s.tenant_id
                      AND j.scan_id=s.id AND j.last_error='worker_lease_expired'
                      AND s.status='running'""",
                    (tenant_id,),
                )
                cur.execute(
                    """SELECT j.id, j.scan_id, j.grant_id, j.provider, j.scope,
                    j.attempts, j.max_attempts, s.authorization_reference
                    FROM cloud_discovery_jobs j
                    JOIN scans s ON s.tenant_id=j.tenant_id AND s.id=j.scan_id
                    WHERE j.tenant_id=%s AND j.status='queued' AND j.available_at <= now()
                    ORDER BY j.created_at LIMIT 1
                    FOR UPDATE OF j SKIP LOCKED""",
                    (tenant_id,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                cur.execute(
                    """UPDATE cloud_discovery_jobs
                    SET status='running', attempts=attempts+1, locked_at=now(),
                        worker_id=%s, last_error=NULL, updated_at=now()
                    WHERE tenant_id=%s AND id=%s""",
                    (worker_id, tenant_id, row[0]),
                )
                cur.execute(
                    "UPDATE scans SET status='running', started_at=COALESCE(started_at, now()) "
                    "WHERE tenant_id=%s AND id=%s AND status IN ('queued','running')",
                    (tenant_id, row[1]),
                )
                append_audit_event(
                    cur, tenant_id=tenant_id, action="cloud_discovery.job_started",
                    resource_type="cloud_discovery_job", resource_id=str(row[0]),
                    authorization_reference=row[7],
                    event_data={"scan_id": str(row[1]), "grant_id": str(row[2]), "worker_id": worker_id,
                                "attempt": row[5] + 1},
                )
        scope = row[4] if isinstance(row[4], dict) else json.loads(row[4])
        return {"job_id": str(row[0]), "scan_id": str(row[1]), "grant_id": row[2],
                "provider": row[3], "scope": scope, "attempts": row[5] + 1,
                "max_attempts": row[6]}

    def renew_lease(self, *, tenant_id: str, job_id: str, worker_id: str) -> bool:
        tenant_id = self._tenant_id(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                cur.execute(
                    """UPDATE cloud_discovery_jobs
                    SET locked_at=now(), updated_at=now()
                    WHERE tenant_id=%s AND id=%s AND worker_id=%s AND status='running'""",
                    (tenant_id, str(UUID(job_id)), worker_id),
                )
                return cur.rowcount == 1

    def get(self, *, tenant_id: str, job_id: str) -> dict[str, Any] | None:
        tenant_id = self._tenant_id(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                cur.execute(
                    """SELECT id, scan_id, status, attempts, max_attempts, last_error,
                    created_at, updated_at, completed_at
                    FROM cloud_discovery_jobs WHERE tenant_id=%s AND id=%s""",
                    (tenant_id, str(UUID(job_id))),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return {"job_id": str(row[0]), "scan_id": str(row[1]), "status": row[2],
                "attempts": row[3], "max_attempts": row[4], "last_error": row[5],
                "created_at": row[6].isoformat(), "updated_at": row[7].isoformat(),
                "completed_at": row[8].isoformat() if row[8] else None}

    def is_cancelled(self, *, tenant_id: str, job_id: str) -> bool:
        tenant_id = self._tenant_id(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                cur.execute(
                    "SELECT status='cancelled' FROM cloud_discovery_jobs WHERE tenant_id=%s AND id=%s",
                    (tenant_id, str(UUID(job_id))),
                )
                row = cur.fetchone()
        return bool(row and row[0])

    def cancel(self, *, tenant_id: str, job_id: str, actor_reference: str = "tenant-request") -> bool:
        """Cancel a queued/running job; worker checks this cooperatively before persisting results."""
        tenant_id = self._tenant_id(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                cur.execute(
                    """UPDATE cloud_discovery_jobs SET status='cancelled', locked_at=NULL,
                    worker_id=NULL, last_error='cancelled_by_tenant', completed_at=now(), updated_at=now()
                    WHERE tenant_id=%s AND id=%s AND status IN ('queued','running')
                      AND EXISTS (
                          SELECT 1 FROM scans s
                          WHERE s.tenant_id=cloud_discovery_jobs.tenant_id
                            AND s.id=cloud_discovery_jobs.scan_id
                            AND s.status IN ('queued','running')
                      )
                    RETURNING scan_id""",
                    (tenant_id, str(UUID(job_id))),
                )
                row = cur.fetchone()
                if row is None:
                    return False
                cur.execute(
                    "UPDATE scans SET status='cancelled', completed_at=now() WHERE tenant_id=%s AND id=%s AND status IN ('queued','running')",
                    (tenant_id, row[0]),
                )
                append_audit_event(
                    cur, tenant_id=tenant_id, action="cloud_discovery.job_cancelled",
                    resource_type="cloud_discovery_job", resource_id=str(UUID(job_id)),
                    authorization_reference=actor_reference,
                    event_data={"scan_id": str(row[0])},
                )
        return True

    def complete(self, *, tenant_id: str, job_id: str, scan_id: str, status: str, worker_id: str) -> None:
        tenant_id = self._tenant_id(tenant_id)
        if status not in {"succeeded", "partial"}:
            raise ValueError("Completion status must be succeeded or partial.")
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                cur.execute(
                    """UPDATE cloud_discovery_jobs SET status=%s, updated_at=now(),
                    completed_at=now(), locked_at=NULL, worker_id=NULL, last_error=NULL
                    WHERE tenant_id=%s AND id=%s AND scan_id=%s AND worker_id=%s AND status='running'""",
                    (status, tenant_id, str(UUID(job_id)), str(UUID(scan_id)), worker_id),
                )
                if cur.rowcount != 1:
                    raise PostgresCloudJobStoreError("Job state changed before completion.")
                cur.execute(
                    "UPDATE scans SET status=%s, completed_at=now() "
                    "WHERE tenant_id=%s AND id=%s AND status='running'",
                    (status, tenant_id, str(UUID(scan_id))),
                )
                append_audit_event(
                    cur, tenant_id=tenant_id, action="cloud_discovery.job_"+status,
                    resource_type="cloud_discovery_job", resource_id=str(UUID(job_id)),
                    authorization_reference=None,
                    event_data={"scan_id": str(UUID(scan_id)), "worker_id": worker_id},
                )

    def fail(self, *, tenant_id: str, job_id: str, scan_id: str,
             error_code: str, retry: bool, worker_id: str) -> None:
        tenant_id = self._tenant_id(tenant_id)
        safe_error = error_code[:120]
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._set_tenant(cur, tenant_id)
                cur.execute(
                    """UPDATE cloud_discovery_jobs
                    SET status=%s, available_at=now() + (LEAST(900, (30 * power(2, GREATEST(attempts - 1, 0)))) * interval '1 second'),
                        locked_at=NULL, worker_id=NULL, last_error=%s, updated_at=now(),
                        completed_at=CASE WHEN %s THEN NULL ELSE now() END
                    WHERE tenant_id=%s AND id=%s AND scan_id=%s AND worker_id=%s AND status='running'""",
                    ("queued" if retry else "failed", safe_error, retry, tenant_id,
                     str(UUID(job_id)), str(UUID(scan_id)), worker_id),
                )
                if cur.rowcount != 1:
                    raise PostgresCloudJobStoreError("Job state changed before failure update.")
                cur.execute(
                    "UPDATE scans SET status=%s, completed_at=CASE WHEN %s THEN NULL ELSE now() END "
                    "WHERE tenant_id=%s AND id=%s AND status='running'",
                    ("queued" if retry else "failed", retry, tenant_id, str(UUID(scan_id))),
                )
                append_audit_event(
                    cur, tenant_id=tenant_id,
                    action="cloud_discovery.job_retry_scheduled" if retry else "cloud_discovery.job_failed",
                    resource_type="cloud_discovery_job", resource_id=str(UUID(job_id)),
                    authorization_reference=None,
                    event_data={"scan_id": str(UUID(scan_id)), "worker_id": worker_id,
                                "error_code": safe_error, "retry": retry},
                )
