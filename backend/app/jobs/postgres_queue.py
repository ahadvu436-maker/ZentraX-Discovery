"""PostgreSQL durable queue adapter with tenant RLS and atomic worker leases.

Workers must claim jobs for an explicitly assigned tenant. The caller is responsible
for authenticating the worker service identity and revalidating customer approval
and exact cloud scope immediately before executing any cloud operation.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from backend.app.persistence.postgres import tenant_connection, normalize_tenant_id


class PostgresJobQueueError(ValueError):
    """Invalid transition or job unavailable to this tenant/worker."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


def enqueue(*, tenant_id: str, job_type: str, payload: dict[str, Any],
            run_at: datetime | None = None, max_attempts: int = 3) -> str:
    tenant = normalize_tenant_id(tenant_id)
    if not isinstance(job_type, str) or not job_type.strip() or len(job_type) > 120:
        raise ValueError("job_type must contain 1-120 non-whitespace characters")
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    if not 1 <= max_attempts <= 20:
        raise ValueError("max_attempts must be between 1 and 20")
    scheduled = _aware(run_at) if run_at else _now()
    with tenant_connection(tenant) as conn:
        row = conn.execute(
            """INSERT INTO discovery_jobs
               (tenant_id,job_type,payload,status,max_attempts,run_at)
               VALUES (%s,%s,%s::jsonb,'queued',%s,%s) RETURNING id""",
            (tenant, job_type, json.dumps(payload, separators=(",", ":"), sort_keys=True),
             max_attempts, scheduled),
        ).fetchone()
    return str(row["id"])


def claim(*, tenant_id: str, worker_id: str, lease_seconds: int = 120,
          now: datetime | None = None) -> dict[str, Any] | None:
    tenant = normalize_tenant_id(tenant_id)
    if not isinstance(worker_id, str) or not worker_id.strip() or len(worker_id) > 200:
        raise ValueError("worker_id must contain 1-200 non-whitespace characters")
    if not 10 <= lease_seconds <= 3600:
        raise ValueError("lease_seconds must be between 10 and 3600")
    current = _aware(now) if now else _now()
    lease_until = current + timedelta(seconds=lease_seconds)
    with tenant_connection(tenant) as conn:
        conn.execute(
            """UPDATE discovery_jobs
               SET status=CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
                   lease_owner=NULL, lease_expires_at=NULL,
                   last_error=CASE WHEN attempts >= max_attempts
                     THEN COALESCE(last_error,'worker lease expired') ELSE last_error END,
                   updated_at=%s
               WHERE tenant_id=%s AND status='running' AND lease_expires_at <= %s""",
            (current, tenant, current),
        )
        row = conn.execute(
            """SELECT id,tenant_id,job_type,payload,status,attempts,max_attempts,
                      run_at,created_at,updated_at
               FROM discovery_jobs
               WHERE tenant_id=%s AND status='queued' AND run_at <= %s
               ORDER BY run_at,created_at
               LIMIT 1 FOR UPDATE SKIP LOCKED""",
            (tenant, current),
        ).fetchone()
        if row is None:
            return None
        claimed = conn.execute(
            """UPDATE discovery_jobs
               SET status='running',attempts=attempts+1,lease_owner=%s,
                   lease_expires_at=%s,updated_at=%s
               WHERE id=%s AND tenant_id=%s AND status='queued'
               RETURNING id,tenant_id,job_type,payload,status,attempts,max_attempts,
                         run_at,lease_owner,lease_expires_at,last_error,created_at,updated_at""",
            (worker_id, lease_until, current, row["id"], tenant),
        ).fetchone()
    if claimed is None:
        return None
    result = dict(claimed)
    for key in ("id", "tenant_id"):
        result[key] = str(result[key])
    return result


def heartbeat(*, tenant_id: str, job_id: str, worker_id: str,
              lease_seconds: int = 120) -> None:
    tenant = normalize_tenant_id(tenant_id)
    if not 10 <= lease_seconds <= 3600:
        raise ValueError("lease_seconds must be between 10 and 3600")
    try:
        job_uuid = str(UUID(job_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise PostgresJobQueueError("invalid job id") from exc
    now = _now()
    with tenant_connection(tenant) as conn:
        changed = conn.execute(
            """UPDATE discovery_jobs SET lease_expires_at=%s,updated_at=%s
               WHERE id=%s AND tenant_id=%s AND status='running' AND lease_owner=%s AND lease_expires_at > %s""",
            (now + timedelta(seconds=lease_seconds), now, job_uuid, tenant, worker_id, now),
        ).rowcount
    if changed != 1:
        raise PostgresJobQueueError("job lease not found for this tenant/worker")


def finish(*, tenant_id: str, job_id: str, worker_id: str,
           success: bool, error: str | None = None, retryable: bool = True) -> None:
    tenant = normalize_tenant_id(tenant_id)
    try:
        job_uuid = str(UUID(job_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise PostgresJobQueueError("invalid job id") from exc
    if not success and not error:
        error = "job failed without a supplied error"
    now = _now()
    with tenant_connection(tenant) as conn:
        row = conn.execute(
            """SELECT attempts,max_attempts FROM discovery_jobs
               WHERE id=%s AND tenant_id=%s AND status='running' AND lease_owner=%s
                 AND lease_expires_at > %s
               FOR UPDATE""",
            (job_uuid, tenant, worker_id, now),
        ).fetchone()
        if row is None:
            raise PostgresJobQueueError("job lease not found for this tenant/worker")
        status = "succeeded" if success else (
            "queued" if retryable and row["attempts"] < row["max_attempts"] else "failed"
        )
        retry_at = now + timedelta(seconds=min(300, 2 ** row["attempts"]))
        conn.execute(
            """UPDATE discovery_jobs SET status=%s,run_at=%s,lease_owner=NULL,
               lease_expires_at=NULL,last_error=%s,updated_at=%s
               WHERE id=%s AND tenant_id=%s""",
            (status, retry_at if status == "queued" else now,
             None if success else str(error)[:1000], now, job_uuid, tenant),
        )


def cancel(*, tenant_id: str, job_id: str) -> None:
    tenant = normalize_tenant_id(tenant_id)
    try:
        job_uuid = str(UUID(job_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise PostgresJobQueueError("invalid job id") from exc
    with tenant_connection(tenant) as conn:
        changed = conn.execute(
            """UPDATE discovery_jobs SET status='cancelled',updated_at=%s
               WHERE id=%s AND tenant_id=%s AND status='queued'""",
            (_now(), job_uuid, tenant),
        ).rowcount
    if changed != 1:
        raise PostgresJobQueueError("queued job not found for this tenant")



def get_job(*, tenant_id: str, job_id: str) -> dict[str, Any] | None:
    tenant = normalize_tenant_id(tenant_id)
    try:
        job_uuid = str(UUID(job_id))
    except (ValueError, TypeError, AttributeError):
        return None
    with tenant_connection(tenant) as conn:
        row = conn.execute(
            """SELECT id,tenant_id,job_type,status,attempts,max_attempts,
                      run_at,lease_expires_at,last_error,created_at,updated_at
               FROM discovery_jobs WHERE id=%s AND tenant_id=%s""",
            (job_uuid, tenant),
        ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["id"] = str(result["id"])
    result["tenant_id"] = str(result["tenant_id"])
    return result
