from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from core.discovery_engine import JobStore
from integrations.database import Database, from_text, to_text
from models.discovery_job import DiscoveryJob, JobStatus


def _optional(value: str | None) -> datetime | None:
    return from_text(value) if value else None


def _job(r: sqlite3.Row) -> DiscoveryJob:
    return DiscoveryJob(
        r["tenant_id"], r["account_id"], tuple(json.loads(r["regions"])),
        tuple(json.loads(r["resource_types"])), r["requested_by"], r["job_id"],
        r["idempotency_key"], JobStatus(r["status"]), from_text(r["created_at"]),
        _optional(r["started_at"]), _optional(r["finished_at"]), r["asset_count"],
        r["error_count"])


class SqlJobRepository(JobStore):
    def __init__(self, database: Database) -> None:
        self._db = database

    async def create(self, job: DiscoveryJob) -> DiscoveryJob:
        def work(c: sqlite3.Connection) -> DiscoveryJob:
            c.execute(
                "INSERT INTO jobs (tenant_id, job_id, account_id, status, idempotency_key,"
                " regions, resource_types, requested_by, created_at, asset_count, error_count)"
                " VALUES (?,?,?,?,?,?,?,?,?,0,0) ON CONFLICT DO NOTHING",
                (job.tenant_id, job.job_id, job.account_id, job.status.value,
                 job.idempotency_key, json.dumps(job.regions), json.dumps(job.resource_types),
                 job.requested_by, to_text(job.created_at)))
            column = "idempotency_key" if job.idempotency_key else "job_id"
            row = c.execute(f"SELECT * FROM jobs WHERE tenant_id=? AND {column}=?",
                            (job.tenant_id, job.idempotency_key or job.job_id)).fetchone()
            return _job(row)

        return await self._db.transaction(work)

    async def get(self, tenant_id: str, job_id: str) -> DiscoveryJob | None:
        row = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM jobs WHERE tenant_id=? AND job_id=?", (tenant_id, job_id)).fetchone())
        return _job(row) if row else None

    async def compare_and_set(self, expected: JobStatus, job: DiscoveryJob) -> bool:
        heartbeat = (to_text(datetime.now(timezone.utc))
                     if job.status is JobStatus.RUNNING else None)
        changed = await self._db.transaction(lambda c: c.execute(
            "UPDATE jobs SET status=?, started_at=?, finished_at=?, asset_count=?,"
            " error_count=?, heartbeat_at=? WHERE tenant_id=? AND job_id=? AND status=?",
            (job.status.value,
             to_text(job.started_at) if job.started_at else None,
             to_text(job.finished_at) if job.finished_at else None,
             job.asset_count, job.error_count, heartbeat,
             job.tenant_id, job.job_id, expected.value)).rowcount)
        return changed == 1

    async def heartbeat(self, tenant_id: str, job_id: str) -> bool:
        """Refresh liveness; returns True when cancellation has been requested."""
        def work(c: sqlite3.Connection) -> bool:
            c.execute("UPDATE jobs SET heartbeat_at=? WHERE tenant_id=? AND job_id=?"
                      " AND status='running'",
                      (to_text(datetime.now(timezone.utc)), tenant_id, job_id))
            row = c.execute("SELECT cancel_requested FROM jobs WHERE tenant_id=? AND job_id=?",
                            (tenant_id, job_id)).fetchone()
            return bool(row and row[0])

        return await self._db.transaction(work)

    async def request_cancel(self, tenant_id: str, job_id: str) -> bool:
        changed = await self._db.transaction(lambda c: c.execute(
            "UPDATE jobs SET cancel_requested=1 WHERE tenant_id=? AND job_id=?"
            " AND status='running'", (tenant_id, job_id)).rowcount)
        return changed == 1

    # System-level queries for scheduler/recovery only; never expose through the API.
    async def pending_jobs(self, limit: int = 100) -> tuple[DiscoveryJob, ...]:
        rows = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM jobs WHERE status='pending' ORDER BY created_at LIMIT ?",
            (limit,)).fetchall())
        return tuple(_job(r) for r in rows)

    async def stale_jobs(self, before: datetime, limit: int = 100) -> tuple[DiscoveryJob, ...]:
        rows = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM jobs WHERE status='running' AND (heartbeat_at IS NULL OR"
            " heartbeat_at < ?) LIMIT ?", (to_text(before), limit)).fetchall())
        return tuple(_job(r) for r in rows)

    async def fail_if_stale(self, job: DiscoveryJob, before: datetime) -> bool:
        """Atomic with the heartbeat check, so a worker that just reported is left alone."""
        final = job.transition(JobStatus.FAILED, error_count=1)
        changed = await self._db.transaction(lambda c: c.execute(
            "UPDATE jobs SET status='failed', finished_at=?, error_count=1 WHERE tenant_id=?"
            " AND job_id=? AND status='running' AND (heartbeat_at IS NULL OR heartbeat_at < ?)",
            (to_text(final.finished_at or before), job.tenant_id, job.job_id,
             to_text(before))).rowcount)
        return changed == 1
