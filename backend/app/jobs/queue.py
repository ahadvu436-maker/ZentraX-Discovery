"""Tenant-scoped durable SQLite job queue for local/demo execution.

Payloads are data only; trusted workers must dispatch allow-listed job types.
SQLite is a development adapter, not a production distributed queue.
"""
from __future__ import annotations
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

class JobQueueError(ValueError):
    """Invalid job transition or job not accessible to this tenant/worker."""

def _now():
    return datetime.now(timezone.utc)

def _stamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat()

def _connect(database_path):
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout = 10000")
    db.execute("PRAGMA journal_mode = WAL")
    return db

def initialize(database_path) -> None:
    with _connect(database_path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS discovery_jobs (
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, job_type TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','failed','cancelled')),
          attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
          max_attempts INTEGER NOT NULL CHECK(max_attempts BETWEEN 1 AND 20),
          run_at TEXT NOT NULL, lease_owner TEXT, lease_expires_at TEXT,
          last_error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_discovery_jobs_claim
          ON discovery_jobs(status, run_at, created_at);
        CREATE INDEX IF NOT EXISTS idx_discovery_jobs_tenant
          ON discovery_jobs(tenant_id, created_at);
        CREATE TABLE IF NOT EXISTS discovery_schedules (
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, job_type TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          interval_seconds INTEGER NOT NULL CHECK(interval_seconds BETWEEN 60 AND 2592000),
          next_run_at TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_discovery_schedules_due
          ON discovery_schedules(enabled, next_run_at);
        """)

def enqueue(database_path, *, tenant_id: str, job_type: str,
            payload: dict[str, Any], run_at: datetime | None = None,
            max_attempts: int = 3) -> str:
    if not tenant_id.strip() or not job_type.strip():
        raise ValueError("tenant_id and job_type are required")
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    if not 1 <= max_attempts <= 20:
        raise ValueError("max_attempts must be between 1 and 20")
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    now, job_id = _now(), str(uuid.uuid4())
    with _connect(database_path) as db:
        db.execute("""INSERT INTO discovery_jobs
          (id,tenant_id,job_type,payload_json,status,attempts,max_attempts,run_at,created_at,updated_at)
          VALUES (?,?,?,?, 'queued',0,?,?,?,?)""",
          (job_id,tenant_id,job_type,encoded,max_attempts,_stamp(run_at or now),_stamp(now),_stamp(now)))
    return job_id

def _public_job(row):
    item = dict(row)
    item["payload"] = json.loads(item.pop("payload_json"))
    return item

def claim(database_path, *, worker_id: str, lease_seconds: int = 120,
          now: datetime | None = None):
    if not worker_id.strip():
        raise ValueError("worker_id is required")
    if not 10 <= lease_seconds <= 3600:
        raise ValueError("lease_seconds must be between 10 and 3600")
    current = now or _now()
    current_s, lease_s = _stamp(current), _stamp(current + timedelta(seconds=lease_seconds))
    with _connect(database_path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""UPDATE discovery_jobs
          SET status=CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
              lease_owner=NULL, lease_expires_at=NULL,
              last_error=CASE WHEN attempts >= max_attempts
                THEN COALESCE(last_error,'worker lease expired') ELSE last_error END,
              updated_at=?
          WHERE status='running' AND lease_expires_at <= ?""", (current_s,current_s))
        row = db.execute("""SELECT * FROM discovery_jobs
          WHERE status='queued' AND run_at <= ? ORDER BY run_at,created_at LIMIT 1""",
          (current_s,)).fetchone()
        if row is None:
            db.commit()
            return None
        changed = db.execute("""UPDATE discovery_jobs
          SET status='running',attempts=attempts+1,lease_owner=?,lease_expires_at=?,updated_at=?
          WHERE id=? AND status='queued'""",
          (worker_id,lease_s,current_s,row["id"])).rowcount
        if changed != 1:
            db.rollback()
            return None
        claimed = db.execute("SELECT * FROM discovery_jobs WHERE id=?",(row["id"],)).fetchone()
        db.commit()
    return _public_job(claimed)

def heartbeat(database_path, *, tenant_id: str, job_id: str, worker_id: str,
              lease_seconds: int = 120) -> None:
    if not 10 <= lease_seconds <= 3600:
        raise ValueError("lease_seconds must be between 10 and 3600")
    now = _now()
    with _connect(database_path) as db:
        changed = db.execute("""UPDATE discovery_jobs SET lease_expires_at=?,updated_at=?
          WHERE id=? AND tenant_id=? AND status='running' AND lease_owner=?""",
          (_stamp(now+timedelta(seconds=lease_seconds)),_stamp(now),job_id,tenant_id,worker_id)).rowcount
    if changed != 1:
        raise JobQueueError("job lease not found for this tenant/worker")

def finish(database_path, *, tenant_id: str, job_id: str, worker_id: str,
           success: bool, error: str | None = None) -> None:
    if not success and not error:
        error = "job failed without a supplied error"
    now = _now()
    with _connect(database_path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""SELECT attempts,max_attempts FROM discovery_jobs
          WHERE id=? AND tenant_id=? AND status='running' AND lease_owner=?""",
          (job_id,tenant_id,worker_id)).fetchone()
        if row is None:
            db.rollback()
            raise JobQueueError("job lease not found for this tenant/worker")
        status = "succeeded" if success else ("failed" if row["attempts"] >= row["max_attempts"] else "queued")
        retry_at = _stamp(now+timedelta(seconds=min(300,2**row["attempts"])))
        db.execute("""UPDATE discovery_jobs SET status=?,run_at=?,lease_owner=NULL,
          lease_expires_at=NULL,last_error=?,updated_at=? WHERE id=?""",
          (status,retry_at if status=="queued" else _stamp(now),
           None if success else str(error)[:1000],_stamp(now),job_id))
        db.commit()

def cancel(database_path, *, tenant_id: str, job_id: str) -> None:
    with _connect(database_path) as db:
        changed = db.execute("""UPDATE discovery_jobs SET status='cancelled',updated_at=?
          WHERE id=? AND tenant_id=? AND status='queued'""",
          (_stamp(_now()),job_id,tenant_id)).rowcount
    if changed != 1:
        raise JobQueueError("queued job not found for this tenant")

def create_schedule(database_path, *, tenant_id: str, job_type: str,
                    payload: dict[str, Any], interval_seconds: int,
                    first_run_at: datetime | None = None) -> str:
    if not tenant_id.strip() or not job_type.strip() or not isinstance(payload,dict):
        raise ValueError("tenant_id, job_type and object payload are required")
    if not 60 <= interval_seconds <= 2592000:
        raise ValueError("interval_seconds must be between 60 and 2592000")
    now, schedule_id = _now(), str(uuid.uuid4())
    with _connect(database_path) as db:
        db.execute("""INSERT INTO discovery_schedules
          (id,tenant_id,job_type,payload_json,interval_seconds,next_run_at,enabled,created_at,updated_at)
          VALUES (?,?,?,?,?,?,1,?,?)""",
          (schedule_id,tenant_id,job_type,json.dumps(payload,separators=(",",":"),sort_keys=True),
           interval_seconds,_stamp(first_run_at or now),_stamp(now),_stamp(now)))
    return schedule_id

def enqueue_due(database_path, *, now: datetime | None = None) -> int:
    current = now or _now()
    current_s, count = _stamp(current), 0
    with _connect(database_path) as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute("""SELECT * FROM discovery_schedules
          WHERE enabled=1 AND next_run_at <= ? ORDER BY next_run_at""",(current_s,)).fetchall()
        for row in rows:
            job_id = str(uuid.uuid4())
            db.execute("""INSERT INTO discovery_jobs
              (id,tenant_id,job_type,payload_json,status,attempts,max_attempts,run_at,created_at,updated_at)
              VALUES (?,?,?,?, 'queued',0,3,?,?,?)""",
              (job_id,row["tenant_id"],row["job_type"],row["payload_json"],
               row["next_run_at"],current_s,current_s))
            next_run = datetime.fromisoformat(row["next_run_at"])+timedelta(seconds=row["interval_seconds"])
            db.execute("UPDATE discovery_schedules SET next_run_at=?,updated_at=? WHERE id=?",
                       (_stamp(next_run),current_s,row["id"]))
            count += 1
        db.commit()
    return count
