"""SQLite adapter. A threading lock (not an asyncio lock) keeps a transaction exclusive
even if the awaiting task is cancelled while the worker thread is still running."""
from __future__ import annotations

import asyncio
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Callable, Final, TypeVar

T = TypeVar("T")

SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS provider_accounts (
  tenant_id TEXT NOT NULL, account_id TEXT NOT NULL, provider TEXT NOT NULL,
  external_id TEXT NOT NULL, display_name TEXT NOT NULL, credential_ref TEXT NOT NULL,
  regions TEXT NOT NULL, enabled INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, account_id), UNIQUE (tenant_id, provider, external_id));
CREATE TABLE IF NOT EXISTS access_grants (
  tenant_id TEXT NOT NULL, account_id TEXT NOT NULL, permissions TEXT NOT NULL,
  expires_at TEXT NOT NULL, revoked INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, account_id));
CREATE TABLE IF NOT EXISTS jobs (
  tenant_id TEXT NOT NULL, job_id TEXT NOT NULL, account_id TEXT NOT NULL,
  status TEXT NOT NULL, idempotency_key TEXT, regions TEXT NOT NULL,
  resource_types TEXT NOT NULL, requested_by TEXT NOT NULL, created_at TEXT NOT NULL,
  started_at TEXT, finished_at TEXT, asset_count INTEGER NOT NULL,
  error_count INTEGER NOT NULL, heartbeat_at TEXT, cancel_requested INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, job_id));
CREATE UNIQUE INDEX IF NOT EXISTS jobs_idempotency
  ON jobs (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS jobs_status ON jobs (status, created_at);
CREATE TABLE IF NOT EXISTS assets (
  tenant_id TEXT NOT NULL, asset_id TEXT NOT NULL, provider TEXT NOT NULL,
  account_id TEXT NOT NULL, resource_type TEXT NOT NULL, native_id TEXT NOT NULL,
  name TEXT NOT NULL, region TEXT NOT NULL, metadata TEXT NOT NULL,
  first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, asset_id));
CREATE TABLE IF NOT EXISTS asset_metadata_history (
  tenant_id TEXT NOT NULL, asset_id TEXT NOT NULL, content_hash TEXT NOT NULL,
  metadata TEXT NOT NULL, recorded_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, asset_id, content_hash));
CREATE TABLE IF NOT EXISTS relationships (
  tenant_id TEXT NOT NULL, source_asset_id TEXT NOT NULL, target_asset_id TEXT NOT NULL,
  relationship_type TEXT NOT NULL,
  PRIMARY KEY (tenant_id, source_asset_id, target_asset_id, relationship_type));
CREATE TABLE IF NOT EXISTS job_results (
  tenant_id TEXT NOT NULL, job_id TEXT NOT NULL, succeeded_tasks INTEGER NOT NULL,
  failed_tasks INTEGER NOT NULL, errors TEXT NOT NULL,
  PRIMARY KEY (tenant_id, job_id));
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, principal_id TEXT NOT NULL,
  action TEXT NOT NULL, target_id TEXT NOT NULL, outcome TEXT NOT NULL,
  occurred_at TEXT NOT NULL);
"""


def to_text(value: datetime) -> str:
    """Fixed-width UTC so that string comparison is time comparison."""
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def from_text(value: str) -> datetime:
    return datetime.fromisoformat(value)


class Database:
    def __init__(self, path: str = ":memory:") -> None:
        self._connection = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._lock = threading.Lock()

    def migrate(self) -> None:
        with self._lock:
            self._connection.executescript(SCHEMA)

    async def transaction(self, work: Callable[[sqlite3.Connection], T]) -> T:
        def run() -> T:
            with self._lock, self._connection:
                return work(self._connection)

        return await asyncio.to_thread(run)

    def close(self) -> None:
        with self._lock:
            self._connection.close()
