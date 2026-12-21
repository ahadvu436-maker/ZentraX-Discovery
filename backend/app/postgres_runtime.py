"""Shared bounded PostgreSQL connection pool for API and worker processes.

Each process owns one pool. Tenant context is transaction-local and must be
set by each repository operation before touching RLS-protected tables.
"""
from __future__ import annotations

import os
import threading
from typing import Any

_lock = threading.Lock()
_pool: Any | None = None


def get_pool() -> Any:
    global _pool
    if _pool is not None:
        return _pool
    with _lock:
        if _pool is not None:
            return _pool
        dsn = os.getenv("ZENTRAX_POSTGRES_DSN")
        if not dsn:
            raise RuntimeError("ZENTRAX_POSTGRES_DSN is required")
        try:
            from psycopg_pool import ConnectionPool
        except ImportError as exc:
            raise RuntimeError("Install psycopg with the pool extra") from exc
        minimum = max(1, int(os.getenv("ZENTRAX_DB_POOL_MIN", "1")))
        maximum = max(minimum, int(os.getenv("ZENTRAX_DB_POOL_MAX", "10")))
        timeout = max(1.0, float(os.getenv("ZENTRAX_DB_POOL_TIMEOUT", "10")))
        _pool = ConnectionPool(
            conninfo=dsn, min_size=minimum, max_size=maximum,
            timeout=timeout, open=False, kwargs={"autocommit": False},
            name="zentrax-discovery",
        )
        _pool.open(wait=True)
        return _pool


def pooled_connection():
    """Return a psycopg_pool connection context manager."""
    return get_pool().connection()


def close_pool() -> None:
    global _pool
    with _lock:
        pool, _pool = _pool, None
    if pool is not None:
        pool.close()


def pool_health() -> dict[str, int | str]:
    pool = get_pool()
    stats = pool.get_stats()
    return {
        "status": "ok" if stats.get("pool_size", 0) >= stats.get("pool_available", 0) else "ok",
        "pool_size": int(stats.get("pool_size", 0)),
        "pool_available": int(stats.get("pool_available", 0)),
        "pool_waiting": int(stats.get("requests_waiting", 0)),
    }
