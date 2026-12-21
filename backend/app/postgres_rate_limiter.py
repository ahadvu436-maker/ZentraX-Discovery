"""Cross-process PostgreSQL fixed-window rate limiter.

Uses one atomic UPSERT so all API replicas share the same counter.
"""
from __future__ import annotations

import os
from typing import Any


class PostgresRateLimiter:
    def __init__(self, *, limit: int = 120, window_seconds: int = 60,
                 connect_factory: Any | None = None) -> None:
        if limit < 1 or window_seconds < 1:
            raise ValueError("limit and window_seconds must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self.connect_factory = connect_factory

    def _connection(self):
        if self.connect_factory is not None:
            return self.connect_factory()
        from backend.app.postgres_runtime import pooled_connection
        return pooled_connection()

    def allow(self, key: str) -> bool:
        if not isinstance(key, str) or not key or len(key) > 512:
            raise ValueError("rate-limit key must contain 1..512 characters")
        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO api_rate_limit_windows (bucket_key, window_start, hits)
                    VALUES (%s, to_timestamp(floor(extract(epoch FROM clock_timestamp()) / %s) * %s), 1)
                    ON CONFLICT (bucket_key) DO UPDATE SET
                      hits = CASE
                        WHEN api_rate_limit_windows.window_start <
                          to_timestamp(floor(extract(epoch FROM clock_timestamp()) / %s) * %s)
                        THEN 1 ELSE api_rate_limit_windows.hits + 1 END,
                      window_start = to_timestamp(floor(extract(epoch FROM clock_timestamp()) / %s) * %s)
                    RETURNING hits""",
                    (key, self.window_seconds, self.window_seconds,
                     self.window_seconds, self.window_seconds,
                     self.window_seconds, self.window_seconds),
                )
                row = cur.fetchone()
                return bool(row and row[0] <= self.limit)
