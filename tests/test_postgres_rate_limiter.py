from contextlib import contextmanager

from backend.app.postgres_rate_limiter import PostgresRateLimiter


class Cursor:
    def __init__(self, result): self.result = result
    def execute(self, statement, params): self.statement, self.params = statement, params
    def fetchone(self): return (self.result,)
    def __enter__(self): return self
    def __exit__(self, *args): return False


class Connection:
    def __init__(self, result): self.cursor_value = Cursor(result)
    def cursor(self): return self.cursor_value
    def __enter__(self): return self
    def __exit__(self, *args): return False


def test_postgres_limiter_allows_requests_under_limit():
    limiter = PostgresRateLimiter(limit=3, connect_factory=lambda: Connection(2))
    assert limiter.allow("tenant-or-ip")


def test_postgres_limiter_rejects_request_over_limit():
    limiter = PostgresRateLimiter(limit=3, connect_factory=lambda: Connection(4))
    assert not limiter.allow("tenant-or-ip")


def test_postgres_limiter_uses_atomic_upsert():
    conn = Connection(1)
    limiter = PostgresRateLimiter(connect_factory=lambda: conn)
    assert limiter.allow("client")
    assert "ON CONFLICT (bucket_key) DO UPDATE" in conn.cursor_value.statement
