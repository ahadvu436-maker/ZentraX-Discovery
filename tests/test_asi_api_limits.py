from unittest.mock import patch

import pytest

from backend.app import asi_api


def test_asi_rate_limit_uses_tenant_scoped_shared_counter():
    with patch("backend.app.postgres_rate_limiter.PostgresRateLimiter") as limiter:
        limiter.return_value.allow.return_value = True
        asi_api._enforce_rate_limit("tenant-uuid", "chat", limit=10)
        limiter.assert_called_once_with(limit=10, window_seconds=60)
        limiter.return_value.allow.assert_called_once_with("asi:tenant-uuid:chat")


def test_asi_rate_limit_returns_429_when_quota_is_exhausted():
    from fastapi import HTTPException

    with patch("backend.app.postgres_rate_limiter.PostgresRateLimiter") as limiter:
        limiter.return_value.allow.return_value = False
        with pytest.raises(HTTPException) as error:
            asi_api._enforce_rate_limit("tenant-uuid", "chat", limit=10)
        assert error.value.status_code == 429


def test_asi_rate_limit_fails_closed_when_database_is_unavailable():
    from fastapi import HTTPException

    with patch("backend.app.postgres_rate_limiter.PostgresRateLimiter") as limiter:
        limiter.return_value.allow.side_effect = RuntimeError("database unavailable")
        with pytest.raises(HTTPException) as error:
            asi_api._enforce_rate_limit("tenant-uuid", "chat", limit=10)
        assert error.value.status_code == 503
