"""Shared Redis fixed-window rate limiter for multi-worker deployments.

Redis errors raise RateLimitBackendUnavailable so API middleware can fail closed.
Do not use an untrusted forwarded-for header as the client identity.
"""
from __future__ import annotations
import hashlib

class RateLimitBackendUnavailable(RuntimeError):
    pass

class RedisFixedWindowRateLimiter:
    _SCRIPT = """
    local count = redis.call('INCR', KEYS[1])
    if count == 1 then
      redis.call('EXPIRE', KEYS[1], ARGV[1])
    end
    return count
    """

    def __init__(self, *, redis_client, limit: int, window_seconds: int,
                 key_prefix: str = "zentrax:ratelimit"):
        if limit < 1 or window_seconds < 1:
            raise ValueError("limit and window_seconds must be positive")
        if not key_prefix or len(key_prefix) > 100:
            raise ValueError("invalid key prefix")
        self._redis = redis_client
        self.limit = limit
        self.window_seconds = window_seconds
        self.key_prefix = key_prefix

    def allow(self, identity: str) -> bool:
        if not isinstance(identity, str) or not identity:
            raise ValueError("identity is required")
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        key = f"{self.key_prefix}:{digest}"
        try:
            count = self._redis.eval(self._SCRIPT, 1, key, self.window_seconds)
        except Exception as exc:
            raise RateLimitBackendUnavailable("shared rate-limit backend unavailable") from exc
        return int(count) <= self.limit
