import pytest
from backend.app.security.distributed_rate_limit import (
    RateLimitBackendUnavailable, RedisFixedWindowRateLimiter,
)

class FakeRedis:
    def __init__(self):
        self.values={}
        self.expiries={}
    def eval(self, script, numkeys, key, ttl):
        assert numkeys==1
        self.values[key]=self.values.get(key,0)+1
        if self.values[key]==1:
            self.expiries[key]=ttl
        return self.values[key]

class BrokenRedis:
    def eval(self,*args):
        raise OSError("redis unavailable")

def test_shared_limiter_allows_limit_then_blocks():
    redis=FakeRedis()
    limiter=RedisFixedWindowRateLimiter(redis_client=redis,limit=2,window_seconds=60)
    assert limiter.allow("client-a") is True
    assert limiter.allow("client-a") is True
    assert limiter.allow("client-a") is False
    assert limiter.allow("client-b") is True
    assert list(redis.expiries.values())==[60,60]

def test_identity_is_hashed_before_used_as_redis_key():
    redis=FakeRedis()
    limiter=RedisFixedWindowRateLimiter(redis_client=redis,limit=3,window_seconds=60)
    limiter.allow("sensitive-client-identity")
    assert "sensitive-client-identity" not in next(iter(redis.values))

def test_backend_failure_is_explicit_and_fail_closed():
    limiter=RedisFixedWindowRateLimiter(redis_client=BrokenRedis(),limit=3,window_seconds=60)
    with pytest.raises(RateLimitBackendUnavailable):
        limiter.allow("client-a")
