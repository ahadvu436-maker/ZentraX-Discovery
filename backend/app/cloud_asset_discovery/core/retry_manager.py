from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass
from typing import Awaitable, Callable, TypeVar

from ..models.discovery_error import DiscoveryException, RateLimitError

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 4
    base_delay: float = 0.5
    max_delay: float = 30.0


class RetryManager:
    def __init__(self, policy: RetryPolicy = RetryPolicy(),
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._policy = policy
        self._sleep = sleep

    async def execute(self, operation: Callable[[], Awaitable[T]]) -> T:
        attempt = 1
        while True:
            try:
                return await operation()
            except Exception as exc:  # CancelledError is not an Exception
                if attempt >= self._policy.max_attempts or not self.is_retryable(exc):
                    raise
                await self._sleep(self.delay_for(attempt, exc))
                attempt += 1

    def is_retryable(self, exc: Exception) -> bool:
        if isinstance(exc, DiscoveryException):
            return exc.retryable
        return isinstance(exc, (TimeoutError, asyncio.TimeoutError, ConnectionError))

    def delay_for(self, attempt: int, exc: Exception) -> float:
        ceiling = min(self._policy.max_delay, self._policy.base_delay * 2 ** (attempt - 1))
        delay = random.uniform(0, ceiling)  # full jitter
        if isinstance(exc, RateLimitError) and exc.retry_after is not None:
            delay = max(delay, exc.retry_after)  # honour the server, even above max_delay
        return delay
