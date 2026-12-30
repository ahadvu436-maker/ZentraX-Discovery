from __future__ import annotations

from typing import Awaitable, Callable, TypeVar

from core.retry_manager import RetryManager
from models.discovery_error import DiscoveryException

T = TypeVar("T")


async def call_with_retry(retry: RetryManager, operation: Callable[[], Awaitable[T]]) -> T:
    """Retry one provider request. Once exhausted, mark the error final so that
    ScanManager does not restart the whole scan and multiply the attempts."""
    try:
        return await retry.execute(operation)
    except DiscoveryException as exc:
        exc.retryable = False
        raise
