"""Scanner contract and bounded, fault-isolated execution."""
from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import AsyncIterator, Sequence

from config.provider_config import get_provider_config
from core.asset_normalizer import RawResource
from core.error_handler import ErrorHandler
from core.retry_manager import RetryManager
from models.discovery_error import ConfigurationError, DiscoveryError, DiscoveryTimeoutError
from models.provider_account import ProviderAccount
from security.credential_manager import Credential


@dataclass(frozen=True, slots=True)
class ScanContext:
    tenant_id: str
    job_id: str
    account: ProviderAccount
    resource_type: str
    region: str  # "global" for global resource types
    credential: Credential
    page_size: int


class Scanner(ABC):
    resource_type: str  # must match a ResourceTypeSpec.key

    @abstractmethod
    def scan(self, context: ScanContext) -> AsyncIterator[RawResource]:
        """Implement as `async def` with `yield`. Must be read-only and safe to restart.
        Raise ProviderError / RateLimitError; never block the event loop."""


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    context: ScanContext
    resources: tuple[RawResource, ...] = ()
    error: DiscoveryError | None = None


class ScanManager:
    def __init__(self, retry: RetryManager, errors: ErrorHandler,
                 *, max_concurrency: int = 16) -> None:
        self._retry = retry
        self._errors = errors
        self._scanners: dict[str, Scanner] = {}
        self._global = asyncio.Semaphore(max_concurrency)

    def register(self, scanner: Scanner) -> None:
        if scanner.resource_type in self._scanners:
            raise ConfigurationError(f"Duplicate scanner: {scanner.resource_type}")
        self._scanners[scanner.resource_type] = scanner

    async def run(self, contexts: Sequence[ScanContext]) -> tuple[ScanOutcome, ...]:
        """Provider concurrency limit applies per run; the global limit across runs."""
        limits = {
            c.account.provider: asyncio.Semaphore(
                get_provider_config(c.account.provider).max_concurrency)
            for c in contexts
        }

        async def guarded(context: ScanContext) -> ScanOutcome:
            async with limits[context.account.provider], self._global:
                return await self._run_one(context)

        tasks = [asyncio.create_task(guarded(c)) for c in contexts]
        try:
            return tuple(await asyncio.gather(*tasks))
        finally:
            for task in tasks:
                task.cancel()

    async def _run_one(self, context: ScanContext) -> ScanOutcome:
        timeout = get_provider_config(context.account.provider).timeout_seconds

        async def attempt() -> tuple[RawResource, ...]:
            scanner = self._scanners.get(context.resource_type)
            if scanner is None:
                raise ConfigurationError(f"No scanner registered: {context.resource_type}")

            async def drain() -> tuple[RawResource, ...]:
                return tuple([r async for r in scanner.scan(context)])

            try:
                return await asyncio.wait_for(drain(), timeout)
            except asyncio.TimeoutError:
                raise DiscoveryTimeoutError("Scan timed out") from None

        try:
            return ScanOutcome(context, await self._retry.execute(attempt))
        except Exception as exc:
            return ScanOutcome(context, error=self._errors.normalize(
                exc, tenant_id=context.tenant_id, provider=context.account.provider.value,
                resource_type=context.resource_type, region=context.region))
