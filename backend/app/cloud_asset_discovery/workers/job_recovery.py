"""Fails jobs whose worker stopped heartbeating and resubmits each one once."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from models.discovery_job import DiscoveryJob
from repositories.job_repository import SqlJobRepository
from services.scan_lifecycle_service import ScanLifecycleService

_PREFIX = "recovery:"


class JobRecovery:
    def __init__(self, jobs: SqlJobRepository, lifecycle: ScanLifecycleService,
                 *, stale_after_seconds: float = 120.0) -> None:
        self._jobs = jobs
        self._lifecycle = lifecycle
        self._stale = timedelta(seconds=stale_after_seconds)

    async def tick(self) -> int:
        cutoff = datetime.now(timezone.utc) - self._stale
        recovered = 0
        for job in await self._jobs.stale_jobs(cutoff):
            if not await self._jobs.fail_if_stale(job, cutoff):
                continue
            recovered += 1
            if (job.idempotency_key or "").startswith(_PREFIX):
                continue  # already retried once
            retry = await self._jobs.create(DiscoveryJob(
                job.tenant_id, job.account_id, job.regions, job.resource_types,
                job.requested_by, idempotency_key=f"{_PREFIX}{job.job_id}"))
            await self._lifecycle.enqueue(retry)
        return recovered

    async def run_forever(self, interval_seconds: float = 60.0) -> None:
        while True:
            try:
                await self.tick()
            except Exception as exc:
                logging.getLogger("cloud_asset_discovery.recovery").error(
                    "tick failed type=%s", type(exc).__name__)
            await asyncio.sleep(interval_seconds)
