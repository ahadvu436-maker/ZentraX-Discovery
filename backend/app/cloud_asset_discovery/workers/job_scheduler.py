"""Re-dispatches pending jobs, so a lost queue message cannot strand one."""
from __future__ import annotations

import asyncio
import logging

from repositories.job_repository import SqlJobRepository
from services.scan_lifecycle_service import ScanLifecycleService


class JobScheduler:
    def __init__(self, jobs: SqlJobRepository, lifecycle: ScanLifecycleService,
                 *, interval_seconds: float = 30.0) -> None:
        self._jobs = jobs
        self._lifecycle = lifecycle
        self._interval = interval_seconds

    async def tick(self) -> int:
        pending = await self._jobs.pending_jobs()
        for job in pending:
            await self._lifecycle.enqueue(job)
        return len(pending)

    async def run_forever(self) -> None:
        while True:
            try:
                await self.tick()
            except Exception as exc:
                logging.getLogger("cloud_asset_discovery.scheduler").error(
                    "tick failed type=%s", type(exc).__name__)
            await asyncio.sleep(self._interval)
