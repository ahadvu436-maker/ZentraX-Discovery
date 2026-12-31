from __future__ import annotations

import asyncio
import logging

from integrations.existing_backend import IdentityProvider
from integrations.existing_worker import JobMessage, TaskQueue
from models.discovery_error import DiscoveryException, JobStateError
from models.discovery_job import JobStatus
from repositories.job_repository import SqlJobRepository
from security.authorization import Permission
from security.tenant_context import TenantContext
from services.scan_lifecycle_service import ScanLifecycleService

logger = logging.getLogger("cloud_asset_discovery.worker")


class DiscoveryWorker:
    def __init__(self, queue: TaskQueue, jobs: SqlJobRepository,
                 lifecycle: ScanLifecycleService, identity: IdentityProvider,
                 *, heartbeat_seconds: float = 10.0) -> None:
        self._queue = queue
        self._jobs = jobs
        self._lifecycle = lifecycle
        self._identity = identity
        self._heartbeat = heartbeat_seconds

    async def run_forever(self) -> None:
        while True:
            message = await self._queue.receive()
            try:
                await self.process(message)
            except Exception as exc:  # one job must not stop the worker
                logger.error("job failed tenant=%s job=%s type=%s",
                             message.tenant_id, message.job_id, type(exc).__name__)

    async def process(self, message: JobMessage) -> None:
        job = await self._jobs.get(message.tenant_id, message.job_id)
        if job is None or job.status is not JobStatus.PENDING:
            return  # duplicate or obsolete delivery
        permissions = await self._identity.permissions_for(job.tenant_id, job.requested_by)
        if Permission.DISCOVERY_RUN.value not in permissions:
            await self._jobs.compare_and_set(
                JobStatus.PENDING, job.transition(JobStatus.FAILED, error_count=1))
            return
        context = TenantContext(job.tenant_id, job.requested_by, permissions)
        task = asyncio.create_task(self._lifecycle.execute(context, job.job_id))
        try:
            while not (await asyncio.wait({task}, timeout=self._heartbeat))[0]:
                try:
                    cancel_requested = await self._jobs.heartbeat(job.tenant_id, job.job_id)
                except Exception as exc:  # a database blip must not abort the scan
                    logger.warning("heartbeat failed type=%s", type(exc).__name__)
                    continue
                if cancel_requested:
                    # The API already authorised this cancellation.
                    system = TenantContext(job.tenant_id, "system:worker", frozenset(
                        {Permission.DISCOVERY_CANCEL.value}))
                    try:
                        await self._lifecycle.cancel_local(system, job.job_id)
                    except DiscoveryException:
                        pass  # finished in the meantime
        finally:
            if not task.done():
                task.cancel()
                await asyncio.wait({task})
        if not task.cancelled() and (error := task.exception()):
            if not isinstance(error, JobStateError):  # another worker claimed it
                raise error
