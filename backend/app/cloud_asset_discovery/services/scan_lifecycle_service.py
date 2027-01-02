from __future__ import annotations

from models.discovery_error import JobStateError
from models.discovery_job import DiscoveryJob, JobStatus
from models.discovery_result import DiscoveryResult
from repositories.discovery_repository import DiscoveryRepository
from repositories.job_repository import SqlJobRepository
from integrations.existing_worker import JobMessage, TaskQueue
from core.discovery_engine import DiscoveryEngine
from security.authorization import AuthorizationService, Permission
from security.tenant_context import TenantContext
from services.audit_service import AuditService


class ScanLifecycleService:
    def __init__(self, engine: DiscoveryEngine, jobs: SqlJobRepository,
                 results: DiscoveryRepository, queue: TaskQueue,
                 authorization: AuthorizationService, audit: AuditService) -> None:
        self._engine = engine
        self._jobs = jobs
        self._results = results
        self._queue = queue
        self._authorization = authorization
        self._audit = audit

    async def enqueue(self, job: DiscoveryJob) -> None:
        await self._queue.enqueue(JobMessage(job.tenant_id, job.job_id))

    async def get_job(self, context: TenantContext, job_id: str) -> DiscoveryJob:
        self._authorization.require(context, Permission.DISCOVERY_READ)
        job = await self._jobs.get(context.tenant_id, job_id)
        if job is None:
            from models.discovery_error import NotFoundError
            raise NotFoundError("Job not found")
        context.require_tenant(job.tenant_id)
        return job

    async def execute(self, context: TenantContext, job_id: str) -> DiscoveryResult:
        result = await self._engine.run(context, job_id)
        await self._results.save(result)
        return result

    async def cancel(self, context: TenantContext, job_id: str) -> DiscoveryJob:
        self._authorization.require(context, Permission.DISCOVERY_CANCEL)
        job = await self.get_job_for_cancel(context, job_id)
        if job.status is JobStatus.PENDING:
            updated = await self._engine.cancel(context, job_id)
            await self._audit.record(context, "discovery.cancelled", job_id)
            return updated
        if job.status is JobStatus.RUNNING:
            if not await self._jobs.request_cancel(context.tenant_id, job_id):
                raise JobStateError("Job cannot be cancelled")
            await self._audit.record(context, "discovery.cancel.requested", job_id)
            return await self.get_job_for_cancel(context, job_id)
        raise JobStateError("Job cannot be cancelled in its current state")

    async def get_job_for_cancel(self, context: TenantContext, job_id: str) -> DiscoveryJob:
        job = await self._jobs.get(context.tenant_id, job_id)
        if job is None:
            from models.discovery_error import NotFoundError
            raise NotFoundError("Job not found")
        context.require_tenant(job.tenant_id)
        return job

    async def cancel_local(self, context: TenantContext, job_id: str) -> DiscoveryJob:
        return await self._engine.cancel(context, job_id)
