from __future__ import annotations

from models.discovery_error import NotFoundError
from models.discovery_result import DiscoveryResult
from schemas.discovery_request import DiscoveryRequest
from security.authorization import AuthorizationService, Permission
from security.tenant_context import TenantContext
from services.scan_lifecycle_service import ScanLifecycleService
from core.discovery_engine import DiscoveryEngine
from repositories.discovery_repository import DiscoveryRepository
from services.audit_service import AuditService


class DiscoveryService:
    def __init__(self, engine: DiscoveryEngine, lifecycle: ScanLifecycleService,
                 results: DiscoveryRepository, audit: AuditService) -> None:
        self._engine = engine
        self._lifecycle = lifecycle
        self._results = results
        self._audit = audit

    async def start(self, context: TenantContext, body: DiscoveryRequest):
        job = await self._engine.submit(context, body.account_id, regions=body.regions,
                                        resource_types=body.resource_types,
                                        idempotency_key=body.idempotency_key)
        await self._lifecycle.enqueue(job)
        await self._audit.record(context, "discovery.submitted", job.job_id)
        return job

    async def result(self, context: TenantContext, job_id: str):
        self._engine._authz.require(context, Permission.DISCOVERY_READ)
        await self._engine.get_job(context, job_id)
        result = await self._results.get(context.tenant_id, job_id)
        if result is None:
            raise NotFoundError("Discovery result not found")
        return result
