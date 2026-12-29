"""Public facade: the only entry point API routes should call."""
from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from typing import Sequence

from .discovery_orchestrator import DiscoveryOrchestrator
from .error_handler import ErrorHandler
from ..models.discovery_error import InvalidRequestError, JobStateError, NotFoundError
from ..models.discovery_job import DiscoveryJob, JobStatus
from ..models.discovery_result import DiscoveryResult
from ..models.provider_account import ProviderAccount
from ..security.authorization import AuthorizationService, Permission
from ..security.credential_manager import CredentialManager
from ..security.grant_validator import GrantValidator
from ..security.scope_validator import ScopeValidator
from ..security.tenant_context import TenantContext, tenant_scope


class AccountStore(ABC):
    @abstractmethod
    async def get_account(self, tenant_id: str, account_id: str) -> ProviderAccount | None: ...


class JobStore(ABC):
    @abstractmethod
    async def create(self, job: DiscoveryJob) -> DiscoveryJob:
        """Atomic. Returns the existing job if (tenant_id, idempotency_key) already exists."""

    @abstractmethod
    async def get(self, tenant_id: str, job_id: str) -> DiscoveryJob | None: ...

    @abstractmethod
    async def compare_and_set(self, expected: JobStatus, job: DiscoveryJob) -> bool:
        """Atomically replace only if the stored status equals `expected`."""


class InMemoryJobStore(JobStore):
    def __init__(self) -> None:
        self._jobs: dict[tuple[str, str], DiscoveryJob] = {}
        self._keys: dict[tuple[str, str], str] = {}

    async def create(self, job: DiscoveryJob) -> DiscoveryJob:
        if job.idempotency_key:
            key = (job.tenant_id, job.idempotency_key)
            if key in self._keys:
                return self._jobs[(job.tenant_id, self._keys[key])]
            self._keys[key] = job.job_id
        self._jobs[(job.tenant_id, job.job_id)] = job
        return job

    async def get(self, tenant_id: str, job_id: str) -> DiscoveryJob | None:
        return self._jobs.get((tenant_id, job_id))

    async def compare_and_set(self, expected: JobStatus, job: DiscoveryJob) -> bool:
        current = self._jobs.get((job.tenant_id, job.job_id))
        if current is None or current.status is not expected:
            return False
        self._jobs[(job.tenant_id, job.job_id)] = job
        return True


class DiscoveryEngine:
    def __init__(self, *, accounts: AccountStore, jobs: JobStore,
                 authorization: AuthorizationService, scopes: ScopeValidator,
                 grants: GrantValidator, credentials: CredentialManager,
                 orchestrator: DiscoveryOrchestrator, errors: ErrorHandler) -> None:
        self._accounts = accounts
        self._jobs = jobs
        self._authz = authorization
        self._scopes = scopes
        self._grants = grants
        self._credentials = credentials
        self._orchestrator = orchestrator
        self._errors = errors
        self._running: dict[tuple[str, str], asyncio.Task[DiscoveryResult]] = {}

    async def submit(self, context: TenantContext, account_id: str, *,
                     regions: Sequence[str] = (), resource_types: Sequence[str] = (),
                     idempotency_key: str | None = None) -> DiscoveryJob:
        self._authz.require(context, Permission.DISCOVERY_RUN)
        account = await self._account(context, account_id)
        scope = self._scopes.validate(context, account, regions, resource_types)
        await self._grants.validate(context, account, scope.required_permissions)
        job = DiscoveryJob(context.tenant_id, account_id, scope.regions, scope.resource_types,
                           context.principal_id, idempotency_key=idempotency_key)
        stored = await self._jobs.create(job)
        if ((stored.account_id, stored.regions, stored.resource_types)
                != (job.account_id, job.regions, job.resource_types)):
            raise InvalidRequestError("Idempotency key reused with a different request")
        return stored

    async def run(self, context: TenantContext, job_id: str) -> DiscoveryResult:
        """Execute a pending job. Grant and scope are re-checked at execution time."""
        self._authz.require(context, Permission.DISCOVERY_RUN)
        job = await self._load_job(context, job_id)
        running = job.transition(JobStatus.RUNNING)
        if not await self._jobs.compare_and_set(JobStatus.PENDING, running):
            raise JobStateError("Job was already claimed")
        key = (context.tenant_id, job_id)
        task = asyncio.create_task(self._execute(context, running))
        self._running[key] = task
        try:
            result = await task
        except asyncio.CancelledError:
            task.cancel()
            await self._finish(running, JobStatus.CANCELLED)
            raise
        except Exception as exc:
            error = self._errors.normalize(exc, tenant_id=context.tenant_id)
            await self._finish(running, JobStatus.FAILED, errors=1)
            result = DiscoveryResult(context.tenant_id, job_id, errors=(error,), failed_tasks=1)
        else:
            status = (JobStatus.SUCCEEDED if not result.errors
                      else JobStatus.PARTIAL if result.succeeded_tasks or result.assets
                      else JobStatus.FAILED)
            await self._finish(running, status, len(result.assets), len(result.errors))
        finally:
            self._running.pop(key, None)
        return result

    async def get_job(self, context: TenantContext, job_id: str) -> DiscoveryJob:
        self._authz.require(context, Permission.DISCOVERY_READ)
        return await self._load_job(context, job_id)

    async def _load_job(self, context: TenantContext, job_id: str) -> DiscoveryJob:
        """Tenant-scoped lookup without a permission check. Internal use only."""
        job = await self._jobs.get(context.tenant_id, job_id)
        if job is None:
            raise NotFoundError("Job not found")
        context.require_tenant(job.tenant_id)
        return job

    async def cancel(self, context: TenantContext, job_id: str) -> DiscoveryJob:
        """Cancels pending jobs, or jobs running in this process (run() raises CancelledError)."""
        self._authz.require(context, Permission.DISCOVERY_CANCEL)
        job = await self._load_job(context, job_id)
        if job.status is JobStatus.PENDING:
            if await self._jobs.compare_and_set(job.status, job.transition(JobStatus.CANCELLED)):
                return await self._load_job(context, job_id)
            job = await self._load_job(context, job_id)
        task = self._running.get((context.tenant_id, job_id))
        if job.status is not JobStatus.RUNNING or task is None or not task.cancel():
            raise JobStateError("Job cannot be cancelled here")
        await self._finish(job, JobStatus.CANCELLED)
        return await self._load_job(context, job_id)

    async def _execute(self, context: TenantContext, job: DiscoveryJob) -> DiscoveryResult:
        with tenant_scope(context):
            account = await self._account(context, job.account_id)
            scope = self._scopes.validate(context, account, job.regions, job.resource_types)
            grant = await self._grants.validate(context, account, scope.required_permissions)
            credential = await self._credentials.get_credential(context, account, grant)
            return await self._orchestrator.execute(context, job, account, credential)

    async def _account(self, context: TenantContext, account_id: str) -> ProviderAccount:
        account = await self._accounts.get_account(context.tenant_id, account_id)
        if account is None:
            raise NotFoundError("Provider account not found")
        context.require_tenant(account.tenant_id)
        return account

    async def _finish(self, job: DiscoveryJob, status: JobStatus,
                      assets: int = 0, errors: int = 0) -> None:
        final = job.transition(status, asset_count=assets, error_count=errors)
        await self._jobs.compare_and_set(JobStatus.RUNNING, final)
