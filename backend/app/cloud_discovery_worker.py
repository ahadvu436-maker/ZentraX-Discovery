"""Single-tenant worker for durable read-only cloud discovery jobs.

Run one worker process per tenant with ZENTRAX_WORKER_TENANT_ID configured.
"""
from __future__ import annotations

import os
import socket
import time
from uuid import UUID

from backend.app.cloud_authorization import CloudAuthorizationError
from backend.app.cloud_scan_service import run_persisted_authorized_cloud_discovery
from backend.app.postgres_authorization import PostgresCloudAuthorizationRepository
from backend.app.postgres_scan_repository import PostgresCloudScanRepository
from backend.app.postgres_cloud_jobs import PostgresCloudJobRepository
from backend.app.server_cloud_credentials import ServerSideCloudCredentialResolver


def run_once(*, tenant_id: str, worker_id: str | None = None) -> bool:
    tenant_id = str(UUID(tenant_id))
    worker_id = worker_id or f"{socket.gethostname()}-{os.getpid()}"
    jobs = PostgresCloudJobRepository()
    job = jobs.claim_next(tenant_id=tenant_id, worker_id=worker_id)
    if job is None:
        return False
    scope = job["scope"]
    try:
        result = run_persisted_authorized_cloud_discovery(
            tenant_id=tenant_id,
            grant_id=job["grant_id"],
            authorization_repository=PostgresCloudAuthorizationRepository(),
            credential_resolver=ServerSideCloudCredentialResolver(),
            provider=job["provider"],
            account_id=scope.get("account_id"),
            regions=tuple(scope.get("regions") or ()),
            subscription_ids=tuple(scope.get("subscription_ids") or ()),
            project_ids=tuple(scope.get("project_ids") or ()),
        )
        status = PostgresCloudScanRepository().complete_queued_scan(
            tenant_id=tenant_id, scan_id=job["scan_id"],
            provider=job["provider"], scope=scope, result=result,
        )
        jobs.complete(tenant_id=tenant_id, job_id=job["job_id"],
                      scan_id=job["scan_id"], status=status)
    except Exception:
        retry = job["attempts"] < job["max_attempts"]
        jobs.fail(tenant_id=tenant_id, job_id=job["job_id"],
                  scan_id=job["scan_id"], error_code="cloud_discovery_execution_failed",
                  retry=retry)
    return True


def main() -> None:
    tenant_id = os.environ.get("ZENTRAX_WORKER_TENANT_ID", "")
    if not tenant_id:
        raise SystemExit("ZENTRAX_WORKER_TENANT_ID is required; worker is tenant-scoped.")
    poll_seconds = max(1, int(os.getenv("ZENTRAX_WORKER_POLL_SECONDS", "5")))
    while True:
        if not run_once(tenant_id=tenant_id):
            time.sleep(poll_seconds)


if __name__ == "__main__":
    main()
