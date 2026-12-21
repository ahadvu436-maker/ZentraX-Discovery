"""Single-tenant worker for durable read-only cloud discovery jobs."""
from __future__ import annotations

import os
import socket
import threading
import time
from uuid import UUID

from backend.app.cloud_scan_service import run_persisted_authorized_cloud_discovery
from database.postgres_authorization import PostgresCloudAuthorizationRepository
from backend.app.postgres_scan_repository import PostgresCloudScanRepository
from backend.app.postgres_cloud_jobs import PostgresCloudJobRepository
from backend.app.server_cloud_credentials import ServerSideCloudCredentialResolver
from monitoring.prometheus_metrics import WORKER_JOBS, WORKER_JOB_DURATION


def configured_tenant_ids() -> tuple[str, ...]:
    """Read an explicit allowlist of tenant UUIDs; never enumerate across RLS."""
    raw = os.getenv("ZENTRAX_WORKER_TENANT_IDS", "").strip()
    if not raw:
        raw = os.getenv("ZENTRAX_WORKER_TENANT_ID", "").strip()
    if not raw:
        raise ValueError("Set ZENTRAX_WORKER_TENANT_ID or ZENTRAX_WORKER_TENANT_IDS.")
    values = [item.strip() for item in raw.split(",") if item.strip()]
    if not values or len(values) > 1000:
        raise ValueError("Worker tenant allowlist must contain between 1 and 1000 tenant UUIDs.")
    normalized = tuple(str(UUID(value)) for value in values)
    if len(set(normalized)) != len(normalized):
        raise ValueError("Worker tenant allowlist must not contain duplicates.")
    return normalized


def run_once(*, tenant_id: str, worker_id: str | None = None) -> bool:
    tenant_id = str(UUID(tenant_id))
    worker_id = worker_id or f"{socket.gethostname()}-{os.getpid()}"
    jobs = PostgresCloudJobRepository()
    job = jobs.claim_next(tenant_id=tenant_id, worker_id=worker_id)
    if job is None:
        return False

    stop_heartbeat = threading.Event()
    lease_lost = threading.Event()

    def heartbeat() -> None:
        while not stop_heartbeat.wait(120):
            try:
                if not jobs.renew_lease(
                    tenant_id=tenant_id, job_id=job["job_id"], worker_id=worker_id
                ):
                    lease_lost.set()
                    return
            except Exception:
                # A transient DB outage must not silently extend a lease.
                lease_lost.set()
                return

    heartbeat_thread = threading.Thread(target=heartbeat, daemon=True)
    heartbeat_thread.start()
    started = time.monotonic()
    outcome = "failed"
    try:
        scope = job["scope"]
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
        if jobs.is_cancelled(tenant_id=tenant_id, job_id=job["job_id"]):
            outcome = "cancelled"
            return True
        if lease_lost.is_set() or not jobs.renew_lease(
            tenant_id=tenant_id, job_id=job["job_id"], worker_id=worker_id
        ):
            lease_lost.set()
            return True

        status = PostgresCloudScanRepository().complete_queued_scan(
            tenant_id=tenant_id, scan_id=job["scan_id"],
            provider=job["provider"], scope=scope, result=result,
        )
        jobs.complete(
            tenant_id=tenant_id, job_id=job["job_id"],
            scan_id=job["scan_id"], status=status, worker_id=worker_id,
        )
        outcome = status
    except Exception:
        if not lease_lost.is_set():
            retry = job["attempts"] < job["max_attempts"]
            jobs.fail(
                tenant_id=tenant_id, job_id=job["job_id"],
                scan_id=job["scan_id"],
                error_code="cloud_discovery_execution_failed",
                retry=retry, worker_id=worker_id,
            )
    finally:
        stop_heartbeat.set()
        heartbeat_thread.join(timeout=2)
        WORKER_JOBS.labels(outcome).inc()
        WORKER_JOB_DURATION.observe(time.monotonic() - started)
    return True


def main() -> None:
    try:
        tenant_ids = configured_tenant_ids()
    except (ValueError, TypeError) as exc:
        raise SystemExit(str(exc)) from exc
    poll_seconds = max(1, int(os.getenv("ZENTRAX_WORKER_POLL_SECONDS", "5")))
    metrics_port = int(os.getenv("ZENTRAX_WORKER_METRICS_PORT", "8001"))
    if metrics_port > 0:
        from prometheus_client import start_http_server
        start_http_server(metrics_port, addr=os.getenv("ZENTRAX_WORKER_METRICS_BIND", "0.0.0.0"))
    while True:
        processed_any = False
        for tenant_id in tenant_ids:
            if run_once(tenant_id=tenant_id):
                processed_any = True
        if not processed_any:
            time.sleep(poll_seconds)


if __name__ == "__main__":
    main()
