"""Separate PostgreSQL worker for approved, read-only cloud discovery jobs.

Run with: python -m backend.app.jobs.worker
The worker processes only explicit tenant IDs configured by the operator. Job
payloads are untrusted data; provider credentials are resolved server-side.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

import psycopg
from psycopg.rows import dict_row

from backend.app.auth.authorization import AuthorizationDenied
from backend.app.jobs import postgres_queue
from backend.app.persistence import postgres_store
from backend.app.persistence.postgres import (
    PostgresConfigurationError, assert_runtime_role_is_not_superuser,
    get_database_url, normalize_tenant_id,
)
from backend.app.mvp_orchestrator import run_unified_discovery

log = logging.getLogger("zentrax.worker")


def _tenant_ids() -> list[str]:
    raw = os.getenv("ZENTRAX_WORKER_TENANT_IDS", "")
    values = [item.strip() for item in raw.split(",") if item.strip()]
    if not values:
        raise RuntimeError("ZENTRAX_WORKER_TENANT_IDS must list explicitly assigned tenant UUIDs")
    normalized = [normalize_tenant_id(item) for item in values]
    if len(normalized) != len(set(normalized)):
        raise RuntimeError("Worker tenant list contains duplicates")
    return normalized


def _validate_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("job payload must be an object")
    provider = payload.get("provider")
    reference = payload.get("authorization_reference")
    if provider not in {"aws", "azure", "gcp"}:
        raise ValueError("unsupported cloud provider")
    if not isinstance(reference, str) or not reference or reference != reference.strip():
        raise ValueError("invalid authorization reference")
    account_id = payload.get("account_id")
    regions = payload.get("regions", [])
    subscriptions = payload.get("subscription_ids", [])
    projects = payload.get("project_ids", [])
    if not all(isinstance(items, list) and all(
        isinstance(item, str) and item and item == item.strip() for item in items
    ) for items in (regions, subscriptions, projects)):
        raise ValueError("scope values must be arrays of exact strings")
    if provider == "aws":
        if not isinstance(account_id, str) or not account_id.isdigit() or len(account_id) != 12:
            raise ValueError("AWS requires a 12-digit account ID")
        if not regions or subscriptions or projects:
            raise ValueError("AWS scope must contain regions only")
        scope = [account_id, *regions]
        args = {"account_id": account_id, "regions": tuple(regions)}
    elif provider == "azure":
        if account_id is not None or regions or not subscriptions or projects:
            raise ValueError("Azure scope must contain subscription IDs only")
        scope = list(subscriptions)
        args = {"subscription_ids": tuple(subscriptions)}
    else:
        if account_id is not None or regions or subscriptions or not projects:
            raise ValueError("GCP scope must contain project IDs only")
        scope = list(projects)
        args = {"project_ids": tuple(projects)}
    if len(scope) != len(set(scope)):
        raise ValueError("scope identifiers must be unique")
    if any(any(char in item for char in "*?[]") for item in scope):
        raise ValueError("scope identifiers must be exact values; wildcards are not supported")
    return {"provider": provider, "reference": reference, "scope": scope, "args": args}


def _execute_job(job: dict[str, Any], *, lost_lease: threading.Event) -> None:
    tenant_id, job_id = job["tenant_id"], job["id"]
    if job["job_type"] != "cloud_scan":
        postgres_queue.finish(
            tenant_id=tenant_id, job_id=job_id, worker_id=job["_worker_id"],
            success=False, error="unsupported job type", retryable=False,
        )
        return
    try:
        spec = _validate_payload(job["payload"])
        # A completed scan is idempotently acknowledged if a prior worker crashed
        # after the atomic scan persistence but before marking the job succeeded.
        if postgres_store.get_scan(tenant_id, job_id) is not None:
            postgres_queue.finish(
                tenant_id=tenant_id, job_id=job_id, worker_id=job["_worker_id"],
                success=True,
            )
            return
        result = run_unified_discovery(
            provider=spec["provider"], tenant_id=tenant_id,
            authorization_reference=spec["reference"], **spec["args"],
        )
        if lost_lease.is_set():
            raise RuntimeError("worker lease was lost before persistence")
        postgres_store.create_cloud_scan(
            tenant_id=tenant_id, scan_id=job_id,
            authorization_reference=spec["reference"], provider=spec["provider"],
            scope=spec["scope"], result=result,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        postgres_queue.finish(
            tenant_id=tenant_id, job_id=job_id, worker_id=job["_worker_id"],
            success=True,
        )
    except (AuthorizationDenied, PermissionError, ValueError) as exc:
        postgres_queue.finish(
            tenant_id=tenant_id, job_id=job_id, worker_id=job["_worker_id"],
            success=False, error=type(exc).__name__, retryable=False,
        )
    except Exception as exc:
        log.warning("Cloud scan job failed; retry policy will decide next step (%s)", type(exc).__name__)
        postgres_queue.finish(
            tenant_id=tenant_id, job_id=job_id, worker_id=job["_worker_id"],
            success=False, error=type(exc).__name__, retryable=True,
        )


def run_worker(*, poll_seconds: float = 2.0) -> None:
    if not os.getenv("ZENTRAX_DATABASE_URL", "").strip():
        raise RuntimeError("ZENTRAX_DATABASE_URL is required")
    tenants = _tenant_ids()
    worker_id = os.getenv("ZENTRAX_WORKER_ID", "").strip()
    if not worker_id:
        raise RuntimeError("ZENTRAX_WORKER_ID must identify this worker instance")
    with psycopg.connect(get_database_url(), row_factory=dict_row) as conn:
        assert_runtime_role_is_not_superuser(conn)

    while True:
        worked = False
        for tenant_id in tenants:
            job = postgres_queue.claim(
                tenant_id=tenant_id, worker_id=worker_id, lease_seconds=300,
            )
            if job is None:
                continue
            worked = True
            job["_worker_id"] = worker_id
            lost_lease = threading.Event()
            stop = threading.Event()

            def renew_lease() -> None:
                while not stop.wait(60):
                    try:
                        postgres_queue.heartbeat(
                            tenant_id=tenant_id, job_id=job["id"],
                            worker_id=worker_id, lease_seconds=300,
                        )
                    except Exception:
                        lost_lease.set()
                        return

            heartbeat_thread = threading.Thread(target=renew_lease, daemon=True)
            heartbeat_thread.start()
            try:
                _execute_job(job, lost_lease=lost_lease)
            except Exception as exc:
                log.error("Job transition failed (%s); lease expiry will recover it", type(exc).__name__)
            finally:
                stop.set()
                heartbeat_thread.join(timeout=2)
        if not worked:
            time.sleep(poll_seconds)


if __name__ == "__main__":
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    run_worker()
