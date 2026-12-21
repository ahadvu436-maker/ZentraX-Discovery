"""Authenticated API for enqueueing tenant-approved cloud discovery jobs."""
from __future__ import annotations

import json
import os
from typing import Any
from uuid import UUID

from contextvars import ContextVar
from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from backend.app.cloud_authorization import CloudAuthorizationError, validate_requested_scope
from backend.app.postgres_cloud_jobs import PostgresCloudJobRepository, PostgresCloudJobStoreError
from backend.app.postgres_scan_repository import PostgresCloudScanRepository, PostgresScanStoreError
from backend.app.postgres_audit_chain import PostgresAuditChainRepository, PostgresAuditChainError
from backend.app.audit_anchor import (AuditAnchorError, PostgresAuditAnchorRepository, S3ObjectLockAnchorStore, verify_latest_external_anchor)
from backend.app.security.rbac import Permission, authorize, AuthorizationError
from database.postgres_authorization import (
    PostgresAuthorizationStoreError,
    PostgresCloudAuthorizationRepository,
)

router = APIRouter()
_CURRENT_ROLE: ContextVar[str | None] = ContextVar("zentrax_cloud_api_role", default=None)


class CloudDiscoveryRequest(BaseModel):
    grant_id: str = Field(min_length=1, max_length=200)
    provider: str = Field(pattern="^(aws|azure|gcp)$")
    account_id: str | None = Field(default=None, min_length=12, max_length=12)
    regions: list[str] = Field(default_factory=list, max_length=20)
    subscription_ids: list[str] = Field(default_factory=list, max_length=100)
    project_ids: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("grant_id")
    @classmethod
    def grant_id_not_padded(cls, value: str) -> str:
        if value != value.strip():
            raise ValueError("grant_id must not contain surrounding whitespace")
        return value

    @field_validator("regions", "subscription_ids", "project_ids")
    @classmethod
    def unique_nonblank_scope(cls, values: list[str]) -> list[str]:
        if any(not value or value != value.strip() for value in values):
            raise ValueError("scope values must be nonblank and unpadded")
        if len(set(values)) != len(values):
            raise ValueError("scope values must be unique")
        return values


def _require_permission(tenant_id: str, permission: Permission) -> None:
    role = _CURRENT_ROLE.get()
    try:
        role_map = json.loads(os.getenv("ZENTRAX_TENANT_ROLES", "{}"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail="Role configuration is invalid") from exc
    if not isinstance(role_map, dict):
        raise HTTPException(status_code=503, detail="Role configuration is invalid")
    try:
        authorize(role if role is not None else role_map.get(tenant_id, "viewer"), permission)
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail="Insufficient role permissions") from exc


def _tenant_from_key(x_api_key: str | None, request: Request) -> str:
    if x_api_key:
        try:
            tenant_id = resolve_tenant(x_api_key)
        except TenantAuthenticationError as exc:
            raise HTTPException(status_code=401, detail="A valid tenant API key is required") from exc
        _CURRENT_ROLE.set(None)
    else:
        from backend.app.auth.oidc_sessions import resolve_session
        identity = resolve_session(request)
        if not identity:
            raise HTTPException(status_code=401, detail="A valid tenant API key or OIDC session is required")
        tenant_id = identity["tenant_id"]
        _CURRENT_ROLE.set(identity["role"])
    try:
        return str(UUID(tenant_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=403, detail="This cloud-discovery route requires a UUID-backed PostgreSQL tenant.") from exc


@router.post("/api/v1/cloud-discovery", status_code=202)
def create_cloud_discovery(
    payload: CloudDiscoveryRequest,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SECURITY_CONFIGURE)
    # All providers use tenant-bound server-side secret bindings; no client secret is accepted here.
    scope = {
        "account_id": payload.account_id,
        "regions": payload.regions,
        "subscription_ids": payload.subscription_ids,
        "project_ids": payload.project_ids,
    }
    try:
        grants = PostgresCloudAuthorizationRepository()
        grant = grants.get(tenant_id=tenant_id, grant_id=payload.grant_id)
        if grant is None:
            raise CloudAuthorizationError("No active authorization grant exists for this tenant.")
        validate_requested_scope(
            grant, provider=payload.provider, account_id=payload.account_id,
            regions=tuple(payload.regions),
            subscription_ids=tuple(payload.subscription_ids),
            project_ids=tuple(payload.project_ids),
        )
        queued = PostgresCloudJobRepository().enqueue(
            tenant_id=tenant_id, grant_id=payload.grant_id,
            authorization_reference=grant.authorization_reference,
            provider=payload.provider, scope=scope,
        )
    except CloudAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (PostgresAuthorizationStoreError, PostgresCloudJobStoreError) as exc:
        raise HTTPException(status_code=503, detail="Durable cloud-discovery queue is unavailable") from exc
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="The requested cloud-discovery scope is invalid") from exc
    return {
        **queued,
        "read_only": True,
        "notice": "The approved read-only cloud inventory job is queued. A tenant-scoped worker must process it.",
    }


@router.get("/api/v1/cloud-discovery/scans/{scan_id}")
def get_cloud_discovery_scan(
    scan_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SCAN_READ)
    try:
        report = PostgresCloudScanRepository().get_scan(
            tenant_id=tenant_id, scan_id=scan_id
        )
    except (PostgresScanStoreError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Persisted cloud scan results are unavailable") from exc
    if report is None:
        raise HTTPException(status_code=404, detail="Cloud scan not found")
    return report


@router.get("/api/v1/cloud-discovery/jobs/{job_id}")
def get_cloud_discovery_job(
    job_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SCAN_READ)
    try:
        job = PostgresCloudJobRepository().get(tenant_id=tenant_id, job_id=job_id)
    except (PostgresCloudJobStoreError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Durable cloud-discovery queue is unavailable") from exc
    if job is None:
        raise HTTPException(status_code=404, detail="Cloud-discovery job not found")
    return job


@router.post("/api/v1/cloud-discovery/jobs/{job_id}/cancel")
def cancel_cloud_discovery_job(
    job_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SECURITY_CONFIGURE)
    try:
        cancelled = PostgresCloudJobRepository().cancel(
            tenant_id=tenant_id, job_id=job_id,
            actor_reference="tenant-api-request",
        )
    except (PostgresCloudJobStoreError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Durable cloud-discovery queue is unavailable") from exc
    if not cancelled:
        raise HTTPException(status_code=409, detail="Job is not queued or running")
    return {"job_id": job_id, "status": "cancelled"}


@router.get("/api/v1/cloud-discovery/audit/events")
def list_cloud_discovery_audit_events(
    limit: int = 100,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.AUDIT_READ)
    try:
        events = PostgresAuditChainRepository().list_events(
            tenant_id=tenant_id, limit=limit
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Audit limit must be between 1 and 500") from exc
    except PostgresAuditChainError as exc:
        raise HTTPException(status_code=503, detail="Audit ledger is unavailable") from exc
    return {"events": events, "count": len(events)}


@router.get("/api/v1/cloud-discovery/audit/verify")
def verify_cloud_discovery_audit_chain(
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.AUDIT_READ)
    try:
        return PostgresAuditChainRepository().verify(tenant_id=tenant_id)
    except PostgresAuditChainError as exc:
        raise HTTPException(status_code=503, detail="Audit ledger is unavailable") from exc


@router.get("/api/v1/cloud-discovery/audit/anchors")
def list_cloud_discovery_audit_anchors(
    limit: int = 50,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.AUDIT_READ)
    try:
        anchors = PostgresAuditAnchorRepository().list_anchors(
            tenant_id=tenant_id, limit=limit
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Anchor limit must be between 1 and 200") from exc
    except AuditAnchorError as exc:
        raise HTTPException(status_code=503, detail="External audit anchor registry is unavailable") from exc
    return {"anchors": anchors, "count": len(anchors)}


@router.get("/api/v1/cloud-discovery/audit/anchors/verify")
def verify_cloud_discovery_external_audit_anchor(
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.AUDIT_READ)
    try:
        return verify_latest_external_anchor(
            tenant_id=tenant_id,
            anchor_repository=PostgresAuditAnchorRepository(),
            object_store=S3ObjectLockAnchorStore(),
        )
    except AuditAnchorError as exc:
        raise HTTPException(status_code=503, detail="External audit anchor verification is unavailable") from exc
