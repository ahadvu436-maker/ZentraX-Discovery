"""Authenticated API for persisted-grant, read-only AWS discovery.

Only Owner role can initiate scans. The API accepts an opaque grant ID and exact
scope, never cloud credentials, approval objects, role ARNs, or raw secrets.
"""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field, field_validator

from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from backend.app.cloud_authorization import CloudAuthorizationError
from backend.app.cloud_scan_service import run_persisted_authorized_cloud_discovery
from backend.app.postgres_scan_repository import (
    PostgresCloudScanRepository,
    PostgresScanStoreError,
)
from backend.app.server_cloud_credentials import ServerSideCloudCredentialResolver
from backend.app.security.rbac import Permission, authorize, AuthorizationError
from database.postgres_authorization import (
    PostgresAuthorizationStoreError,
    PostgresCloudAuthorizationRepository,
)

router = APIRouter()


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


def _require_owner(tenant_id: str) -> None:
    try:
        role_map = json.loads(__import__("os").getenv("ZENTRAX_TENANT_ROLES", "{}"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail="Role configuration is invalid") from exc
    if not isinstance(role_map, dict):
        raise HTTPException(status_code=503, detail="Role configuration is invalid")
    try:
        authorize(role_map.get(tenant_id, "viewer"), Permission.SECURITY_CONFIGURE)
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail="Owner permission is required") from exc


@router.post("/api/v1/cloud-discovery", status_code=201)
def create_cloud_discovery(
    payload: CloudDiscoveryRequest,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    try:
        tenant_id = resolve_tenant(x_api_key)
    except TenantAuthenticationError as exc:
        raise HTTPException(status_code=401, detail="A valid tenant API key is required") from exc
    try:
        tenant_id = str(UUID(tenant_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(
            status_code=403,
            detail="This cloud-discovery route requires a UUID-backed PostgreSQL tenant.",
        ) from exc
    _require_owner(tenant_id)

    scope = {
        "provider": payload.provider,
        "account_id": payload.account_id,
        "regions": payload.regions,
        "subscription_ids": payload.subscription_ids,
        "project_ids": payload.project_ids,
    }
    try:
        result = run_persisted_authorized_cloud_discovery(
            tenant_id=tenant_id,
            grant_id=payload.grant_id,
            authorization_repository=PostgresCloudAuthorizationRepository(),
            credential_resolver=ServerSideCloudCredentialResolver(),
            provider=payload.provider,
            account_id=payload.account_id,
            regions=tuple(payload.regions),
            subscription_ids=tuple(payload.subscription_ids),
            project_ids=tuple(payload.project_ids),
        )
        saved = PostgresCloudScanRepository().save_completed_scan(
            tenant_id=tenant_id,
            authorization_reference=result["authorization"]["authorization_reference"],
            provider=payload.provider,
            scope=scope,
            result=result,
        )
    except CloudAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (PostgresAuthorizationStoreError, PostgresScanStoreError) as exc:
        raise HTTPException(status_code=503, detail="Durable cloud-discovery storage is unavailable") from exc
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="The requested cloud-discovery scope is invalid") from exc

    return {
        **saved,
        "read_only": True,
        "limitations": result.get("limitations", []),
        "notice": "Only the persisted customer-approved scope was queried. No cloud resources were modified.",
    }
