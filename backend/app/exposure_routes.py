"""Tenant-authenticated, authorization-checked exposure intelligence APIs."""
from __future__ import annotations

import os
from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, ConfigDict

from backend.app.auth.request_identity import get_request_identity
from backend.app.auth.authorization import AuthorizationDenied
from backend.app.auth.authorization_store import verify_registered_authorization
from backend.app.persistence import postgres_store
from backend.app.security.rbac import Permission, authorize, AuthorizationError
from exposure_intelligence.internet import analyze_internet_exposure
from exposure_intelligence.historical import build_exposure_timeline

router = APIRouter(prefix="/api/v1/exposure", tags=["Exposure Intelligence"])


def _permission(permission: Permission):
    def check(identity: dict[str, str] = Depends(get_request_identity)) -> dict[str, str]:
        try:
            authorize(identity["role"], permission)
        except (AuthorizationError, KeyError):
            raise HTTPException(status_code=403, detail="Insufficient role permissions")
        return identity
    return check


class EvidenceBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    authorization_reference: str = Field(min_length=3, max_length=200)
    provider: str = Field(pattern="^(aws|azure|gcp)$")
    scope: list[str] = Field(min_length=1, max_length=100)
    records: list[dict[str, Any]] = Field(min_length=1, max_length=10000)


def _authorize_batch(payload: EvidenceBatch, identity: dict[str, str]) -> None:
    if not payload.authorization_reference.strip() or payload.authorization_reference != payload.authorization_reference.strip():
        raise HTTPException(status_code=422, detail="A valid authorization reference is required.")
    if len(payload.scope) != len(set(payload.scope)) or any(
        not isinstance(value, str) or not value or value != value.strip()
        or any(char in value for char in "*?[]")
        for value in payload.scope
    ):
        raise HTTPException(status_code=422, detail="Scope must contain unique exact identifiers.")
    if not os.getenv("ZENTRAX_DATABASE_URL", "").strip():
        raise HTTPException(status_code=503, detail="Exposure evidence requires PostgreSQL-backed authorization and persistence.")
    try:
        verify_registered_authorization(
            tenant_id=identity["tenant_id"],
            reference=payload.authorization_reference,
            provider=payload.provider,
            requested_scope=payload.scope,
        )
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=403, detail="The registered authorization does not cover this provider and scope.") from exc
    except (psycopg.Error, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Authorization registry is unavailable.") from exc


@router.post("/internet/analyze")
def analyze_internet(payload: EvidenceBatch, identity: dict[str, str] = Depends(_permission(Permission.SCAN_CREATE))) -> dict:
    _authorize_batch(payload, identity)
    result = analyze_internet_exposure(payload.records)
    observations = [
        {
            **asset,
            "exposure_state": "exposed" if asset.get("public_ip") else "not_exposed",
            "evidence": {
                "service": asset.get("service"),
                "public_ip": asset.get("public_ip"),
                "collection_mode": "passive_evidence_analysis",
            },
        }
        for asset in result["assets"]
    ]
    try:
        result["observations_persisted"] = postgres_store.append_exposure_observations(
            identity["tenant_id"], payload.authorization_reference, payload.provider, observations
        )
    except (psycopg.Error, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Exposure evidence could not be durably stored.") from exc
    result["tenant_id"] = identity["tenant_id"]
    result["authorization_reference"] = payload.authorization_reference
    result["persistence"] = "postgresql_tenant_scoped"
    return result


@router.post("/historical/analyze")
def analyze_historical(payload: EvidenceBatch, identity: dict[str, str] = Depends(_permission(Permission.SCAN_CREATE))) -> dict:
    _authorize_batch(payload, identity)
    normalized = []
    for row in payload.records:
        if not isinstance(row, dict):
            continue
        normalized.append({
            **row,
            "exposure_state": str(row.get("exposure_state") or "unknown").lower(),
        })
    try:
        inserted = postgres_store.append_exposure_observations(
            identity["tenant_id"], payload.authorization_reference, payload.provider, normalized
        )
        asset_ids = sorted({
            str(row.get("asset_id")).strip()
            for row in normalized
            if isinstance(row.get("asset_id"), str) and row.get("asset_id").strip()
        })
        history = postgres_store.list_exposure_observations(
            identity["tenant_id"], payload.authorization_reference, asset_ids or None
        )
    except (psycopg.Error, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Historical exposure evidence is unavailable.") from exc
    result = build_exposure_timeline(history)
    result["new_observations_persisted"] = inserted
    result["tenant_id"] = identity["tenant_id"]
    result["authorization_reference"] = payload.authorization_reference
    result["persistence"] = "postgresql_tenant_scoped"
    return result
