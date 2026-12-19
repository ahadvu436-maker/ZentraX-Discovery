"""Tenant-authenticated API routes for passive and historical exposure analysis."""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, ConfigDict

from backend.app.auth.request_identity import get_request_identity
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
    records: list[dict[str, Any]] = Field(min_length=1, max_length=10000)


@router.post("/internet/analyze")
def analyze_internet(payload: EvidenceBatch, identity: dict[str, str] = Depends(_permission(Permission.SCAN_CREATE))) -> dict:
    if not payload.authorization_reference.strip() or payload.authorization_reference != payload.authorization_reference.strip():
        raise HTTPException(status_code=422, detail="A valid authorization reference is required.")
    result = analyze_internet_exposure(payload.records)
    result["tenant_id"] = identity["tenant_id"]
    result["authorization_reference"] = payload.authorization_reference
    return result


@router.post("/historical/analyze")
def analyze_historical(payload: EvidenceBatch, identity: dict[str, str] = Depends(_permission(Permission.SCAN_CREATE))) -> dict:
    if not payload.authorization_reference.strip() or payload.authorization_reference != payload.authorization_reference.strip():
        raise HTTPException(status_code=422, detail="A valid authorization reference is required.")
    result = build_exposure_timeline(payload.records)
    result["tenant_id"] = identity["tenant_id"]
    result["authorization_reference"] = payload.authorization_reference
    return result
