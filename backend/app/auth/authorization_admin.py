"""Trusted administrative workflow for registering and revoking customer approvals.

The endpoint requires BOTH a tenant API key and a separate high-entropy
onboarding admin token. The operator must verify the underlying signed
authorization out-of-band before recording it; this API stores provenance,
not the document itself.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator

from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from backend.app.persistence.postgres import (
    PostgresConfigurationError, normalize_tenant_id, tenant_connection,
)

router = APIRouter(prefix="/api/v1/admin/authorizations", tags=["authorization-admin"])
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _admin_tenant(x_api_key: str | None, x_authorization_admin_token: str | None) -> str:
    try:
        tenant_id = normalize_tenant_id(resolve_tenant(x_api_key))
    except (TenantAuthenticationError, PostgresConfigurationError):
        raise HTTPException(status_code=401, detail="A valid tenant API key is required.")
    expected = os.getenv("ZENTRAX_AUTHORIZATION_ADMIN_TOKEN", "")
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Authorization onboarding is not configured securely.")
    if not x_authorization_admin_token or not hmac.compare_digest(
        expected.encode("utf-8"), x_authorization_admin_token.encode("utf-8")
    ):
        raise HTTPException(status_code=403, detail="Authorization administrator access denied.")
    return tenant_id


class AuthorizationRegistration(BaseModel):
    reference: str = Field(min_length=3, max_length=200)
    provider: str = Field(pattern="^(aws|azure|gcp)$")
    scope: list[str] = Field(min_length=1, max_length=200)
    approved_by: str = Field(min_length=2, max_length=200)
    valid_from: datetime
    valid_until: datetime
    approval_channel: str = Field(min_length=3, max_length=100)
    source_record_id: str = Field(min_length=3, max_length=200)
    document_sha256: str
    notes: str | None = Field(default=None, max_length=1000)

    @field_validator("reference", "approved_by", "approval_channel", "source_record_id")
    @classmethod
    def exact_nonblank_text(cls, value: str) -> str:
        if value != value.strip() or not value.strip():
            raise ValueError("Value must be non-blank and have no surrounding whitespace")
        return value

    @field_validator("scope")
    @classmethod
    def exact_scope(cls, values: list[str]) -> list[str]:
        if not values or len(values) != len(set(values)):
            raise ValueError("Scope must be non-empty and unique")
        for item in values:
            if not item or item != item.strip() or any(c in item for c in "*?[]"):
                raise ValueError("Scope must contain exact identifiers; wildcards are not allowed")
        return values

    @field_validator("document_sha256")
    @classmethod
    def valid_digest(cls, value: str) -> str:
        normalized = value.lower()
        if not _SHA256.fullmatch(normalized):
            raise ValueError("document_sha256 must be a 64-character SHA-256 hex digest")
        return normalized

    @model_validator(mode="after")
    def valid_window(self):
        if self.valid_from.tzinfo is None or self.valid_until.tzinfo is None:
            raise ValueError("Authorization timestamps must include a timezone")
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be later than valid_from")
        return self


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


@router.post("", status_code=201)
def register_authorization(
    payload: AuthorizationRegistration,
    x_api_key: str | None = Header(default=None),
    x_authorization_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _admin_tenant(x_api_key, x_authorization_admin_token)
    evidence = {
        "approval_channel": payload.approval_channel,
        "source_record_id": payload.source_record_id,
        "document_sha256": payload.document_sha256,
        "notes": payload.notes,
        "verification_statement": "Recorded by an authorized onboarding operator after out-of-band source approval verification.",
    }
    try:
        with tenant_connection(tenant_id) as conn:
            conn.execute(
                """INSERT INTO authorization_records
                   (tenant_id, reference, provider, scope, status, approved_by,
                    valid_from, valid_until, approval_evidence, recorded_by)
                   VALUES (%s, %s, %s, %s::jsonb, 'approved', %s, %s, %s, %s::jsonb, %s)""",
                (tenant_id, payload.reference, payload.provider,
                 json.dumps(payload.scope), payload.approved_by,
                 _iso(payload.valid_from), _iso(payload.valid_until),
                 json.dumps(evidence), "authorization-admin-token"),
            )
            from backend.app.persistence.postgres_store import _insert_audit
            _insert_audit(
                conn, tenant_id, "authorization.registered", "authorization",
                payload.reference, payload.reference,
                {"provider": payload.provider, "scope": payload.scope,
                 "approved_by": payload.approved_by,
                 "document_sha256": payload.document_sha256,
                 "approval_channel": payload.approval_channel},
            )
    except Exception as exc:
        # Do not leak SQL, connection strings, or database details to callers.
        from psycopg import errors
        if isinstance(exc, errors.UniqueViolation):
            raise HTTPException(status_code=409, detail="Authorization reference already exists for this tenant.")
        if isinstance(exc, (errors.ForeignKeyViolation, errors.CheckViolation, errors.InvalidTextRepresentation)):
            raise HTTPException(status_code=422, detail="Authorization record failed database validation.")
        if isinstance(exc, errors.Error):
            raise HTTPException(status_code=503, detail="Authorization registry is temporarily unavailable.")
        raise
    return {
        "reference": payload.reference, "provider": payload.provider,
        "scope": payload.scope, "status": "approved",
        "approved_by": payload.approved_by,
        "valid_from": _iso(payload.valid_from), "valid_until": _iso(payload.valid_until),
        "approval_evidence": evidence,
    }


@router.get("")
def list_authorizations(
    x_api_key: str | None = Header(default=None),
    x_authorization_admin_token: str | None = Header(default=None),
) -> list[dict[str, Any]]:
    tenant_id = _admin_tenant(x_api_key, x_authorization_admin_token)
    with tenant_connection(tenant_id) as conn:
        rows = conn.execute(
            """SELECT reference, provider, scope, status, approved_by, valid_from,
                      valid_until, revoked_at, approval_evidence
               FROM authorization_records ORDER BY created_at DESC"""
        ).fetchall()
    return [{
        "reference": row["reference"], "provider": row["provider"],
        "scope": row["scope"], "status": row["status"],
        "approved_by": row["approved_by"], "valid_from": _iso(row["valid_from"]),
        "valid_until": _iso(row["valid_until"]),
        "revoked_at": _iso(row["revoked_at"]) if row["revoked_at"] else None,
        "approval_evidence": row["approval_evidence"],
    } for row in rows]


@router.post("/{reference}/revoke")
def revoke_authorization(
    reference: str,
    x_api_key: str | None = Header(default=None),
    x_authorization_admin_token: str | None = Header(default=None),
) -> dict[str, str]:
    tenant_id = _admin_tenant(x_api_key, x_authorization_admin_token)
    with tenant_connection(tenant_id) as conn:
        row = conn.execute(
            """UPDATE authorization_records
               SET status='revoked', revoked_at=now()
               WHERE tenant_id=%s AND reference=%s AND status='approved'
               RETURNING reference""",
            (tenant_id, reference),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Active authorization not found.")
        from backend.app.persistence.postgres_store import _insert_audit
        _insert_audit(
            conn, tenant_id, "authorization.revoked", "authorization",
            reference, reference, {"reason": "revoked_by_authorized_onboarding_operator"},
        )
    return {"reference": reference, "status": "revoked"}
