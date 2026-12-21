"""Authenticated API for enqueueing tenant-approved cloud discovery jobs."""
from __future__ import annotations

import csv
import html
import io
import json
import os
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from contextvars import ContextVar
from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator

from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from backend.app.cloud_authorization import CloudAuthorizationError, CloudAuthorizationGrant, validate_requested_scope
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
_CURRENT_USER: ContextVar[str | None] = ContextVar("zentrax_cloud_api_user", default=None)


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


class CloudAuthorizationGrantRequest(BaseModel):
    grant_id: str = Field(min_length=1, max_length=200)
    authorization_reference: str = Field(min_length=1, max_length=200)
    provider: str = Field(pattern="^(aws|azure|gcp)$")
    credential_reference: str = Field(min_length=1, max_length=512)
    approved_by: str = Field(min_length=1, max_length=200)
    expires_at: datetime
    account_id: str | None = Field(default=None, min_length=12, max_length=12)
    regions: list[str] = Field(default_factory=list, max_length=20)
    subscription_ids: list[str] = Field(default_factory=list, max_length=100)
    project_ids: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("grant_id", "authorization_reference", "credential_reference", "approved_by")
    @classmethod
    def required_values_not_padded(cls, value: str) -> str:
        if value != value.strip():
            raise ValueError("grant fields must not contain surrounding whitespace")
        return value

    @field_validator("expires_at")
    @classmethod
    def expiry_must_be_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("expires_at must include a timezone")
        return value

    @field_validator("regions", "subscription_ids", "project_ids")
    @classmethod
    def unique_grant_scope(cls, values: list[str]) -> list[str]:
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
        _CURRENT_USER.set(None)
    else:
        from backend.app.auth.oidc_sessions import resolve_session
        identity = resolve_session(request)
        if not identity:
            raise HTTPException(status_code=401, detail="A valid tenant API key or OIDC session is required")
        tenant_id = identity["tenant_id"]
        _CURRENT_ROLE.set(identity["role"])
        _CURRENT_USER.set(identity["user_id"])
    try:
        return str(UUID(tenant_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=403, detail="This cloud-discovery route requires a UUID-backed PostgreSQL tenant.") from exc




def _append_cloud_audit_event(
    tenant_id: str, action: str, resource_id: str,
    authorization_reference: str | None = None,
    event_data: dict[str, Any] | None = None,
) -> None:
    from backend.app.postgres_audit_chain import append_audit_event
    from backend.app.postgres_runtime import pooled_connection

    with pooled_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            append_audit_event(
                cursor, tenant_id=tenant_id, actor_user_id=_CURRENT_USER.get(),
                action=action, resource_type="cloud_scan_report",
                resource_id=resource_id,
                authorization_reference=authorization_reference,
                event_data=event_data or {},
            )


def _require_session_origin(request: Request, x_api_key: str | None) -> None:
    # API keys are supplied explicitly in headers and are not ambient browser credentials.
    # Cookie-authenticated mutations must pass the OIDC configured-origin check.
    if x_api_key:
        return
    from backend.app.auth.oidc_sessions import _config, _require_same_origin
    _require_same_origin(request, _config())


def _grant_summary(grant: CloudAuthorizationGrant) -> dict[str, Any]:
    return {
        "grant_id": grant.grant_id,
        "authorization_reference": grant.authorization_reference,
        "provider": grant.provider,
        "approved_by": grant.approved_by,
        "approved_at": grant.approved_at.isoformat(),
        "expires_at": grant.expires_at.isoformat(),
        "scope": {
            "account_id": grant.account_id,
            "regions": list(grant.regions),
            "subscription_ids": list(grant.subscription_ids),
            "project_ids": list(grant.project_ids),
        },
        "allowed_actions": list(grant.allowed_actions),
    }


@router.post("/api/v1/cloud-discovery/grants", status_code=201)
def create_cloud_authorization_grant(
    payload: CloudAuthorizationGrantRequest,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SECURITY_CONFIGURE)
    _require_session_origin(request, x_api_key)
    grant = CloudAuthorizationGrant(
        grant_id=payload.grant_id,
        tenant_id=tenant_id,
        authorization_reference=payload.authorization_reference,
        provider=payload.provider,
        credential_reference=payload.credential_reference,
        approved_by=payload.approved_by,
        approved_at=datetime.now(timezone.utc),
        expires_at=payload.expires_at,
        account_id=payload.account_id,
        regions=tuple(payload.regions),
        subscription_ids=tuple(payload.subscription_ids),
        project_ids=tuple(payload.project_ids),
        allowed_actions=("inventory.read",),
    )
    try:
        grant.validate()
        PostgresCloudAuthorizationRepository().save(
            grant, actor_user_id=_CURRENT_USER.get()
        )
    except CloudAuthorizationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except PostgresAuthorizationStoreError as exc:
        raise HTTPException(status_code=503, detail="Cloud authorization storage is unavailable") from exc
    except Exception as exc:
        # Duplicate grant IDs and database constraint violations fail closed.
        if type(exc).__name__ in {"UniqueViolation", "IntegrityError"}:
            raise HTTPException(status_code=409, detail="Grant ID already exists") from exc
        raise
    return _grant_summary(grant)


@router.get("/api/v1/cloud-discovery/grants")
def list_cloud_authorization_grants(
    request: Request,
    limit: int = 100,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SECURITY_CONFIGURE)
    try:
        grants = PostgresCloudAuthorizationRepository().list(
            tenant_id=tenant_id, limit=limit
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Grant limit must be between 1 and 200") from exc
    except PostgresAuthorizationStoreError as exc:
        raise HTTPException(status_code=503, detail="Cloud authorization storage is unavailable") from exc
    return {"grants": [_grant_summary(grant) for grant in grants], "count": len(grants)}


@router.delete("/api/v1/cloud-discovery/grants/{grant_id}")
def revoke_cloud_authorization_grant(
    grant_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SECURITY_CONFIGURE)
    _require_session_origin(request, x_api_key)
    try:
        revoked = PostgresCloudAuthorizationRepository().revoke(
            tenant_id=tenant_id, grant_id=grant_id,
            actor_user_id=_CURRENT_USER.get(),
        )
    except (PostgresAuthorizationStoreError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Cloud authorization storage is unavailable") from exc
    if not revoked:
        raise HTTPException(status_code=404, detail="Active cloud authorization grant not found")
    return {"grant_id": grant_id, "status": "revoked"}


@router.post("/api/v1/cloud-discovery", status_code=202)
def create_cloud_discovery(
    payload: CloudDiscoveryRequest,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SCAN_CREATE)
    _require_session_origin(request, x_api_key)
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
    _require_permission(tenant_id, Permission.SCAN_CREATE)
    _require_session_origin(request, x_api_key)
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
    request: Request,
    limit: int = 100,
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
    request: Request,
    limit: int = 50,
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


@router.get("/api/v1/cloud-discovery/scans")
def list_cloud_discovery_scans(
    request: Request,
    limit: int = 50,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SCAN_READ)
    try:
        scans = PostgresCloudScanRepository().list_scans(
            tenant_id=tenant_id, limit=limit
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Scan limit must be between 1 and 100") from exc
    except PostgresScanStoreError as exc:
        raise HTTPException(status_code=503, detail="Persisted cloud scan history is unavailable") from exc
    return {"scans": scans, "count": len(scans)}


def _load_completed_cloud_report(tenant_id: str, scan_id: str) -> dict[str, Any]:
    try:
        report = PostgresCloudScanRepository().get_scan(
            tenant_id=tenant_id, scan_id=scan_id
        )
    except (PostgresScanStoreError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Persisted cloud scan results are unavailable") from exc
    if report is None:
        raise HTTPException(status_code=404, detail="Cloud scan not found")
    if report.get("status") in {"queued", "running"}:
        raise HTTPException(status_code=409, detail="Cloud scan has not reached a reportable state")
    return report


@router.get("/api/v1/cloud-discovery/scans/{scan_id}/analysis/dependencies")
def get_persisted_dependency_analysis(
    scan_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SCAN_READ)
    report = _load_completed_cloud_report(tenant_id, scan_id)
    return report.get("dependency_analysis") or {
        "nodes": [], "edges": [], "unresolved_references": [],
        "blast_radius": {}, "limitations": report.get("limitations", []),
    }


@router.get("/api/v1/cloud-discovery/scans/{scan_id}/analysis/backup")
def get_persisted_backup_analysis(
    scan_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SCAN_READ)
    report = _load_completed_cloud_report(tenant_id, scan_id)
    return report.get("backup_analysis") or {
        "backup_asset_count": 0, "findings": [],
        "restore_test_evidence": "not_provided",
        "rpo_rto_assessment": "not_assessed_without_customer_targets_and_timestamps",
        "limitations": report.get("limitations", []),
    }


@router.get("/api/v1/cloud-discovery/scans/{scan_id}/analysis/risks")
def get_persisted_risk_analysis(
    scan_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.SCAN_READ)
    report = _load_completed_cloud_report(tenant_id, scan_id)
    return report.get("risk_analysis") or {
        "finding_count": len(report.get("findings", [])),
        "severity_counts": {}, "findings": report.get("findings", []),
        "method": "persisted_deterministic_rules",
        "limitations": report.get("limitations", []),
    }


@router.get("/api/v1/cloud-discovery/scans/{scan_id}/report")
def get_persisted_cloud_report(
    scan_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.REPORT_READ)
    scan = _load_completed_cloud_report(tenant_id, scan_id)
    _append_cloud_audit_event(
        tenant_id, "cloud_discovery.report_viewed", scan_id,
        scan.get("authorization_reference"),
        {"format": "json"},
    )
    return {
        "product": "ZentraX Discovery",
        "report_version": "1.0",
        "scan": {
            key: scan.get(key)
            for key in ("scan_id", "status", "authorization_reference", "scope",
                        "created_at", "started_at", "completed_at")
        },
        "summary": scan.get("summary", {}),
        "assets": scan.get("assets", []),
        "dependencies": scan.get("dependencies", []),
        "findings": scan.get("findings", []),
        "dependency_analysis": scan.get("dependency_analysis", {}),
        "backup_analysis": scan.get("backup_analysis", {}),
        "risk_analysis": scan.get("risk_analysis", {}),
        "collection_errors": scan.get("collection_errors", []),
        "limitations": scan.get("limitations", []),
    }


def _csv_safe_cell(value: Any) -> str:
    """Neutralize spreadsheet formulas in untrusted provider-controlled CSV cells."""
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@router.get("/api/v1/cloud-discovery/scans/{scan_id}/report.csv")
def export_persisted_cloud_report_csv(
    scan_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> Response:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.REPORT_READ)
    report = get_persisted_cloud_report(scan_id, request, x_api_key)
    _append_cloud_audit_event(
        tenant_id, "cloud_discovery.report_exported", scan_id,
        report["scan"].get("authorization_reference"), {"format": "csv"},
    )
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["record_type", "id", "name_or_code", "type_or_severity",
                     "provider", "region", "evidence"])
    for asset in report["assets"]:
        writer.writerow([_csv_safe_cell(value) for value in [
            "asset", asset["id"], asset.get("name") or "",
            asset.get("asset_type") or "", asset.get("provider") or "",
            asset.get("region") or "",
            json.dumps(asset.get("evidence") or {}, sort_keys=True, default=str),
        ]])
    for dependency in report["dependencies"]:
        writer.writerow([_csv_safe_cell(value) for value in [
            "dependency", dependency.get("source_asset_id") or "",
            dependency.get("target_asset_id") or "", dependency.get("relation") or "",
            "", "", json.dumps(dependency.get("evidence") or {}, sort_keys=True, default=str),
        ]])
    for finding in report["findings"]:
        writer.writerow([_csv_safe_cell(value) for value in [
            "finding", finding["id"], finding.get("code") or "",
            finding.get("severity") or "", "", "",
            json.dumps(finding.get("evidence") or {}, sort_keys=True, default=str),
        ]])
    for analysis_name in ("dependency_analysis", "backup_analysis", "risk_analysis"):
        writer.writerow([_csv_safe_cell(value) for value in [
            "analysis", analysis_name, "", "", "", "",
            json.dumps(report.get(analysis_name) or {}, sort_keys=True, default=str),
        ]])
    for error in report["collection_errors"]:
        writer.writerow([_csv_safe_cell(value) for value in ["collection_error", "", error, "", "", "", ""]])
    return Response(
        content=output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="zentrax-discovery-{scan_id}.csv"'},
    )


@router.get("/api/v1/cloud-discovery/scans/{scan_id}/report.pdf")
def export_persisted_cloud_report_pdf(
    scan_id: str,
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> Response:
    tenant_id = _tenant_from_key(x_api_key, request)
    _require_permission(tenant_id, Permission.REPORT_READ)
    report = get_persisted_cloud_report(scan_id, request, x_api_key)
    _append_cloud_audit_event(
        tenant_id, "cloud_discovery.report_exported", scan_id,
        report["scan"].get("authorization_reference"), {"format": "pdf"},
    )

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    def safe(value: Any, limit: int = 500) -> str:
        return html.escape(str(value)[:limit], quote=False)

    output = io.BytesIO()
    styles = getSampleStyleSheet()
    scan = report["scan"]
    summary = report["summary"]
    story = [
        Paragraph("ZentraX Discovery Cloud Assessment", styles["Title"]),
        Spacer(1, 10),
        Paragraph(f"Scan: {safe(scan_id, 128)} · Status: {safe(scan.get('status'), 32)}",
                  styles["Heading2"]),
        Paragraph(
            f"Assets: {summary.get('asset_count', 0)} | "
            f"Dependencies: {summary.get('dependency_count', 0)} | "
            f"Findings: {summary.get('finding_count', 0)}",
            styles["BodyText"],
        ),
        Spacer(1, 10),
    ]

    def add_table(title: str, headers: list[str], values: list[list[Any]],
                  widths: list[int]) -> None:
        story.append(Paragraph(safe(title, 100), styles["Heading2"]))
        data = [[Paragraph(safe(cell, 160), styles["BodyText"]) for cell in headers]]
        for value_row in values:
            data.append([
                Paragraph(safe(cell, 500), styles["BodyText"])
                for cell in value_row
            ])
        table = Table(data, repeatRows=1, colWidths=widths)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#26364a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
        ]))
        story.extend([table, Spacer(1, 10)])

    inventory_rows = [[
        asset.get("name") or asset.get("resource_id") or "",
        asset.get("asset_type") or "",
        asset.get("provider") or "",
        asset.get("region") or "",
    ] for asset in report["assets"][:500]]
    add_table("Infrastructure inventory (first 500 assets)",
              ["Asset", "Type", "Provider", "Region"], inventory_rows,
              [170, 110, 75, 105])

    dependency_rows = [[
        edge.get("source_asset_id") or "",
        edge.get("target_asset_id") or "",
        edge.get("relation") or "",
        json.dumps(edge.get("evidence") or {}, sort_keys=True, default=str),
    ] for edge in report["dependencies"][:500]]
    add_table("Dependency mapping (first 500 edges)",
              ["Source", "Target", "Relationship", "Evidence"], dependency_rows,
              [100, 100, 80, 180])

    backup = report.get("backup_analysis") or {}
    story.append(Paragraph("Backup & disaster-recovery assessment", styles["Heading2"]))
    story.append(Paragraph(
        f"Backup assets: {backup.get('backup_asset_count', 0)} | "
        f"Restore-test evidence: {safe(backup.get('restore_test_evidence', 'not_provided'), 80)} | "
        f"RPO/RTO: {safe(backup.get('rpo_rto_assessment', 'not_assessed'), 180)}",
        styles["BodyText"],
    ))
    story.append(Spacer(1, 8))

    risk = report.get("risk_analysis") or {}
    story.append(Paragraph("Infrastructure risk assessment", styles["Heading2"]))
    story.append(Paragraph(
        f"Findings: {risk.get('finding_count', len(report['findings']))} | "
        f"Severity counts: {safe(json.dumps(risk.get('severity_counts') or {}, sort_keys=True), 220)}",
        styles["BodyText"],
    ))
    story.append(Spacer(1, 8))

    finding_rows = [[
        finding.get("severity", "info"),
        finding.get("message") or finding.get("code") or "Finding",
        json.dumps(finding.get("evidence") or {}, sort_keys=True, default=str),
    ] for finding in report["findings"][:500]]
    add_table("Evidence-backed findings (first 500)",
              ["Severity", "Finding", "Evidence"], finding_rows,
              [55, 175, 225])

    dependency_analysis = report.get("dependency_analysis") or {}
    unresolved = dependency_analysis.get("unresolved_references") or []
    story.append(Paragraph(
        f"Unresolved dependency references: {len(unresolved)}",
        styles["BodyText"],
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph("Collection errors", styles["Heading2"]))
    for error in report["collection_errors"][:100]:
        story.append(Paragraph(safe(error, 500), styles["BodyText"]))
    story.append(Paragraph("Limitations", styles["Heading2"]))
    for limitation in report["limitations"][:100]:
        story.append(Paragraph(safe(limitation, 500), styles["BodyText"]))
    story.append(Paragraph(
        "This report is read-only collected evidence, not a security certification "
        "or proof of successful recovery.", styles["Italic"]
    ))
    SimpleDocTemplate(output, pagesize=letter, title="ZentraX Discovery Cloud Assessment").build(story)
    return Response(
        content=output.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="zentrax-discovery-{scan_id}.pdf"'},
    )
