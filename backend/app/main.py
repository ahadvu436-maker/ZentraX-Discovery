"""ZentraX Discovery: authorization-first, read-only MVP API."""
from __future__ import annotations

import json
import csv
import io
import os
import hashlib
import sqlite3
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, field_validator

from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from backend.app.security.rbac import Permission, authorize, AuthorizationError
from backend.app.security.rate_limit import FixedWindowRateLimiter
from backend.app.security.distributed_rate_limit import (
    RateLimitBackendUnavailable,
    RedisFixedWindowRateLimiter,
)
import redis
from backend.app.persistence import postgres_store
from backend.app.persistence.postgres import (
    PostgresConfigurationError,
    assert_runtime_role_is_not_superuser,
    get_database_url,
    normalize_tenant_id,
)
import psycopg
from psycopg.rows import dict_row
from dependency_engine.mapper import build_dependency_map
from backup_discovery.analyzer import analyze_backup_assets
from risk_analysis.engine import analyze_risks

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("ZENTRAX_DATABASE_PATH", "./zentrax_discovery.db"))


def use_postgres() -> bool:
    """PostgreSQL is selected explicitly by configuration; never fall back silently."""
    return bool(os.getenv("ZENTRAX_DATABASE_URL", "").strip())


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize the selected persistence backend and fail closed on bad DB roles."""
    if use_postgres():
        try:
            with psycopg.connect(get_database_url(), row_factory=dict_row) as db:
                assert_runtime_role_is_not_superuser(db)
        except (PostgresConfigurationError, psycopg.Error) as exc:
            raise RuntimeError("PostgreSQL runtime configuration is invalid") from exc
    else:
        init_db()

    redis_url = os.getenv("ZENTRAX_REDIS_URL", "").strip()
    if os.getenv("ZENTRAX_ENV", "development").lower() == "production" and not redis_url:
        raise RuntimeError("Production requires ZENTRAX_REDIS_URL; in-process rate limiting is not supported.")
    if redis_url:
        try:
            rate_limiter._redis.ping()
        except Exception as exc:
            raise RuntimeError("Configured Redis rate-limit backend is unavailable") from exc
    yield


def build_rate_limiter():
    """Use Redis whenever configured; retain the process-local limiter for local demos only."""
    limit = int(os.getenv("ZENTRAX_RATE_LIMIT", "120"))
    window = int(os.getenv("ZENTRAX_RATE_LIMIT_WINDOW_SECONDS", "60"))
    redis_url = os.getenv("ZENTRAX_REDIS_URL", "").strip()
    if redis_url:
        client = redis.Redis.from_url(
            redis_url,
            socket_connect_timeout=2,
            socket_timeout=2,
            health_check_interval=30,
            decode_responses=False,
        )
        return RedisFixedWindowRateLimiter(
            redis_client=client, limit=limit, window_seconds=window
        )
    if os.getenv("ZENTRAX_ENV", "development").lower() == "production":
        raise RuntimeError("Production requires ZENTRAX_REDIS_URL.")
    return FixedWindowRateLimiter(limit=limit, window_seconds=window)


rate_limiter = build_rate_limiter()

from backend.app.auth.authorization_admin import router as authorization_admin_router
from backend.app.auth.browser_oidc import router as browser_oidc_router

app = FastAPI(
    title="ZentraX Discovery API",
    version="0.1.0",
    description="Read-only infrastructure inventory and resilience gap assessment. Demo data only; customer connectors require explicit authorization.",
    lifespan=lifespan,
)
app.include_router(authorization_admin_router)
app.include_router(browser_oidc_router)

@app.middleware("http")
async def enforce_rate_limit(request: Request, call_next):
    """Apply a shared Redis limit in configured deployments; fail closed on Redis outages."""
    if request.url.path.startswith("/api/"):
        api_key = request.headers.get("x-api-key", "")
        if api_key:
            client_key = "key:" + hashlib.sha256(api_key.encode("utf-8")).hexdigest()
        else:
            client_key = "ip:" + (request.client.host if request.client else "unknown")
        try:
            allowed = rate_limiter.allow(client_key)
        except RateLimitBackendUnavailable:
            return JSONResponse(
                status_code=503,
                content={"detail": "Rate-limit service unavailable"},
                headers={"Retry-After": "5"},
            )
        if not allowed:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
    return await call_next(request)


def require_permission(permission: Permission):
    def dependency(tenant_id: str = Depends(tenant)) -> None:
        raw_roles = os.getenv("ZENTRAX_TENANT_ROLES", "{}")
        try:
            role_map = json.loads(raw_roles)
        except json.JSONDecodeError:
            raise HTTPException(status_code=503, detail="Role configuration is invalid")
        if not isinstance(role_map, dict):
            raise HTTPException(status_code=503, detail="Role configuration is invalid")
        role = role_map.get(tenant_id, "viewer")
        try:
            authorize(role, permission)
        except AuthorizationError:
            raise HTTPException(status_code=403, detail="Insufficient role permissions")
    return dependency


def now() -> str:
    return datetime.now(timezone.utc).isoformat()

@contextmanager
def connect():
    """Yield a SQLite connection and always close it after the transaction."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()

def init_db() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, status TEXT NOT NULL,
            scope_json TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assets (
            id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
            name TEXT NOT NULL, asset_type TEXT NOT NULL, provider TEXT NOT NULL,
            region TEXT, criticality TEXT NOT NULL, metadata_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS dependencies (
            id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
            source_asset_id TEXT NOT NULL, target_asset_id TEXT NOT NULL, relationship TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
            severity TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
            evidence_json TEXT NOT NULL, recommendation TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, action TEXT NOT NULL,
            resource_id TEXT, created_at TEXT NOT NULL, details_json TEXT NOT NULL
        );
        """)

def tenant(x_api_key: str | None = Header(default=None)) -> str:
    try:
        tenant_id = resolve_tenant(x_api_key)
        if use_postgres():
            return normalize_tenant_id(tenant_id)
        return tenant_id
    except (TenantAuthenticationError, PostgresConfigurationError):
        raise HTTPException(status_code=401, detail="A valid tenant API key is required.")

def require_scan_access(scan_id: str, tenant_id: str) -> None:
    """Fail closed when a scan is absent or belongs to another tenant."""
    if use_postgres():
        if postgres_store.get_scan(tenant_id, scan_id) is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return
    with connect() as db:
        row = db.execute(
            "SELECT 1 FROM scans WHERE id=? AND tenant_id=?",
            (scan_id, tenant_id),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")


def audit(db: sqlite3.Connection, tenant_id: str, action: str, resource_id: str | None = None, details: dict[str, Any] | None = None) -> None:
    """Write audit data in the caller's transaction."""
    db.execute(
        "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), tenant_id, action, resource_id, now(), json.dumps(details or {})),
    )

class ScanRequest(BaseModel):
    authorization_reference: str = Field(
        min_length=3,
        max_length=200,
        description="Customer authorization/ticket reference",
    )
    scope: list[str] = Field(
        min_length=1,
        max_length=30,
        description="Explicit resource/account identifiers in scope",
    )
    provider: str = Field(default="demo", pattern="^demo$")

    @field_validator("authorization_reference")
    @classmethod
    def validate_authorization_reference(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError("authorization_reference must not be blank or padded")
        return value

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, value: list[str]) -> list[str]:
        if any(not item.strip() or item != item.strip() for item in value):
            raise ValueError("scope entries must not be blank or padded")
        if len(set(value)) != len(value):
            raise ValueError("scope entries must be unique")
        return value

def demo_inventory(scan_id: str, tenant_id: str) -> tuple[list[dict], list[dict], list[dict]]:
    assets = [
        {"id": str(uuid.uuid4()), "name": "web-prod-01", "asset_type": "compute", "provider": "demo", "region": "us-east-1", "criticality": "high", "metadata": {"environment": "production"}},
        {"id": str(uuid.uuid4()), "name": "api-prod-01", "asset_type": "compute", "provider": "demo", "region": "us-east-1", "criticality": "high", "metadata": {"environment": "production"}},
        {"id": str(uuid.uuid4()), "name": "orders-db", "asset_type": "database", "provider": "demo", "region": "us-east-1", "criticality": "critical", "metadata": {"engine": "postgresql"}},
        {"id": str(uuid.uuid4()), "name": "nightly-backup-policy", "asset_type": "backup_policy", "provider": "demo", "region": "us-east-1", "criticality": "high", "metadata": {"schedule": "unknown", "last_restore_test": "not_provided"}},
    ]
    edges = [
        {"id": str(uuid.uuid4()), "source_asset_id": assets[0]["id"], "target_asset_id": assets[1]["id"], "relationship": "routes_to"},
        {"id": str(uuid.uuid4()), "source_asset_id": assets[1]["id"], "target_asset_id": assets[2]["id"], "relationship": "depends_on"},
        {"id": str(uuid.uuid4()), "source_asset_id": assets[2]["id"], "target_asset_id": assets[3]["id"], "relationship": "protected_by"},
    ]
    findings = [
        {"id": str(uuid.uuid4()), "severity": "high", "title": "Restore-test evidence not provided", "description": "The demo inventory contains no evidence of a successful restore test.", "evidence": {"asset_id": assets[3]["id"], "field": "last_restore_test", "observed_value": "not_provided"}, "recommendation": "Verify a recent isolated restore test and retain timestamped evidence."},
        {"id": str(uuid.uuid4()), "severity": "medium", "title": "Backup schedule is unknown", "description": "The discovered backup policy has no schedule evidence.", "evidence": {"asset_id": assets[3]["id"], "field": "schedule", "observed_value": "unknown"}, "recommendation": "Confirm backup frequency, retention, encryption and monitoring."},
    ]
    findings[0]["asset_id"] = assets[3]["id"]
    findings[1]["asset_id"] = assets[3]["id"]
    findings[0]["code"] = "RESTORE_TEST_EVIDENCE_MISSING"
    findings[1]["code"] = "BACKUP_SCHEDULE_UNKNOWN"
    return assets, edges, findings

@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "zentrax-discovery", "version": app.version,
            "mode": "postgresql" if use_postgres() else "read-only-demo"}

@app.post("/api/v1/scans")
def create_scan(payload: ScanRequest, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_CREATE))) -> dict:
    scan_id = str(uuid.uuid4())
    created = now()
    assets, edges, findings = demo_inventory(scan_id, tenant_id)
    if use_postgres():
        try:
            postgres_store.create_demo_scan(
                tenant_id, scan_id, payload.authorization_reference, payload.scope,
                created, assets, edges, findings,
            )
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="PostgreSQL persistence failed") from exc
    else:
        with connect() as db:
            db.execute("INSERT INTO scans VALUES (?, ?, ?, ?, ?)", (scan_id, tenant_id, "completed", json.dumps(payload.scope), created))
            for a in assets:
                db.execute("INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (a["id"], scan_id, tenant_id, a["name"], a["asset_type"], a["provider"], a["region"], a["criticality"], json.dumps(a["metadata"])))
            for e in edges:
                db.execute("INSERT INTO dependencies VALUES (?, ?, ?, ?, ?, ?)", (e["id"], scan_id, tenant_id, e["source_asset_id"], e["target_asset_id"], e["relationship"]))
            for f in findings:
                db.execute("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (f["id"], scan_id, tenant_id, f["severity"], f["title"], f["description"], json.dumps(f["evidence"]), f["recommendation"]))
            audit(db, tenant_id, "scan.created", scan_id, {"authorization_reference": payload.authorization_reference, "scope": payload.scope, "provider": "demo"})
    return {"scan_id": scan_id, "status": "completed", "created_at": created, "provider": "demo", "assets_discovered": len(assets), "dependencies_mapped": len(edges), "findings": len(findings), "notice": "Synthetic demo inventory only; no customer infrastructure was contacted."}

@app.get("/api/v1/scans")
def list_scans(tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> list[dict]:
    if use_postgres():
        return postgres_store.list_scans(tenant_id)
    with connect() as db:
        rows = db.execute("SELECT id, status, scope_json, created_at FROM scans WHERE tenant_id=? ORDER BY created_at DESC", (tenant_id,)).fetchall()
    return [{"scan_id": r["id"], "status": r["status"], "scope": json.loads(r["scope_json"]), "created_at": r["created_at"]} for r in rows]

@app.get("/api/v1/scans/{scan_id}")
def get_scan(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> dict:
    if use_postgres():
        row = postgres_store.get_scan(tenant_id, scan_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return row
    with connect() as db:
        row = db.execute("SELECT * FROM scans WHERE id=? AND tenant_id=?", (scan_id, tenant_id)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"scan_id": row["id"], "status": row["status"], "scope": json.loads(row["scope_json"]), "created_at": row["created_at"]}

@app.get("/api/v1/scans/{scan_id}/assets")
def get_assets(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> list[dict]:
    require_scan_access(scan_id, tenant_id)
    if use_postgres():
        return postgres_store.get_assets(tenant_id, scan_id)
    with connect() as db:
        rows = db.execute("SELECT * FROM assets WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
    return [{"id": r["id"], "name": r["name"], "type": r["asset_type"], "provider": r["provider"], "region": r["region"], "criticality": r["criticality"], "metadata": json.loads(r["metadata_json"])} for r in rows]

@app.get("/api/v1/scans/{scan_id}/dependencies")
def get_dependencies(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> list[dict]:
    require_scan_access(scan_id, tenant_id)
    if use_postgres():
        return postgres_store.get_dependencies(tenant_id, scan_id)
    with connect() as db:
        rows = db.execute("SELECT source_asset_id, target_asset_id, relationship FROM dependencies WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/v1/scans/{scan_id}/findings")
def get_findings(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> list[dict]:
    require_scan_access(scan_id, tenant_id)
    if use_postgres():
        return postgres_store.get_findings(tenant_id, scan_id)
    with connect() as db:
        rows = db.execute("SELECT * FROM findings WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
    return [{"id": r["id"], "severity": r["severity"], "title": r["title"], "description": r["description"], "evidence": json.loads(r["evidence_json"]), "recommendation": r["recommendation"]} for r in rows]

def _scan_analysis_assets(scan_id: str, tenant_id: str) -> tuple[list[dict], list[dict]]:
    require_scan_access(scan_id, tenant_id)
    if use_postgres():
        assets = postgres_store.get_assets(tenant_id, scan_id)
        edge_rows = postgres_store.get_dependencies(tenant_id, scan_id)
        # Translate persisted UUID edges back to provider-native IDs for graph analysis.
        external_by_asset_id = {}
        for asset in assets:
            metadata = asset.get("metadata", {})
            external_id = metadata.get("external_id") if isinstance(metadata, dict) else None
            if external_id:
                external_by_asset_id[asset["id"]] = external_id
                asset["id"] = external_id
        normalized_edges = []
        for edge in edge_rows:
            source = external_by_asset_id.get(edge["source_asset_id"])
            target = external_by_asset_id.get(edge["target_asset_id"])
            if source and target:
                normalized_edges.append({
                    "source_asset_id": source,
                    "target_asset_id": target,
                    "relationship": edge["relationship"],
                })
        return assets, normalized_edges
    with connect() as db:
        asset_rows = db.execute("SELECT * FROM assets WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
        edge_rows = db.execute("SELECT source_asset_id, target_asset_id, relationship FROM dependencies WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
    assets = [{"id": row["id"], "name": row["name"], "type": row["asset_type"], "category": row["asset_type"], "provider": row["provider"], "region": row["region"], "metadata": json.loads(row["metadata_json"])} for row in asset_rows]
    for asset in assets:
        asset["depends_on"] = [edge["target_asset_id"] for edge in edge_rows if edge["source_asset_id"] == asset["id"]]
    return assets, [dict(edge) for edge in edge_rows]


@app.get("/api/v1/scans/{scan_id}/analysis/dependencies")
def get_dependency_analysis(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> dict:
    assets, _ = _scan_analysis_assets(scan_id, tenant_id)
    return build_dependency_map(assets)


@app.get("/api/v1/scans/{scan_id}/analysis/backup")
def get_backup_analysis(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> dict:
    assets, _ = _scan_analysis_assets(scan_id, tenant_id)
    return analyze_backup_assets(assets)


@app.get("/api/v1/scans/{scan_id}/analysis/risks")
def get_risk_analysis(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> dict:
    assets, _ = _scan_analysis_assets(scan_id, tenant_id)
    graph = build_dependency_map(assets)
    backup = analyze_backup_assets(assets)
    return analyze_risks(assets, graph, backup)


@app.get("/api/v1/scans/{scan_id}/dashboard")
def get_scan_dashboard(
    scan_id: str,
    tenant_id: str = Depends(tenant),
    _: None = Depends(require_permission(Permission.SCAN_READ)),
) -> dict:
    """Return tenant-scoped dashboard aggregates for one completed discovery scan."""
    scan = get_scan(scan_id, tenant_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    assets = get_assets(scan_id, tenant_id)
    dependencies = get_dependencies(scan_id, tenant_id)
    findings = get_findings(scan_id, tenant_id)
    severity_counts = {
        severity: sum(1 for finding in findings if finding["severity"] == severity)
        for severity in ("critical", "high", "medium", "low", "info")
    }
    asset_type_counts: dict[str, int] = {}
    provider_counts: dict[str, int] = {}
    for asset in assets:
        asset_type = asset.get("type", "unknown")
        provider = asset.get("provider", "unknown")
        asset_type_counts[asset_type] = asset_type_counts.get(asset_type, 0) + 1
        provider_counts[provider] = provider_counts.get(provider, 0) + 1
    return {
        "scan": scan,
        "summary": {
            "asset_count": len(assets),
            "dependency_count": len(dependencies),
            "finding_count": len(findings),
            "severity_counts": severity_counts,
            "asset_type_counts": asset_type_counts,
            "provider_counts": provider_counts,
        },
        "findings": findings,
        "limitations": [
            "Counts reflect only assets and evidence collected within this scan's approved scope.",
            "Missing findings or dependencies do not prove the environment is secure or dependency-free.",
            "Findings require customer validation; no remediation or restore operation is performed.",
        ],
    }


@app.get("/api/v1/scans/{scan_id}/report")
def get_report(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.REPORT_READ))) -> dict:
    scan = get_scan(scan_id, tenant_id)
    assets = get_assets(scan_id, tenant_id)
    deps = get_dependencies(scan_id, tenant_id)
    findings = get_findings(scan_id, tenant_id)
    return {"product": "ZentraX Discovery", "report_version": "0.1", "generated_at": now(), "scan": scan, "summary": {"asset_count": len(assets), "dependency_count": len(deps), "finding_count": len(findings), "severity_counts": {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}}, "assets": assets, "dependencies": deps, "findings": findings, "limitations": ["Demo provider uses synthetic data.", "Findings require human validation.", "No restore test or remediation is performed."]}

@app.get("/api/v1/scans/{scan_id}/report.csv")
def export_report_csv(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.REPORT_READ))) -> Response:
    report = get_report(scan_id, tenant_id)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["record_type", "id", "name_or_title", "type_or_severity", "provider", "region", "evidence_or_description"])
    for asset in report["assets"]:
        writer.writerow(["asset", asset["id"], asset["name"], asset["type"], asset["provider"], asset["region"] or "", json.dumps(asset["metadata"], sort_keys=True)])
    for finding in report["findings"]:
        writer.writerow(["finding", finding["id"], finding["title"], finding["severity"], "", "", json.dumps(finding["evidence"], sort_keys=True)])
    return Response(content=buffer.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="zentrax-discovery-{scan_id}.csv"'})


@app.get("/api/v1/scans/{scan_id}/report.pdf")
def export_report_pdf(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.REPORT_READ))) -> Response:
    """Render the same tenant-scoped report used by JSON/CSV as a safe PDF."""
    from backend.app.reporting.pdf import build_pdf_report

    report = get_report(scan_id, tenant_id)
    if report.get("scan") is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = report["scan"]
    summary = report["summary"]
    normalized = {
        "scan_id": scan_id,
        "tenant_label": "Tenant-scoped report",
        "generated_at": report["generated_at"],
        "scope_summary": json.dumps(scan.get("scope", []), ensure_ascii=True),
        "collection_status": scan.get("status", "unknown"),
        "summary": (
            f"Assets: {summary['asset_count']}; dependencies: "
            f"{summary['dependency_count']}; findings: {summary['finding_count']}."
        ),
        "findings": report["findings"],
        "limitations": " ".join(report["limitations"]),
    }
    try:
        pdf = build_pdf_report(normalized)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=500, detail="Report rendering failed.") from exc
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="zentrax-discovery-{scan_id}.pdf"'},
    )


@app.get("/api/v1/audit")
def get_audit(tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.AUDIT_READ))) -> list[dict]:
    if use_postgres():
        return postgres_store.get_audit_events(tenant_id)
    with connect() as db:
        rows = db.execute("SELECT action, resource_id, created_at, details_json FROM audit_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100", (tenant_id,)).fetchall()
    return [{"action": r["action"], "resource_id": r["resource_id"], "created_at": r["created_at"], "details": json.loads(r["details_json"])} for r in rows]


class CloudScanRequest(BaseModel):
    """Explicit provider scope; cloud credentials are never accepted over HTTP."""
    authorization_reference: str = Field(min_length=3, max_length=200)
    provider: str = Field(pattern="^(aws|azure|gcp)$")
    account_id: str | None = Field(default=None, min_length=12, max_length=12)
    regions: list[str] = Field(default_factory=list, max_length=20)
    subscription_ids: list[str] = Field(default_factory=list, max_length=100)
    project_ids: list[str] = Field(default_factory=list, max_length=100)


@app.post("/api/v1/cloud-scan-jobs", status_code=202)
def enqueue_authorized_cloud_scan(
    payload: CloudScanRequest,
    tenant_id: str = Depends(tenant),
    _: None = Depends(require_permission(Permission.SCAN_CREATE)),
) -> dict:
    """Queue an explicitly scoped cloud scan for the separate PostgreSQL worker."""
    if not use_postgres():
        raise HTTPException(status_code=503, detail="Distributed cloud scan jobs require PostgreSQL mode.")
    reference = payload.authorization_reference
    if not reference.strip() or reference != reference.strip():
        raise HTTPException(status_code=422, detail="Invalid authorization_reference")
    if payload.provider == "aws":
        if (not payload.account_id or not payload.account_id.isdigit()
                or len(payload.account_id) != 12 or not payload.regions
                or payload.subscription_ids or payload.project_ids):
            raise HTTPException(status_code=422, detail="AWS requires a 12-digit account_id and regions only.")
        scope = [payload.account_id, *payload.regions]
    elif payload.provider == "azure":
        if (payload.account_id or payload.regions or not payload.subscription_ids
                or payload.project_ids):
            raise HTTPException(status_code=422, detail="Azure requires subscription_ids only.")
        scope = list(payload.subscription_ids)
    else:
        if (payload.account_id or payload.regions or payload.subscription_ids
                or not payload.project_ids):
            raise HTTPException(status_code=422, detail="GCP requires project_ids only.")
        scope = list(payload.project_ids)
    if len(scope) != len(set(scope)) or any(
        not isinstance(item, str) or not item or item != item.strip()
        or any(char in item for char in "*?[]")
        for item in scope
    ):
        raise HTTPException(status_code=422, detail="Scope identifiers must be unique exact values; wildcards are not supported.")
    from backend.app.jobs import postgres_queue
    try:
        job_id = postgres_queue.enqueue(
            tenant_id=tenant_id,
            job_type="cloud_scan",
            payload={
                "provider": payload.provider,
                "authorization_reference": reference,
                "account_id": payload.account_id,
                "regions": payload.regions,
                "subscription_ids": payload.subscription_ids,
                "project_ids": payload.project_ids,
            },
            max_attempts=3,
        )
    except (ValueError, psycopg.Error) as exc:
        raise HTTPException(status_code=503, detail="Unable to enqueue the cloud scan job.") from exc
    return {
        "job_id": job_id, "status": "queued", "provider": payload.provider,
        "read_only": True,
        "notice": "The separate worker will revalidate tenant authorization and exact approved scope before contacting the cloud provider.",
    }


@app.get("/api/v1/cloud-scan-jobs/{job_id}")
def get_cloud_scan_job(
    job_id: str,
    tenant_id: str = Depends(tenant),
    _: None = Depends(require_permission(Permission.SCAN_READ)),
) -> dict:
    if not use_postgres():
        raise HTTPException(status_code=503, detail="Distributed cloud scan jobs require PostgreSQL mode.")
    from backend.app.jobs import postgres_queue
    try:
        job = postgres_queue.get_job(tenant_id=tenant_id, job_id=job_id)
    except (ValueError, psycopg.Error) as exc:
        raise HTTPException(status_code=503, detail="Unable to read cloud scan job status.") from exc
    if job is None or job["job_type"] != "cloud_scan":
        raise HTTPException(status_code=404, detail="Cloud scan job not found.")
    return job


@app.post("/api/v1/cloud-scans")
def create_authorized_cloud_scan(
    payload: CloudScanRequest,
    tenant_id: str = Depends(tenant),
    _: None = Depends(require_permission(Permission.SCAN_CREATE)),
) -> dict:
    """Run and persist a read-only cloud scan only in PostgreSQL-backed mode."""
    if not use_postgres():
        raise HTTPException(
            status_code=503,
            detail="Authorized cloud scans require PostgreSQL mode; demo mode never contacts customer infrastructure.",
        )

    reference = payload.authorization_reference
    if not reference.strip() or reference != reference.strip():
        raise HTTPException(status_code=422, detail="Invalid authorization_reference")

    if payload.provider == "aws":
        if (not payload.account_id or not payload.account_id.isdigit()
                or len(payload.account_id) != 12 or not payload.regions
                or payload.subscription_ids or payload.project_ids):
            raise HTTPException(status_code=422, detail="AWS requires a 12-digit account_id and 1-20 regions only.")
        scope = [payload.account_id, *payload.regions]
        orchestrator_args = {"account_id": payload.account_id, "regions": tuple(payload.regions)}
    elif payload.provider == "azure":
        if (payload.account_id or payload.regions or not payload.subscription_ids
                or payload.project_ids):
            raise HTTPException(status_code=422, detail="Azure requires subscription_ids only.")
        scope = list(payload.subscription_ids)
        orchestrator_args = {"subscription_ids": tuple(payload.subscription_ids)}
    else:
        if (payload.account_id or payload.regions or payload.subscription_ids
                or not payload.project_ids):
            raise HTTPException(status_code=422, detail="GCP requires project_ids only.")
        scope = list(payload.project_ids)
        orchestrator_args = {"project_ids": tuple(payload.project_ids)}

    if len(set(scope)) != len(scope) or any(
        not isinstance(item, str) or not item or item != item.strip()
        or any(char in item for char in "*?[]")
        for item in scope
    ):
        raise HTTPException(status_code=422, detail="Scope identifiers must be unique exact values; wildcards are not supported.")

    from backend.app.auth.authorization import AuthorizationDenied
    from backend.app.mvp_orchestrator import run_unified_discovery

    started_at = now()
    scan_id = str(uuid.uuid4())
    try:
        result = run_unified_discovery(
            provider=payload.provider,
            tenant_id=tenant_id,
            authorization_reference=reference,
            **orchestrator_args,
        )
        postgres_store.create_cloud_scan(
            tenant_id=tenant_id,
            scan_id=scan_id,
            authorization_reference=reference,
            provider=payload.provider,
            scope=scope,
            result=result,
            created_at=started_at,
        )
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=403, detail="Registered authorization does not permit this scan.") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="Cloud identity does not match the approved scope.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Cloud scan persistence failed.") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="Cloud provider connector is unavailable or misconfigured.") from exc

    return {
        "scan_id": scan_id,
        "status": result["status"],
        "provider": payload.provider,
        "read_only": True,
        "assets_discovered": result["asset_count"],
        "dependencies_mapped": len(result["dependencies"].get("edges", [])),
        "findings": result["risk_analysis"].get("finding_count", 0),
        "collection_errors": result["collection_errors"],
        "limitations": result["provider_limitations"] + result["dependencies"].get("limitations", []),
        "notice": "This is a live provider inventory based only on the approved scope and credentials available to the server runtime; no resources were modified.",
    }
