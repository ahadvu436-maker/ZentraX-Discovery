"""ZentraX Discovery: authorization-first, read-only MVP API."""
from __future__ import annotations

import json
import csv
import io
import html
import os
import sqlite3
import uuid
import re
import hashlib
from contextvars import ContextVar
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, field_validator

from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from backend.app.auth.oidc_sessions import router as oidc_router
from backend.app.security.rbac import Permission, authorize, AuthorizationError
from backend.app.security.response_headers import ZeroTrustResponseHeadersMiddleware
from backend.app.security.rate_limit import FixedWindowRateLimiter
from monitoring.prometheus_metrics import (HTTP_REQUESTS, HTTP_DURATION, RATE_LIMIT_REJECTIONS, DB_POOL_WAITING, prometheus_payload)
from dependency_engine.mapper import build_dependency_map
from backup_discovery.analyzer import analyze_backup_assets
from risk_analysis.engine import analyze_risks

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("ZENTRAX_DATABASE_PATH", "./zentrax_discovery.db"))
_CURRENT_TENANT: ContextVar[str | None] = ContextVar("zentrax_current_tenant", default=None)
_CURRENT_ROLE: ContextVar[str | None] = ContextVar("zentrax_current_role", default=None)
_POSTGRES_TABLES = {
    "scans": "demo_scans", "assets": "demo_assets",
    "dependencies": "demo_dependencies", "findings": "demo_findings",
    "audit_events": "demo_audit_events",
}


class PostgresCompatConnection:
    """Translate the small SQLite-style query surface used by the demo API."""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def execute(self, statement: str, parameters: tuple = ()):
        for old, new in _POSTGRES_TABLES.items():
            statement = re.sub(rf"\b{old}\b", new, statement)
        return self._connection.execute(statement.replace("?", "%s"), parameters)


def postgres_enabled() -> bool:
    return bool(os.getenv("ZENTRAX_POSTGRES_DSN"))

@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize SQLite only for local demo mode; production uses PostgreSQL migrations."""
    if not postgres_enabled():
        init_db()
    yield
    if postgres_enabled():
        from backend.app.postgres_runtime import close_pool
        close_pool()


rate_limiter = FixedWindowRateLimiter(limit=int(os.getenv("ZENTRAX_RATE_LIMIT", "120")), window_seconds=60)
_postgres_rate_limiter = None

def allow_api_request(key: str) -> bool:
    global _postgres_rate_limiter
    if not postgres_enabled():
        return rate_limiter.allow(key)
    if _postgres_rate_limiter is None:
        from backend.app.postgres_rate_limiter import PostgresRateLimiter
        _postgres_rate_limiter = PostgresRateLimiter(
            limit=int(os.getenv("ZENTRAX_RATE_LIMIT", "120")),
            window_seconds=int(os.getenv("ZENTRAX_RATE_WINDOW_SECONDS", "60")),
        )
    return _postgres_rate_limiter.allow(key)

app = FastAPI(
    title="ZentraX Discovery API",
    version="0.1.0",
    description="Read-only cloud infrastructure discovery and resilience assessment. Live provider scans require a tenant-owned authorization grant and server-side credentials; legacy /api/v1/scans routes are synthetic demo data.",
    lifespan=lifespan,
)
app.add_middleware(ZeroTrustResponseHeadersMiddleware)
app.include_router(oidc_router)

@app.middleware("http")
async def isolate_request_tenant_context(request: Request, call_next):
    tenant_token = _CURRENT_TENANT.set(None)
    role_token = _CURRENT_ROLE.set(None)
    try:
        return await call_next(request)
    finally:
        _CURRENT_ROLE.reset(role_token)
        _CURRENT_TENANT.reset(tenant_token)


@app.middleware("http")
async def collect_http_metrics(request: Request, call_next):
    import time
    started = time.perf_counter()
    status = "500"
    try:
        response = await call_next(request)
        status = str(response.status_code)
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "unmatched")
        HTTP_REQUESTS.labels(request.method, route, status).inc()
        HTTP_DURATION.labels(request.method, route).observe(time.perf_counter() - started)


def _rate_limit_key(request: Request) -> str:
    """Rate-limit authenticated callers by credential hash, not a shared proxy IP."""
    api_key = request.headers.get("x-api-key", "")
    if api_key:
        identity = "api-key:" + hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    else:
        session_cookie = request.cookies.get("__Host-zx_session", "")
        if session_cookie:
            identity = "session:" + hashlib.sha256(session_cookie.encode("utf-8")).hexdigest()
        else:
            client_ip = request.client.host if request.client else "unknown"
            identity = "anonymous-ip:" + client_ip
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


@app.middleware("http")
async def enforce_rate_limit(request: Request, call_next):
    """Apply a per-client fixed-window limit to API routes in this demo process."""
    if request.url.path.startswith("/api/"):
        client_key = _rate_limit_key(request)
        if not await run_in_threadpool(allow_api_request, client_key):
            RATE_LIMIT_REJECTIONS.inc()
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
    return await call_next(request)


def require_permission(permission: Permission):
    def dependency(tenant_id: str = Depends(tenant)) -> None:
        role = _CURRENT_ROLE.get()
        if role is None:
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
    """Yield a tenant-scoped PostgreSQL or local SQLite transaction."""
    dsn = os.getenv("ZENTRAX_POSTGRES_DSN")
    if dsn:
        try:
            tenant_id = str(uuid.UUID(_CURRENT_TENANT.get() or ""))
        except ValueError as exc:
            raise RuntimeError("A UUID tenant context is required for PostgreSQL persistence.") from exc
        try:
            import psycopg
            from psycopg.rows import dict_row, tuple_row
        except ImportError as exc:
            raise RuntimeError("Install requirements-cloud.txt for PostgreSQL runtime support.") from exc
        from backend.app.postgres_runtime import pooled_connection
        with pooled_connection() as raw:
            raw.row_factory = dict_row
            try:
                raw.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                yield PostgresCompatConnection(raw)
            finally:
                raw.row_factory = tuple_row
        return

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


def init_db() -> None:
    dsn = os.getenv("ZENTRAX_POSTGRES_DSN")
    if dsn:
        try:
            import psycopg
        except ImportError as exc:
            raise RuntimeError("PostgreSQL is configured but psycopg is not installed.") from exc
        with psycopg.connect(dsn) as db:
            for table in ("demo_scans", "demo_assets", "demo_dependencies", "demo_findings", "demo_audit_events"):
                row = db.execute(
                    "SELECT c.relrowsecurity AND c.relforcerowsecurity "
                    "FROM pg_class c WHERE c.oid = to_regclass(%s)",
                    (f"public.{table}",),
                ).fetchone()
                if row is None or row[0] is not True:
                    raise RuntimeError(f"Required PostgreSQL table {table} is missing or RLS is not enforced; apply migrations.")
        return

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

async def tenant(request: Request, x_api_key: str | None = Header(default=None)) -> str:
    if x_api_key:
        try:
            tenant_id = resolve_tenant(x_api_key)
        except TenantAuthenticationError:
            raise HTTPException(status_code=401, detail="A valid tenant API key is required.")
    else:
        from backend.app.auth.oidc_sessions import resolve_session
        identity = await run_in_threadpool(resolve_session, request)
        if not identity:
            raise HTTPException(status_code=401, detail="A valid tenant API key or OIDC session is required.")
        tenant_id = identity["tenant_id"]
        _CURRENT_ROLE.set(identity["role"])
    if postgres_enabled():
        try:
            tenant_id = str(uuid.UUID(tenant_id))
        except ValueError:
            raise HTTPException(status_code=503, detail="PostgreSQL tenant mappings must use UUID tenant IDs.")
    _CURRENT_TENANT.set(tenant_id)
    return tenant_id

def require_scan_access(scan_id: str, tenant_id: str) -> None:
    """Fail closed when a scan is absent or belongs to another tenant."""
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
        {"id": f"{scan_id}-a1", "name": "web-prod-01", "asset_type": "compute", "provider": "demo", "region": "us-east-1", "criticality": "high", "metadata": {"environment": "production"}},
        {"id": f"{scan_id}-a2", "name": "api-prod-01", "asset_type": "compute", "provider": "demo", "region": "us-east-1", "criticality": "high", "metadata": {"environment": "production"}},
        {"id": f"{scan_id}-a3", "name": "orders-db", "asset_type": "database", "provider": "demo", "region": "us-east-1", "criticality": "critical", "metadata": {"engine": "postgresql"}},
        {"id": f"{scan_id}-a4", "name": "nightly-backup-policy", "asset_type": "backup_policy", "provider": "demo", "region": "us-east-1", "criticality": "high", "metadata": {"schedule": "unknown", "last_restore_test": "not_provided"}},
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
    return assets, edges, findings

@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "zentrax-discovery", "version": app.version, "mode": "read-only-demo"}

@app.get("/metrics", include_in_schema=False)
def metrics_endpoint():
    payload, media_type = prometheus_payload()
    return Response(content=payload, media_type=media_type)


@app.get("/health/ready")
def readiness() -> dict:
    """Readiness probe that fails when the configured PostgreSQL runtime is unavailable."""
    if not postgres_enabled():
        return {"status": "ok", "database": "sqlite-development"}
    try:
        from backend.app.postgres_runtime import pooled_connection, pool_health
        with pooled_connection() as connection:
            connection.execute("SELECT 1")
        pool = pool_health()
        DB_POOL_WAITING.set(pool["pool_waiting"])
        return {"status": "ok", "database": "postgresql", "pool": pool}
    except Exception as exc:
        # Never return DSNs, SQL, or provider exception text to health callers.
        raise HTTPException(status_code=503, detail="PostgreSQL runtime is not ready") from exc

@app.post("/api/v1/scans")
def create_scan(payload: ScanRequest, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_CREATE))) -> dict:
    scan_id = str(uuid.uuid4())
    created = now()
    assets, edges, findings = demo_inventory(scan_id, tenant_id)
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
    with connect() as db:
        rows = db.execute("SELECT id, status, scope_json, created_at FROM scans WHERE tenant_id=? ORDER BY created_at DESC", (tenant_id,)).fetchall()
    return [{"scan_id": r["id"], "status": r["status"], "scope": json.loads(r["scope_json"]), "created_at": r["created_at"]} for r in rows]

@app.get("/api/v1/scans/{scan_id}")
def get_scan(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> dict:
    with connect() as db:
        row = db.execute("SELECT * FROM scans WHERE id=? AND tenant_id=?", (scan_id, tenant_id)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"scan_id": row["id"], "status": row["status"], "scope": json.loads(row["scope_json"]), "created_at": row["created_at"]}

@app.get("/api/v1/scans/{scan_id}/assets")
def get_assets(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> list[dict]:
    require_scan_access(scan_id, tenant_id)
    with connect() as db:
        rows = db.execute("SELECT * FROM assets WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
    return [{"id": r["id"], "name": r["name"], "type": r["asset_type"], "provider": r["provider"], "region": r["region"], "criticality": r["criticality"], "metadata": json.loads(r["metadata_json"])} for r in rows]

@app.get("/api/v1/scans/{scan_id}/dependencies")
def get_dependencies(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> list[dict]:
    require_scan_access(scan_id, tenant_id)
    with connect() as db:
        rows = db.execute("SELECT source_asset_id, target_asset_id, relationship FROM dependencies WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/v1/scans/{scan_id}/findings")
def get_findings(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.SCAN_READ))) -> list[dict]:
    require_scan_access(scan_id, tenant_id)
    with connect() as db:
        rows = db.execute("SELECT * FROM findings WHERE scan_id=? AND tenant_id=?", (scan_id, tenant_id)).fetchall()
    return [{"id": r["id"], "severity": r["severity"], "title": r["title"], "description": r["description"], "evidence": json.loads(r["evidence_json"]), "recommendation": r["recommendation"]} for r in rows]

def _scan_analysis_assets(scan_id: str, tenant_id: str) -> tuple[list[dict], list[dict]]:
    require_scan_access(scan_id, tenant_id)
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


def _pdf_safe_text(value: Any, *, limit: int = 500) -> str:
    """Bound and XML-escape untrusted values before passing them to ReportLab Paragraph."""
    text = str(value)
    if limit < 1:
        raise ValueError("PDF text limit must be positive")
    return html.escape(text[:limit], quote=False)


@app.get("/api/v1/scans/{scan_id}/report.pdf")
def export_report_pdf(scan_id: str, tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.REPORT_READ))) -> Response:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    report = get_report(scan_id, tenant_id)
    output = io.BytesIO()
    styles = getSampleStyleSheet()
    story = [Paragraph("ZentraX Discovery Assessment", styles["Title"]), Spacer(1, 12)]
    summary = report["summary"]
    story.append(Paragraph(f"Scan: {_pdf_safe_text(scan_id, limit=128)}", styles["Heading2"]))
    story.append(Paragraph(
        f"Assets: {summary['asset_count']} | Dependencies: {summary['dependency_count']} | Findings: {summary['finding_count']}",
        styles["BodyText"],
    ))
    story.append(Spacer(1, 12))
    story.append(Paragraph("Findings (first 500)", styles["Heading2"]))
    rows = [["Severity", "Finding", "Evidence"]]
    for finding in report["findings"][:500]:
        evidence = json.dumps(finding["evidence"], sort_keys=True, ensure_ascii=True)
        rows.append([
            _pdf_safe_text(finding["severity"], limit=32),
            _pdf_safe_text(finding["title"], limit=240),
            _pdf_safe_text(evidence, limit=500),
        ])
    table = Table(rows, repeatRows=1, colWidths=[65, 175, 260])
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#26364a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story.append(table)
    story.append(Spacer(1, 12))
    story.append(Paragraph("Limitations", styles["Heading2"]))
    for limitation in report["limitations"][:50]:
        story.append(Paragraph(_pdf_safe_text(limitation, limit=500), styles["BodyText"]))
    story.append(Paragraph("This report is evidence from a read-only discovery scan, not a security certification or proof of successful recovery.", styles["Italic"]))
    SimpleDocTemplate(output, pagesize=letter, title="ZentraX Discovery Assessment").build(story)
    return Response(content=output.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="zentrax-discovery-{scan_id}.pdf"'})


@app.get("/api/v1/audit")
def get_audit(tenant_id: str = Depends(tenant), _: None = Depends(require_permission(Permission.AUDIT_READ))) -> list[dict]:
    with connect() as db:
        rows = db.execute("SELECT action, resource_id, created_at, details_json FROM audit_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100", (tenant_id,)).fetchall()
    return [{"action": r["action"], "resource_id": r["resource_id"], "created_at": r["created_at"], "details": json.loads(r["details_json"])} for r in rows]


# Tenant-authenticated external-model assistant endpoint.
from backend.app.asi_api import router as asi_router
app.include_router(asi_router)


# Customer-authorized cloud discovery uses PostgreSQL and server-side role assumption.
from backend.app.cloud_discovery_api import router as cloud_discovery_router
app.include_router(cloud_discovery_router)
