"""Tenant-scoped PostgreSQL persistence and retrieval for cloud scan outputs."""
from __future__ import annotations

import json
import os
from typing import Any, Callable
from uuid import UUID, uuid4

from backend.app.postgres_audit_chain import append_audit_event


class PostgresScanStoreError(RuntimeError):
    """Raised when durable scan persistence is unavailable."""


class PostgresCloudScanRepository:
    def __init__(self, *, dsn: str | None = None,
                 connect_factory: Callable[..., Any] | None = None) -> None:
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise PostgresScanStoreError("ZENTRAX_POSTGRES_DSN is required.")
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise PostgresScanStoreError("PostgreSQL pool support is not installed.") from exc
        return pooled_connection()

    @staticmethod
    def _tenant_uuid(tenant_id: str) -> str:
        try:
            return str(UUID(tenant_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("PostgreSQL tenant ID must be a UUID.") from exc

    @staticmethod
    def _validate_result(result: dict[str, Any]) -> tuple[list[dict[str, Any]], list[Any]]:
        assets, errors = result.get("assets"), result.get("collection_errors")
        if not isinstance(assets, list) or not isinstance(errors, list):
            raise ValueError("Cloud collector returned an invalid result.")
        if any(not isinstance(asset, dict) for asset in assets):
            raise ValueError("Cloud collector returned an invalid asset.")
        if any(not isinstance(asset.get("resource_id"), str) or not asset["resource_id"] for asset in assets):
            raise ValueError("Cloud asset is missing its external resource ID.")
        return assets, errors

    def save_completed_scan(self, *, tenant_id: str, authorization_reference: str,
                            provider: str, scope: dict[str, Any],
                            result: dict[str, Any]) -> dict[str, Any]:
        """Persist an already completed provider inventory and its evidence."""
        tenant_id = self._tenant_uuid(tenant_id)
        scan_id = str(uuid4())
        assets, errors = self._validate_result(result)
        status = "partial" if errors else "succeeded"
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """INSERT INTO scans
                    (id, tenant_id, status, authorization_reference, scope, started_at, completed_at)
                    VALUES (%s, %s, %s, %s, %s::jsonb, now(), now())""",
                    (scan_id, tenant_id, status, authorization_reference, json.dumps(scope, sort_keys=True)),
                )
                for asset in assets:
                    cursor.execute(
                        """INSERT INTO assets
                        (id, tenant_id, scan_id, provider, external_id, asset_type, name, region, evidence)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
                        (str(uuid4()), tenant_id, scan_id, provider, asset["resource_id"],
                         str(asset.get("asset_type") or "cloud_resource"),
                         str(asset.get("name") or asset["resource_id"]),
                         str(asset.get("region") or "global"),
                         json.dumps({"observed": asset.get("observed") or {},
                                     "evidence_source": asset.get("evidence_source"),
                                     "collection_limitations": result.get("limitations") or []},
                                    sort_keys=True, default=str)),
                    )
        return {"scan_id": scan_id, "status": status, "provider": provider,
                "assets_discovered": len(assets), "collection_errors": len(errors)}

    def create_queued_scan(self, *, tenant_id: str, authorization_reference: str,
                           provider: str, scope: dict[str, Any]) -> str:
        tenant_id = self._tenant_uuid(tenant_id)
        scan_id = str(uuid4())
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """INSERT INTO scans
                    (id, tenant_id, status, authorization_reference, scope)
                    VALUES (%s, %s, 'queued', %s, %s::jsonb)""",
                    (scan_id, tenant_id, authorization_reference, json.dumps(scope, sort_keys=True)),
                )
        return scan_id

    def complete_queued_scan(self, *, tenant_id: str, scan_id: str,
                             provider: str, scope: dict[str, Any],
                             result: dict[str, Any], job_id: str | None = None,
                             worker_id: str | None = None) -> str:
        """Persist inventory, explicit dependency edges and evidence-backed findings atomically."""
        from backup_discovery.analyzer import analyze_backup_assets
        from dependency_engine.mapper import build_dependency_map
        from risk_analysis.engine import analyze_risks

        tenant_id = self._tenant_uuid(tenant_id)
        scan_id = str(UUID(scan_id))
        assets, errors = self._validate_result(result)
        status = "partial" if errors else "succeeded"

        normalized: list[dict[str, Any]] = []
        database_ids: dict[str, str] = {}
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                if (job_id is None) != (worker_id is None):
                    raise ValueError("job_id and worker_id must be supplied together.")
                if job_id is not None and worker_id is not None:
                    job_id = str(UUID(job_id))
                    cursor.execute(
                        """SELECT status, worker_id FROM cloud_discovery_jobs
                           WHERE tenant_id=%s AND id=%s AND scan_id=%s FOR UPDATE""",
                        (tenant_id, job_id, scan_id),
                    )
                    job_row = cursor.fetchone()
                    if job_row is None or job_row[0] != "running" or job_row[1] != worker_id:
                        raise PostgresScanStoreError("Worker no longer owns this cloud discovery job.")
                cursor.execute(
                    "SELECT status FROM scans WHERE tenant_id=%s AND id=%s FOR UPDATE",
                    (tenant_id, scan_id),
                )
                row = cursor.fetchone()
                if row is None:
                    raise PostgresScanStoreError("Queued scan does not exist for this tenant.")
                if row[0] in {"succeeded", "partial"}:
                    return row[0]
                if row[0] != "running":
                    raise PostgresScanStoreError("Scan is not in a running state.")

                for asset in assets:
                    external_id = asset["resource_id"]
                    db_id = str(uuid4())
                    observed = asset.get("observed") if isinstance(asset.get("observed"), dict) else {}
                    cursor.execute(
                        """INSERT INTO assets
                        (id, tenant_id, scan_id, provider, external_id, asset_type, name, region, evidence)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        ON CONFLICT (tenant_id, scan_id, provider, external_id)
                        DO UPDATE SET evidence=EXCLUDED.evidence, name=EXCLUDED.name,
                                      region=EXCLUDED.region
                        RETURNING id""",
                        (db_id, tenant_id, scan_id, provider, external_id,
                         str(asset.get("asset_type") or "cloud_resource"),
                         str(asset.get("name") or external_id),
                         str(asset.get("region") or "global"),
                         json.dumps({"observed": observed,
                                     "evidence_source": asset.get("evidence_source"),
                                     "collection_limitations": result.get("limitations") or []},
                                    sort_keys=True, default=str)),
                    )
                    database_ids[external_id] = str(cursor.fetchone()[0])
                    references = observed.get("references") or []
                    if not isinstance(references, list):
                        references = []
                    normalized_asset = {
                        "id": external_id,
                        "resource_id": external_id,
                        "name": str(asset.get("name") or external_id),
                        "provider": provider,
                        "type": str(asset.get("asset_type") or "cloud_resource"),
                        "category": str(asset.get("asset_type") or "cloud_resource"),
                        "metadata": observed,
                        "depends_on": references,
                    }
                    # Promote only known, explicit provider resource identifiers into
                    # graph inputs. Never infer relationships from names or topology.
                    for reference_field in (
                        "dependency_ids", "attached_to", "attached_instance_ids",
                        "network_id", "subnet_id", "vpc_id", "security_group_ids",
                        "backup_vault_id", "backup_plan_id", "source_resource_id",
                        "source_resource_arn", "backup_vault_arn", "backup_plan_arn",
                    ):
                        if observed.get(reference_field) is not None:
                            normalized_asset[reference_field] = observed[reference_field]
                    normalized.append(normalized_asset)

                dependency_map = build_dependency_map(normalized)
                for edge in dependency_map["edges"]:
                    source_id = database_ids.get(edge["source"])
                    target_id = database_ids.get(edge["target"])
                    if not source_id or not target_id:
                        continue
                    cursor.execute(
                        """INSERT INTO dependencies
                        (id, tenant_id, scan_id, source_asset_id, target_asset_id, relation, evidence)
                        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                        ON CONFLICT (tenant_id, scan_id, source_asset_id, target_asset_id, relation)
                        DO NOTHING""",
                        (str(uuid4()), tenant_id, scan_id, source_id, target_id,
                         edge["relation"],
                         json.dumps({"evidence_field": edge["evidence_field"],
                                     "source_resource_id": edge["source"],
                                     "target_resource_id": edge["target"]}, sort_keys=True)),
                    )

                backup_analysis = analyze_backup_assets(normalized)
                risk_analysis = analyze_risks(normalized, dependency_map, backup_analysis)
                persisted_findings = 0
                for finding in risk_analysis["findings"]:
                    severity = str(finding.get("severity", "info")).lower()
                    if severity not in {"critical", "high", "medium", "low", "info"}:
                        severity = "info"
                    cursor.execute(
                        """INSERT INTO findings
                        (id, tenant_id, scan_id, asset_id, severity, code, message, evidence)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
                        (str(uuid4()), tenant_id, scan_id,
                         database_ids.get(str(finding.get("asset_id") or "")),
                         severity, str(finding.get("code") or "UNCLASSIFIED")[:120],
                         str(finding.get("message") or "Evidence-based assessment finding")[:2000],
                         json.dumps(finding.get("evidence") or {}, sort_keys=True, default=str)),
                    )
                    persisted_findings += 1

                if job_id is not None and worker_id is not None:
                    cursor.execute(
                        """UPDATE cloud_discovery_jobs
                           SET status=%s, updated_at=now(), completed_at=now(),
                               locked_at=NULL, worker_id=NULL, last_error=NULL
                           WHERE tenant_id=%s AND id=%s AND scan_id=%s
                             AND status='running' AND worker_id=%s""",
                        (status, tenant_id, job_id, scan_id, worker_id),
                    )
                    if cursor.rowcount != 1:
                        raise PostgresScanStoreError("Job state changed before atomic scan completion.")
                    append_audit_event(
                        cursor, tenant_id=tenant_id,
                        action="cloud_discovery.job_" + status,
                        resource_type="cloud_discovery_job", resource_id=job_id,
                        authorization_reference=None,
                        event_data={"scan_id": scan_id, "worker_id": worker_id},
                    )
                cursor.execute(
                    """UPDATE scans
                       SET status=%s, completed_at=now(),
                           dependency_analysis=%s::jsonb,
                           backup_analysis=%s::jsonb,
                           risk_analysis=%s::jsonb,
                           collection_errors=%s::jsonb,
                           limitations=%s::jsonb
                       WHERE tenant_id=%s AND id=%s AND status='running'""",
                    (
                        status,
                        json.dumps(dependency_map, sort_keys=True, default=str),
                        json.dumps(backup_analysis, sort_keys=True, default=str),
                        json.dumps(risk_analysis, sort_keys=True, default=str),
                        json.dumps(errors, sort_keys=True, default=str),
                        json.dumps(result.get("limitations") or [], sort_keys=True, default=str),
                        tenant_id, scan_id,
                    ),
                )
                if cursor.rowcount != 1:
                    raise PostgresScanStoreError("Scan state changed before atomic completion.")
        return status

    def get_scan(self, *, tenant_id: str, scan_id: str) -> dict[str, Any] | None:
        """Return a tenant-scoped scan with all persisted service outputs."""
        tenant_id = self._tenant_uuid(tenant_id)
        scan_id = str(UUID(scan_id))
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """SELECT id, status, authorization_reference, scope, created_at,
                              started_at, completed_at, dependency_analysis,
                              backup_analysis, risk_analysis, collection_errors, limitations
                       FROM scans WHERE tenant_id=%s AND id=%s""",
                    (tenant_id, scan_id),
                )
                row = cursor.fetchone()
                if row is None:
                    return None
                cursor.execute(
                    """SELECT id, provider, external_id, asset_type, name, region, evidence
                       FROM assets WHERE tenant_id=%s AND scan_id=%s ORDER BY external_id""",
                    (tenant_id, scan_id),
                )
                assets = cursor.fetchall()
                cursor.execute(
                    """SELECT d.source_asset_id, d.target_asset_id, d.relation, d.evidence
                       FROM dependencies d WHERE d.tenant_id=%s AND d.scan_id=%s
                       ORDER BY d.source_asset_id, d.target_asset_id""",
                    (tenant_id, scan_id),
                )
                dependencies = cursor.fetchall()
                cursor.execute(
                    """SELECT id, asset_id, severity, code, message, evidence
                       FROM findings WHERE tenant_id=%s AND scan_id=%s
                       ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                         WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id""",
                    (tenant_id, scan_id),
                )
                findings = cursor.fetchall()

        def json_value(value: Any) -> Any:
            if isinstance(value, str):
                try:
                    return json.loads(value)
                except (TypeError, json.JSONDecodeError):
                    return value
            return value

        asset_rows = [
            {"id": str(a[0]), "provider": a[1], "resource_id": a[2],
             "asset_type": a[3], "name": a[4], "region": a[5], "evidence": json_value(a[6])}
            for a in assets
        ]
        dependency_rows = [
            {"source_asset_id": str(d[0]), "target_asset_id": str(d[1]),
             "relation": d[2], "evidence": json_value(d[3])}
            for d in dependencies
        ]
        finding_rows = [
            {"id": str(f[0]), "asset_id": str(f[1]) if f[1] else None,
             "severity": f[2], "code": f[3], "message": f[4], "evidence": json_value(f[5])}
            for f in findings
        ]
        return {
            "scan_id": str(row[0]), "status": row[1],
            "authorization_reference": row[2], "scope": json_value(row[3]),
            "created_at": row[4].isoformat() if row[4] else None,
            "started_at": row[5].isoformat() if row[5] else None,
            "completed_at": row[6].isoformat() if row[6] else None,
            "summary": {"asset_count": len(asset_rows),
                        "dependency_count": len(dependency_rows),
                        "finding_count": len(finding_rows)},
            "assets": asset_rows, "dependencies": dependency_rows,
            "findings": finding_rows,
            "dependency_analysis": json_value(row[7]) or {},
            "backup_analysis": json_value(row[8]) or {},
            "risk_analysis": json_value(row[9]) or {},
            "collection_errors": json_value(row[10]) or [],
            "limitations": json_value(row[11]) or [
                "Dependency edges are based only on explicit collected resource references.",
                "Risk findings are deterministic evidence checks, not a certification.",
                "Backup configuration is not proof of a successful restore or RPO/RTO.",
            ],
        }

    def list_scans(self, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        """List only the authenticated tenant's durable cloud scans and job state."""
        tenant_id = self._tenant_uuid(tenant_id)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Scan limit must be between 1 and 100.")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """SELECT s.id, s.status, s.scope, s.created_at, s.started_at,
                              s.completed_at, j.id, j.status, j.provider,
                              j.attempts, j.max_attempts, j.last_error
                       FROM scans s
                       LEFT JOIN cloud_discovery_jobs j
                         ON j.tenant_id=s.tenant_id AND j.scan_id=s.id
                       WHERE s.tenant_id=%s
                       ORDER BY s.created_at DESC LIMIT %s""",
                    (tenant_id, limit),
                )
                rows = cursor.fetchall()

        def json_value(value: Any) -> Any:
            if isinstance(value, str):
                try:
                    return json.loads(value)
                except (TypeError, json.JSONDecodeError):
                    return value
            return value

        return [
            {
                "scan_id": str(row[0]),
                "status": row[1],
                "scope": json_value(row[2]) or {},
                "created_at": row[3].isoformat() if row[3] else None,
                "started_at": row[4].isoformat() if row[4] else None,
                "completed_at": row[5].isoformat() if row[5] else None,
                "job_id": str(row[6]) if row[6] else None,
                "job_status": row[7],
                "provider": row[8],
                "attempts": row[9],
                "max_attempts": row[10],
                "last_error": row[11],
            }
            for row in rows
        ]


    def get_previous_scan_id(self, *, tenant_id: str, scan_id: str) -> str | None:
        """Find the nearest earlier successful scan with the same authorization and exact scope."""
        tenant_id = self._tenant_uuid(tenant_id)
        scan_id = str(UUID(scan_id))
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """SELECT previous.id
                       FROM scans current_scan
                       JOIN cloud_discovery_jobs current_job
                         ON current_job.tenant_id=current_scan.tenant_id
                        AND current_job.scan_id=current_scan.id
                       JOIN scans previous
                         ON previous.tenant_id=current_scan.tenant_id
                        AND previous.authorization_reference=current_scan.authorization_reference
                        AND previous.scope=current_scan.scope
                        AND previous.created_at < current_scan.created_at
                        AND previous.status = 'succeeded'
                       JOIN cloud_discovery_jobs previous_job
                         ON previous_job.tenant_id=previous.tenant_id
                        AND previous_job.scan_id=previous.id
                        AND previous_job.grant_id=current_job.grant_id
                        AND previous_job.provider=current_job.provider
                       WHERE current_scan.tenant_id=%s AND current_scan.id=%s
                         AND current_scan.status IN ('succeeded', 'partial')
                       ORDER BY previous.created_at DESC
                       LIMIT 1""",
                    (tenant_id, scan_id),
                )
                row = cursor.fetchone()
        return str(row[0]) if row else None
