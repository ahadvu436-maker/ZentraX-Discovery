"""Tenant-scoped PostgreSQL persistence and retrieval for cloud scan outputs."""
from __future__ import annotations

import json
import os
from typing import Any, Callable
from uuid import UUID, uuid4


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
                             result: dict[str, Any]) -> str:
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
                    normalized.append({
                        "id": external_id,
                        "resource_id": external_id,
                        "name": str(asset.get("name") or external_id),
                        "provider": provider,
                        "type": str(asset.get("asset_type") or "cloud_resource"),
                        "category": str(asset.get("asset_type") or "cloud_resource"),
                        "metadata": observed,
                        "depends_on": references,
                    })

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

                cursor.execute(
                    "UPDATE scans SET status=%s, completed_at=now() WHERE tenant_id=%s AND id=%s",
                    (status, tenant_id, scan_id),
                )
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
                              started_at, completed_at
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
            "limitations": [
                "Dependency edges are based only on explicit collected resource references.",
                "Risk findings are deterministic evidence checks, not a certification.",
                "Backup configuration is not proof of a successful restore or RPO/RTO.",
            ],
        }
