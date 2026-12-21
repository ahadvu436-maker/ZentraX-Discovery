"""Tenant-scoped persistence for completed PostgreSQL cloud discovery scans."""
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

    def save_completed_scan(self, *, tenant_id: str, authorization_reference: str,
                            provider: str, scope: dict[str, Any],
                            result: dict[str, Any]) -> dict[str, Any]:
        tenant_id = self._tenant_uuid(tenant_id)
        scan_id = str(uuid4())
        assets = result.get("assets")
        errors = result.get("collection_errors")
        if not isinstance(assets, list) or not isinstance(errors, list):
            raise ValueError("Cloud collector returned an invalid result.")
        status = "partial" if errors else "succeeded"
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """
                    INSERT INTO scans (
                        id, tenant_id, status, authorization_reference, scope,
                        started_at, completed_at
                    ) VALUES (%s, %s, %s, %s, %s::jsonb, now(), now())
                    """,
                    (scan_id, tenant_id, status, authorization_reference,
                     json.dumps(scope, sort_keys=True)),
                )
                saved = 0
                for asset in assets:
                    if not isinstance(asset, dict):
                        raise ValueError("Cloud collector returned an invalid asset.")
                    external_id = asset.get("resource_id")
                    if not isinstance(external_id, str) or not external_id:
                        raise ValueError("Cloud asset is missing its external resource ID.")
                    evidence = {
                        "observed": asset.get("observed") or {},
                        "evidence_source": asset.get("evidence_source"),
                        "collection_limitations": result.get("limitations") or [],
                    }
                    cursor.execute(
                        """
                        INSERT INTO assets (
                            id, tenant_id, scan_id, provider, external_id,
                            asset_type, name, region, evidence
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        """,
                        (
                            str(uuid4()), tenant_id, scan_id, provider, external_id,
                            str(asset.get("asset_type") or "cloud_resource"),
                            str(asset.get("name") or external_id),
                            str(asset.get("region") or "global"),
                            json.dumps(evidence, sort_keys=True, default=str),
                        ),
                    )
                    saved += 1
        return {
            "scan_id": scan_id,
            "status": status,
            "provider": provider,
            "assets_discovered": saved,
            "collection_errors": len(errors),
        }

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
                    (scan_id, tenant_id, authorization_reference,
                     json.dumps(scope, sort_keys=True)),
                )
        return scan_id

    def complete_queued_scan(self, *, tenant_id: str, scan_id: str,
                              provider: str, scope: dict[str, Any],
                              result: dict[str, Any]) -> str:
        tenant_id = self._tenant_uuid(tenant_id)
        scan_id = str(UUID(scan_id))
        assets = result.get("assets")
        errors = result.get("collection_errors")
        if not isinstance(assets, list) or not isinstance(errors, list):
            raise ValueError("Cloud collector returned an invalid result.")
        status = "partial" if errors else "succeeded"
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
                    if not isinstance(asset, dict):
                        raise ValueError("Cloud collector returned an invalid asset.")
                    external_id = asset.get("resource_id")
                    if not isinstance(external_id, str) or not external_id:
                        raise ValueError("Cloud asset is missing its external resource ID.")
                    evidence = {
                        "observed": asset.get("observed") or {},
                        "evidence_source": asset.get("evidence_source"),
                        "collection_limitations": result.get("limitations") or [],
                    }
                    cursor.execute(
                        """INSERT INTO assets
                        (id, tenant_id, scan_id, provider, external_id, asset_type,
                         name, region, evidence)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        ON CONFLICT (tenant_id, scan_id, provider, external_id)
                        DO UPDATE SET evidence=EXCLUDED.evidence,
                            name=EXCLUDED.name, region=EXCLUDED.region""",
                        (str(uuid4()), tenant_id, scan_id, provider, external_id,
                         str(asset.get("asset_type") or "cloud_resource"),
                         str(asset.get("name") or external_id),
                         str(asset.get("region") or "global"),
                         json.dumps(evidence, sort_keys=True, default=str)),
                    )
                cursor.execute(
                    "UPDATE scans SET status=%s, completed_at=now() "
                    "WHERE tenant_id=%s AND id=%s",
                    (status, tenant_id, scan_id),
                )
        return status
