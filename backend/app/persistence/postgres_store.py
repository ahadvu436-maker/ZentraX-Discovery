"""PostgreSQL repository operations for the Discovery API.

All public operations execute inside tenant_connection(), which sets the
transaction-local RLS tenant context. Tenant rows must be provisioned through
an authorized onboarding/admin process before API access is enabled.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from uuid import UUID
from datetime import datetime, timezone
from typing import Any

from backend.app.persistence.postgres import tenant_connection


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _iso(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def create_demo_scan(
    tenant_id: str,
    scan_id: str,
    authorization_reference: str,
    scope: list[str],
    created_at: str,
    assets: list[dict],
    edges: list[dict],
    findings: list[dict],
) -> None:
    """Persist a synthetic demo scan atomically for a pre-provisioned tenant."""
    with tenant_connection(tenant_id) as conn:
        conn.execute(
            """INSERT INTO scans
               (id, tenant_id, status, authorization_reference, scope, created_at, completed_at)
               VALUES (%s, %s, 'succeeded', %s, %s::jsonb, %s, %s)""",
            (scan_id, tenant_id, authorization_reference, _json(scope), created_at, created_at),
        )
        for asset in assets:
            conn.execute(
                """INSERT INTO assets
                   (id, tenant_id, scan_id, provider, external_id, asset_type, name, region, evidence)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
                (
                    asset["id"], tenant_id, scan_id, asset["provider"], asset["id"],
                    asset["asset_type"], asset["name"], asset.get("region"),
                    _json({**asset.get("metadata", {}), "criticality": asset.get("criticality", "unknown")}),
                ),
            )
        for edge in edges:
            conn.execute(
                """INSERT INTO dependencies
                   (tenant_id, scan_id, source_asset_id, target_asset_id, relation, evidence)
                   VALUES (%s, %s, %s, %s, %s, %s::jsonb)""",
                (
                    tenant_id, scan_id, edge["source_asset_id"], edge["target_asset_id"],
                    edge["relationship"], _json({"source": "synthetic-demo-inventory"}),
                ),
            )
        for finding in findings:
            conn.execute(
                """INSERT INTO findings
                   (tenant_id, scan_id, asset_id, severity, code, message, evidence)
                   VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)""",
                (
                    tenant_id, scan_id, finding.get("asset_id"), finding["severity"],
                    finding.get("code", "DEMO-EVIDENCE-GAP"), finding["title"],
                    _json({"description": finding["description"], "evidence": finding["evidence"],
                           "recommendation": finding["recommendation"]}),
                ),
            )
        _insert_audit(
            conn, tenant_id, "scan.created", "scan", scan_id,
            authorization_reference, {"scope": scope, "provider": "demo"},
        )


def _insert_audit(conn, tenant_id: str, action: str, resource_type: str,
                  resource_id: str | None, authorization_reference: str | None,
                  event_data: dict[str, Any]) -> None:
    created = datetime.now(timezone.utc).isoformat()
    payload = {
        "tenant_id": tenant_id, "action": action, "resource_type": resource_type,
        "resource_id": resource_id, "authorization_reference": authorization_reference,
        "event_data": event_data, "created_at": created,
    }
    digest = hashlib.sha256(_json(payload).encode("utf-8")).hexdigest()
    conn.execute(
        """INSERT INTO audit_events
           (tenant_id, action, resource_type, resource_id, authorization_reference,
            event_data, previous_hash, event_hash, created_at)
           VALUES (%s, %s, %s, %s, %s, %s::jsonb, NULL, %s, %s)""",
        (tenant_id, action, resource_type, resource_id, authorization_reference,
         _json(event_data), digest, created),
    )


def list_scans(tenant_id: str) -> list[dict]:
    with tenant_connection(tenant_id) as conn:
        rows = conn.execute(
            "SELECT id, status, scope, created_at FROM scans ORDER BY created_at DESC"
        ).fetchall()
    return [{"scan_id": str(r["id"]), "status": r["status"],
             "scope": r["scope"], "created_at": _iso(r["created_at"])} for r in rows]


def get_scan(tenant_id: str, scan_id: str) -> dict | None:
    try:
        scan_uuid = str(UUID(scan_id))
    except (ValueError, TypeError, AttributeError):
        return None
    with tenant_connection(tenant_id) as conn:
        row = conn.execute(
            "SELECT id, status, scope, created_at FROM scans WHERE id=%s", (scan_uuid,)
        ).fetchone()
    if row is None:
        return None
    return {"scan_id": str(row["id"]), "status": row["status"],
            "scope": row["scope"], "created_at": _iso(row["created_at"])}


def get_assets(tenant_id: str, scan_id: str) -> list[dict]:
    with tenant_connection(tenant_id) as conn:
        rows = conn.execute(
            """SELECT id, name, asset_type, provider, region, evidence
               FROM assets WHERE scan_id=%s ORDER BY discovered_at""", (scan_id,)
        ).fetchall()
    result = []
    for r in rows:
        evidence = r["evidence"] or {}
        result.append({
            "id": str(r["id"]), "name": r["name"], "type": r["asset_type"],
            "provider": r["provider"], "region": r["region"],
            "criticality": evidence.get("criticality", "unknown"),
            "metadata": {k: v for k, v in evidence.items() if k != "criticality"},
        })
    return result


def get_dependencies(tenant_id: str, scan_id: str) -> list[dict]:
    with tenant_connection(tenant_id) as conn:
        rows = conn.execute(
            """SELECT source_asset_id, target_asset_id, relation
               FROM dependencies WHERE scan_id=%s ORDER BY id""", (scan_id,)
        ).fetchall()
    return [{"source_asset_id": str(r["source_asset_id"]),
             "target_asset_id": str(r["target_asset_id"]),
             "relationship": r["relation"]} for r in rows]


def get_findings(tenant_id: str, scan_id: str) -> list[dict]:
    with tenant_connection(tenant_id) as conn:
        rows = conn.execute(
            """SELECT id, severity, message, evidence
               FROM findings WHERE scan_id=%s ORDER BY created_at""", (scan_id,)
        ).fetchall()
    result = []
    for r in rows:
        data = r["evidence"] or {}
        result.append({
            "id": str(r["id"]), "severity": r["severity"], "title": r["message"],
            "description": data.get("description", ""),
            "evidence": data.get("evidence", {}),
            "recommendation": data.get("recommendation", ""),
        })
    return result


def get_audit_events(tenant_id: str, limit: int = 100) -> list[dict]:
    with tenant_connection(tenant_id) as conn:
        rows = conn.execute(
            """SELECT action, resource_id, created_at, event_data
               FROM audit_events ORDER BY created_at DESC LIMIT %s""", (limit,)
        ).fetchall()
    return [{"action": r["action"], "resource_id": r["resource_id"],
             "created_at": _iso(r["created_at"]), "details": r["event_data"] or {}}
            for r in rows]


def create_cloud_scan(
    tenant_id: str,
    scan_id: str,
    authorization_reference: str,
    provider: str,
    scope: list[str],
    result: dict[str, Any],
    created_at: str,
) -> None:
    """Persist a real provider scan and its evidence atomically under tenant RLS."""
    from uuid import uuid5, NAMESPACE_URL

    assets = result.get("assets", [])
    dependency_map = result.get("dependencies", {})
    risk_analysis = result.get("risk_analysis", {})
    asset_ids: dict[str, str] = {}
    for asset in assets:
        external_id = str(asset["resource_id"])
        asset_ids[external_id] = str(uuid5(NAMESPACE_URL, f"zentrax:{tenant_id}:{scan_id}:{provider}:{external_id}"))

    with tenant_connection(tenant_id) as conn:
        conn.execute(
            """INSERT INTO scans
               (id, tenant_id, status, authorization_reference, scope, started_at, completed_at, created_at)
               VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s)""",
            (scan_id, tenant_id, "partial" if result.get("status") == "partial" else "succeeded",
             authorization_reference, _json(scope), created_at, created_at, created_at),
        )
        for asset in assets:
            external_id = str(asset["resource_id"])
            evidence = {
                **(asset.get("metadata") if isinstance(asset.get("metadata"), dict) else {}),
                "evidence": asset.get("evidence", {}),
                "external_id": external_id,
            }
            conn.execute(
                """INSERT INTO assets
                   (id, tenant_id, scan_id, provider, external_id, asset_type, name, region, evidence)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
                (asset_ids[external_id], tenant_id, scan_id, provider, external_id,
                 asset.get("asset_type") or asset.get("type") or "cloud_resource",
                 asset.get("name") or external_id, asset.get("region"), _json(evidence)),
            )
        for edge in dependency_map.get("edges", []):
            source_id = asset_ids.get(str(edge.get("source")))
            target_id = asset_ids.get(str(edge.get("target")))
            if source_id and target_id:
                conn.execute(
                    """INSERT INTO dependencies
                       (tenant_id, scan_id, source_asset_id, target_asset_id, relation, evidence)
                       VALUES (%s, %s, %s, %s, %s, %s::jsonb)""",
                    (tenant_id, scan_id, source_id, target_id, edge.get("relation", "depends_on"),
                     _json({"source": "explicit_provider_reference", "field": edge.get("evidence_field")})),
                )
        for finding in risk_analysis.get("findings", []):
            external_asset_id = str(finding.get("asset_id", ""))
            conn.execute(
                """INSERT INTO findings
                   (tenant_id, scan_id, asset_id, severity, code, message, evidence)
                   VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)""",
                (tenant_id, scan_id, asset_ids.get(external_asset_id),
                 finding.get("severity", "info"), finding.get("code", "UNCLASSIFIED"),
                 finding.get("message", "Evidence-based risk observation"),
                 _json({
                     "description": finding.get("description", ""),
                     "evidence": finding.get("evidence", {}),
                     "recommendation": finding.get("recommendation", ""),
                     "limitations": risk_analysis.get("limitations", []),
                 })),
            )
        _insert_audit(
            conn, tenant_id, "cloud_scan.completed", "scan", scan_id,
            authorization_reference,
            {"provider": provider, "scope": scope, "asset_count": len(assets),
             "collection_error_count": len(result.get("collection_errors", [])),
             "status": result.get("status")},
        )


def append_exposure_observations(
    tenant_id: str,
    authorization_reference: str,
    provider: str,
    observations: list[dict[str, Any]],
) -> int:
    """Persist normalized exposure evidence idempotently under tenant RLS."""
    inserted = 0
    with tenant_connection(tenant_id) as conn:
        for row in observations:
            observed_at = row.get("observed_at")
            if not isinstance(observed_at, str) or not observed_at:
                continue
            evidence = row.get("evidence") if isinstance(row.get("evidence"), dict) else {}
            payload = {
                "tenant_id": tenant_id,
                "authorization_reference": authorization_reference,
                "provider": provider,
                "asset_id": str(row.get("asset_id") or ""),
                "observed_at": observed_at,
                "exposure_state": str(row.get("exposure_state") or "unknown"),
                "domain": row.get("domain"),
                "ip": row.get("ip"),
                "port": row.get("port"),
                "evidence_source": str(row.get("evidence_source") or ""),
                "evidence_reference": row.get("evidence_reference"),
                "confidence": str(row.get("confidence") or "unrated"),
                "evidence": evidence,
            }
            digest = hashlib.sha256(_json(payload).encode("utf-8")).hexdigest()
            cursor = conn.execute(
                """INSERT INTO exposure_observations
                   (tenant_id, authorization_reference, provider, asset_id, observed_at,
                    exposure_state, domain, ip, port, evidence_source, evidence_reference,
                    confidence, evidence, evidence_hash)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                   ON CONFLICT (tenant_id, evidence_hash) DO NOTHING""",
                (
                    tenant_id, authorization_reference, provider, payload["asset_id"],
                    observed_at, payload["exposure_state"], payload["domain"], payload["ip"],
                    payload["port"], payload["evidence_source"], payload["evidence_reference"],
                    payload["confidence"], _json(evidence), digest,
                ),
            )
            inserted += max(cursor.rowcount, 0)
    return inserted


def list_exposure_observations(
    tenant_id: str,
    authorization_reference: str,
    asset_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Read historical evidence for one tenant and authorization boundary."""
    with tenant_connection(tenant_id) as conn:
        if asset_ids:
            rows = conn.execute(
                """SELECT asset_id, observed_at, exposure_state, domain, ip, port,
                          evidence_source, evidence_reference, confidence, evidence
                   FROM exposure_observations
                   WHERE authorization_reference = %s AND asset_id = ANY(%s)
                   ORDER BY observed_at ASC, id ASC""",
                (authorization_reference, asset_ids),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT asset_id, observed_at, exposure_state, domain, ip, port,
                          evidence_source, evidence_reference, confidence, evidence
                   FROM exposure_observations
                   WHERE authorization_reference = %s
                   ORDER BY observed_at ASC, id ASC""",
                (authorization_reference,),
            ).fetchall()
    return [
        {
            "asset_id": row["asset_id"],
            "observed_at": _iso(row["observed_at"]),
            "exposure_state": row["exposure_state"],
            "domain": row["domain"],
            "ip": row["ip"],
            "port": row["port"],
            "evidence_source": row["evidence_source"],
            "evidence_reference": row["evidence_reference"],
            "confidence": row["confidence"],
            "evidence": row["evidence"] or {},
        }
        for row in rows
    ]
