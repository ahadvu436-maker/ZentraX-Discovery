"""Tenant-isolated persistence for ZX-ASI incident correlation cases."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from typing import Any, Callable
from uuid import UUID

from backend.app.postgres_audit_chain import append_audit_event


class IncidentStoreError(RuntimeError):
    """Raised when durable incident persistence is unavailable or unsafe."""


class PostgresIncidentRepository:
    """Persist deterministic incident hypotheses under PostgreSQL tenant RLS."""

    def __init__(self, *, dsn: str | None = None, connect_factory: Callable[..., Any] | None = None):
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise IncidentStoreError("ZENTRAX_POSTGRES_DSN is required.")
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise IncidentStoreError("PostgreSQL pool support is unavailable.") from exc
        return pooled_connection()

    @staticmethod
    def _tenant(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc

    @staticmethod
    def _time(value: Any, field: str) -> datetime:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} must be an ISO-8601 timestamp")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{field} must be an ISO-8601 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError(f"{field} must include a timezone offset")
        return parsed

    @staticmethod
    def _fingerprint(scope_id: str, signal_ids: list[str]) -> str:
        canonical = json.dumps(
            {"scope_id": scope_id, "signal_ids": sorted(set(signal_ids))},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def persist_correlation(
        self, *, tenant_id: str, report: dict[str, Any], actor_user_id: str | None = None,
    ) -> list[dict[str, Any]]:
        tenant_id = self._tenant(tenant_id)
        if not isinstance(report, dict) or report.get("status") != "analysis_only":
            raise ValueError("an analysis_only incident correlation report is required")
        incidents = report.get("incidents")
        if not isinstance(incidents, list) or len(incidents) > 5000:
            raise ValueError("incidents must be a list with at most 5000 entries")

        prepared: list[dict[str, Any]] = []
        for item in incidents:
            if not isinstance(item, dict):
                raise ValueError("each incident hypothesis must be an object")
            scope_id = item.get("scope_id")
            severity = item.get("severity")
            signal_ids = item.get("signal_ids")
            timeline = item.get("timeline")
            if not isinstance(scope_id, str) or not scope_id.strip() or len(scope_id) > 500:
                raise ValueError("incident scope_id is invalid")
            if severity not in {"critical", "high", "medium", "low", "info"}:
                raise ValueError("incident severity is invalid")
            if not isinstance(signal_ids, list) or not 1 <= len(signal_ids) <= 5000:
                raise ValueError("incident signal_ids must contain 1..5000 entries")
            if any(not isinstance(value, str) or not value.strip() or len(value) > 500 for value in signal_ids):
                raise ValueError("incident signal IDs must be non-empty bounded strings")
            if len(set(signal_ids)) != len(signal_ids):
                raise ValueError("incident signal IDs must be unique")
            if not isinstance(timeline, list) or len(timeline) != len(signal_ids):
                raise ValueError("incident timeline must match the signal ID set")
            times = [self._time(event.get("observed_at"), "observed_at") for event in timeline if isinstance(event, dict)]
            if len(times) != len(timeline):
                raise ValueError("incident timeline entries must be objects")
            if sorted(signal_ids) != sorted(event.get("signal_id") for event in timeline):
                raise ValueError("incident timeline signal IDs do not match the incident")
            fingerprint = self._fingerprint(scope_id, signal_ids)
            prepared.append({
                "fingerprint": fingerprint,
                "scope_id": scope_id,
                "severity": severity,
                "signal_count": len(signal_ids),
                "first_seen_at": min(times),
                "last_seen_at": max(times),
                "report": item,
            })

        persisted: list[dict[str, Any]] = []
        if not prepared:
            return persisted
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                for item in prepared:
                    encoded = json.dumps(item["report"], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                    cursor.execute(
                        """INSERT INTO asi_incident_cases
                           (tenant_id, fingerprint, scope_id, severity, signal_count,
                            first_seen_at, last_seen_at, report)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                           ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET
                             severity=EXCLUDED.severity,
                             signal_count=EXCLUDED.signal_count,
                             first_seen_at=LEAST(asi_incident_cases.first_seen_at, EXCLUDED.first_seen_at),
                             last_seen_at=GREATEST(asi_incident_cases.last_seen_at, EXCLUDED.last_seen_at),
                             report=EXCLUDED.report,
                             updated_at=now()
                           RETURNING id, status, created_at, updated_at""",
                        (tenant_id, item["fingerprint"], item["scope_id"], item["severity"],
                         item["signal_count"], item["first_seen_at"], item["last_seen_at"], encoded),
                    )
                    row = cursor.fetchone()
                    if not row:
                        raise IncidentStoreError("Incident case upsert did not return a record.")
                    case_id, status, created_at, updated_at = row
                    append_audit_event(
                        cursor,
                        tenant_id=tenant_id,
                        action="asi.incident_correlated",
                        resource_type="asi_incident_case",
                        resource_id=str(case_id),
                        authorization_reference=None,
                        event_data={
                            "fingerprint": item["fingerprint"],
                            "scope_id": item["scope_id"],
                            "severity": item["severity"],
                            "signal_count": item["signal_count"],
                        },
                        actor_user_id=actor_user_id,
                    )
                    persisted.append({
                        "case_id": str(case_id),
                        "fingerprint": item["fingerprint"],
                        "scope_id": item["scope_id"],
                        "severity": item["severity"],
                        "status": status,
                        "signal_count": item["signal_count"],
                        "created_at": created_at.isoformat(),
                        "updated_at": updated_at.isoformat(),
                    })
        return persisted


    def list_cases(
        self, *, tenant_id: str, limit: int = 100, status: str | None = None,
    ) -> list[dict[str, Any]]:
        """List recent incident cases visible to this tenant only."""
        tenant_id = self._tenant(tenant_id)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        if status is not None and status not in {"open", "investigating", "resolved", "false_positive"}:
            raise ValueError("status is invalid")
        query = """SELECT id, fingerprint, scope_id, severity, status, signal_count,
                          first_seen_at, last_seen_at, report, created_at, updated_at
                   FROM asi_incident_cases WHERE tenant_id=%s"""
        params: list[Any] = [tenant_id]
        if status is not None:
            query += " AND status=%s"
            params.append(status)
        query += " ORDER BY last_seen_at DESC, id DESC LIMIT %s"
        params.append(limit)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(query, tuple(params))
                rows = cursor.fetchall()
        return [{
            "case_id": str(row[0]),
            "fingerprint": str(row[1]).strip(),
            "scope_id": row[2],
            "severity": row[3],
            "status": row[4],
            "signal_count": row[5],
            "first_seen_at": row[6].isoformat(),
            "last_seen_at": row[7].isoformat(),
            "report": row[8] if isinstance(row[8], dict) else json.loads(row[8]),
            "created_at": row[9].isoformat(),
            "updated_at": row[10].isoformat(),
        } for row in rows]

    def update_case_status(
        self, *, tenant_id: str, case_id: str, status: str,
        actor_user_id: str | None = None,
    ) -> dict[str, Any]:
        """Apply a guarded case-lifecycle transition and append an audit event."""
        tenant_id = self._tenant(tenant_id)
        try:
            case_uuid = str(UUID(case_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("case_id must be a UUID") from exc
        allowed_transitions = {
            "open": {"investigating", "resolved", "false_positive"},
            "investigating": {"open", "resolved", "false_positive"},
            "resolved": {"investigating"},
            "false_positive": {"open"},
        }
        if status not in allowed_transitions:
            raise ValueError("status is invalid")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """SELECT status FROM asi_incident_cases
                       WHERE tenant_id=%s AND id=%s FOR UPDATE""",
                    (tenant_id, case_uuid),
                )
                row = cursor.fetchone()
                if row is None:
                    raise LookupError("Incident case not found.")
                current = row[0]
                if status not in allowed_transitions.get(current, set()):
                    raise ValueError(f"transition from {current} to {status} is not allowed")
                cursor.execute(
                    """UPDATE asi_incident_cases SET status=%s, updated_at=now()
                       WHERE tenant_id=%s AND id=%s
                       RETURNING id, fingerprint, scope_id, severity, status,
                                 signal_count, first_seen_at, last_seen_at, created_at, updated_at""",
                    (status, tenant_id, case_uuid),
                )
                updated = cursor.fetchone()
                append_audit_event(
                    cursor,
                    tenant_id=tenant_id,
                    action="asi.incident_status_changed",
                    resource_type="asi_incident_case",
                    resource_id=case_uuid,
                    authorization_reference=None,
                    event_data={"previous_status": current, "new_status": status},
                    actor_user_id=actor_user_id,
                )
        return {
            "case_id": str(updated[0]),
            "fingerprint": str(updated[1]).strip(),
            "scope_id": updated[2],
            "severity": updated[3],
            "status": updated[4],
            "signal_count": updated[5],
            "first_seen_at": updated[6].isoformat(),
            "last_seen_at": updated[7].isoformat(),
            "created_at": updated[8].isoformat(),
            "updated_at": updated[9].isoformat(),
        }
