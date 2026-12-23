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
