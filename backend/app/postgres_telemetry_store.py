"""Tenant-isolated, append-only telemetry ingestion for ZX-ASI."""
from __future__ import annotations
import hashlib
import json
import os
from datetime import datetime
from typing import Any, Callable
from uuid import UUID
from asi_core.detection import DetectionEngine
from backend.app.postgres_audit_chain import append_audit_event

class TelemetryStoreError(RuntimeError):
    """Raised when durable telemetry storage is unavailable."""

class PostgresTelemetryStore:
    """Persist events only after validating a live tenant-owned ingest grant."""
    _SOURCE_PROVIDER = {
        "cloud_control_plane": {"aws", "azure", "gcp"},
        "backup_service": {"aws", "azure", "gcp"},
    }
    def __init__(self, *, dsn: str | None = None, connect_factory: Callable[..., Any] | None = None):
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory
    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise TelemetryStoreError("ZENTRAX_POSTGRES_DSN is required.")
        from backend.app.postgres_runtime import pooled_connection
        return pooled_connection()
    @staticmethod
    def _tenant(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc
    def ingest(self, *, tenant_id: str, provider: str, authorization_reference: str,
               events: list[dict[str, Any]], actor_user_id: str | None = None) -> dict[str, int]:
        tenant_id = self._tenant(tenant_id)
        if provider not in {"aws", "azure", "gcp"}:
            raise ValueError("unsupported telemetry provider")
        if not isinstance(authorization_reference, str) or not authorization_reference.strip() or len(authorization_reference) > 500:
            raise ValueError("authorization_reference is required")
        if not isinstance(events, list) or not events or len(events) > 5000:
            raise ValueError("events must contain between 1 and 5000 records")
        normalized = []
        for item in events:
            if not isinstance(item, dict):
                raise ValueError("each telemetry event must be an object")
            event = dict(item)
            source = event.get("source")
            if source not in self._SOURCE_PROVIDER or provider not in self._SOURCE_PROVIDER[source]:
                raise ValueError("telemetry source does not match the authorized provider")
            # Never trust client authorization flags or references.
            event["authorization_reference"] = authorization_reference
            event["authorized_scope"] = True
            normalized.append(event)
        DetectionEngine().analyze({"events": normalized})
        inserted = duplicates = 0
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """SELECT provider, account_id, regions, subscription_ids, project_ids, grant_id
                       FROM cloud_authorization_grants
                       WHERE tenant_id=%s AND authorization_reference=%s
                         AND provider=%s AND revoked_at IS NULL AND expires_at > now()
                         AND allowed_actions @> ARRAY['telemetry.ingest']::text[]
                       FOR SHARE""",
                    (tenant_id, authorization_reference, provider),
                )
                grant = cursor.fetchone()
                if grant is None:
                    raise PermissionError("No active tenant authorization grant permits telemetry.ingest.")
                grant_provider, account_id, regions, subscriptions, projects, grant_id = grant
                if grant_provider != provider:
                    raise PermissionError("Telemetry provider is outside the approved grant.")
                if provider == "aws":
                    scopes = {str(account_id), *(str(x) for x in (regions or []))}
                elif provider == "azure":
                    scopes = {str(x) for x in (subscriptions or [])}
                elif provider == "gcp":
                    scopes = {str(x) for x in (projects or [])}

                for event in normalized:
                    if event["scope_id"] not in scopes:
                        raise PermissionError("Telemetry event scope is outside the approved grant.")
                    observed = datetime.fromisoformat(event["observed_at"].replace("Z", "+00:00"))
                    if observed.tzinfo is None or observed.utcoffset() is None:
                        raise ValueError("observed_at must include a timezone offset")
                    encoded = json.dumps(event, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
                    cursor.execute(
                        """INSERT INTO asi_security_telemetry_events
                           (tenant_id, source, provider, source_event_id, event_type, observed_at,
                            evidence_ref, scope_id, authorization_reference, payload, payload_sha256)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s)
                           ON CONFLICT (tenant_id, source, source_event_id) DO NOTHING
                           RETURNING id""",
                        (tenant_id, event["source"], provider, event["event_id"], event["event_type"],
                         observed, event["evidence_ref"], event["scope_id"], authorization_reference, encoded, digest),
                    )
                    if cursor.fetchone() is None:
                        duplicates += 1
                    else:
                        inserted += 1
                if inserted:
                    append_audit_event(
                        cursor, tenant_id=tenant_id, action="asi.telemetry_ingest",
                        resource_type="asi_telemetry_batch", resource_id=str(grant_id),
                        authorization_reference=authorization_reference,
                        event_data={"provider": provider, "inserted": inserted, "duplicates": duplicates},
                        actor_user_id=actor_user_id,
                    )
        return {"inserted": inserted, "duplicates": duplicates, "rejected": 0}


    def list_recent_events(
        self, *, tenant_id: str, lookback_hours: int = 24,
        limit: int = 1000, scope_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Read and integrity-check recent telemetry under tenant RLS."""
        tenant_id = self._tenant(tenant_id)
        if not isinstance(lookback_hours, int) or isinstance(lookback_hours, bool) or not 1 <= lookback_hours <= 720:
            raise ValueError("lookback_hours must be between 1 and 720")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 5000:
            raise ValueError("limit must be between 1 and 5000")
        if scope_id is not None and (
            not isinstance(scope_id, str) or not scope_id.strip() or len(scope_id) > 500
        ):
            raise ValueError("scope_id must be a non-empty string of at most 500 characters")

        query = """SELECT source_event_id, source, event_type, observed_at,
                          evidence_ref, scope_id, authorization_reference,
                          payload, payload_sha256
                   FROM asi_security_telemetry_events
                   WHERE tenant_id=%s
                     AND observed_at >= now() - (%s * interval '1 hour')"""
        params: list[Any] = [tenant_id, lookback_hours]
        if scope_id is not None:
            query += " AND scope_id=%s"
            params.append(scope_id)
        query += " ORDER BY observed_at DESC, id DESC LIMIT %s"
        params.append(limit)

        records: list[dict[str, Any]] = []
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(query, tuple(params))
                rows = cursor.fetchall()

        for row in rows:
            (event_id, source, event_type, observed_at, evidence_ref,
             row_scope, authorization_reference, payload, stored_digest) = row
            if not isinstance(payload, dict):
                try:
                    payload = json.loads(payload)
                except (TypeError, json.JSONDecodeError) as exc:
                    raise TelemetryStoreError("Stored telemetry payload is unreadable.") from exc
            encoded = json.dumps(
                payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
            actual_digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
            if actual_digest != str(stored_digest).strip():
                raise TelemetryStoreError("Stored telemetry integrity check failed.")
            if (
                payload.get("event_id") != event_id
                or payload.get("source") != source
                or payload.get("event_type") != event_type
                or payload.get("evidence_ref") != evidence_ref
                or payload.get("scope_id") != row_scope
                or payload.get("authorization_reference") != authorization_reference
            ):
                raise TelemetryStoreError("Stored telemetry columns do not match the integrity-checked payload.")
            records.append({
                "event_id": event_id,
                "source": source,
                "event_type": event_type,
                "observed_at": observed_at.isoformat(),
                "evidence_ref": evidence_ref,
                "scope_id": row_scope,
                "authorization_reference": authorization_reference,
                "payload_sha256": actual_digest,
                "payload": payload,
            })
        return records
