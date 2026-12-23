"""Durable tenant-scoped human approvals for non-executable response previews."""
from __future__ import annotations

import json
import os
from typing import Any, Callable
from uuid import UUID

from backend.app.postgres_audit_chain import append_audit_event
from asi_core.governance.response_preview import build_response_preview


class ResponseApprovalStoreError(RuntimeError):
    """Raised when durable response approval storage is unavailable."""


class PostgresResponseApprovalRepository:
    """Store exact-preview approval decisions; this repository never executes actions."""

    def __init__(self, *, dsn: str | None = None, connect_factory: Callable[..., Any] | None = None):
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise ResponseApprovalStoreError("ZENTRAX_POSTGRES_DSN is required.")
        from backend.app.postgres_runtime import pooled_connection
        return pooled_connection()

    @staticmethod
    def _tenant(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc

    @staticmethod
    def _actor(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("authenticated actor identity must be a UUID") from exc

    def create_request(
        self, *, tenant_id: str, incident_id: str, preview: dict[str, Any],
        requested_by: str, expires_in_seconds: int = 900,
    ) -> dict[str, Any]:
        tenant_id = self._tenant(tenant_id)
        requested_by = self._actor(requested_by)
        if not isinstance(incident_id, str) or not incident_id.strip() or len(incident_id) > 128:
            raise ValueError("incident_id is invalid")
        if not isinstance(expires_in_seconds, int) or isinstance(expires_in_seconds, bool) or not 60 <= expires_in_seconds <= 3600:
            raise ValueError("expires_in_seconds must be between 60 and 3600")
        if (
            not isinstance(preview, dict)
            or preview.get("status") != "preview_only"
            or preview.get("execution_enabled") is not False
            or preview.get("production_mutations_enabled") is not False
            or preview.get("tenant_id") != tenant_id
            or preview.get("incident_id") != incident_id
            or preview.get("requested_by") != requested_by
            or not isinstance(preview.get("evidence_refs"), list)
            or not preview.get("evidence_refs")
            or len(preview.get("evidence_refs", [])) > 100
            or any(not isinstance(ref, str) or not ref.strip() or len(ref) > 200 for ref in preview.get("evidence_refs", []))
        ):
            raise ValueError("a matching non-executable response preview with evidence references is required")
        digest = preview.get("action_digest")
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError("preview action_digest must be a lowercase SHA-256 hex digest")
        steps = preview.get("steps")
        if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
            raise ValueError("response preview steps are invalid")
        actions = [
            {
                "action": step.get("action"),
                "target_id": step.get("target_id"),
                "reason": step.get("reason"),
            }
            for step in steps
            if isinstance(step, dict)
        ]
        if len(actions) != len(steps):
            raise ValueError("response preview step schema is invalid")
        verified = build_response_preview(
            tenant_id=tenant_id,
            incident_id=incident_id,
            requested_by=requested_by,
            actions=actions,
            evidence_refs=preview["evidence_refs"],
        )
        if (
            verified["action_digest"] != digest
            or verified["steps"] != steps
            or verified["evidence_refs"] != preview["evidence_refs"]
        ):
            raise ValueError("response preview digest or step content does not match its canonical payload")
        encoded = json.dumps(preview, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 50000:
            raise ValueError("response preview exceeds the configured size limit")

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """UPDATE asi_response_approvals
                       SET status='expired', decided_at=now()
                       WHERE tenant_id=%s AND action_digest=%s AND requested_by=%s
                         AND status='pending' AND expires_at <= now()
                       RETURNING id, incident_id, action_digest""",
                    (tenant_id, digest, requested_by),
                )
                for expired_id, expired_incident, expired_digest in cursor.fetchall():
                    append_audit_event(
                        cursor,
                        tenant_id=tenant_id,
                        action="asi.response_approval_expired",
                        resource_type="asi_response_approval",
                        resource_id=str(expired_id),
                        authorization_reference=None,
                        event_data={
                            "incident_id": expired_incident,
                            "action_digest": str(expired_digest).strip(),
                            "reason": "expired_before_duplicate_request",
                        },
                        actor_user_id=None,
                    )
                cursor.execute(
                    """INSERT INTO asi_response_approvals
                       (tenant_id, incident_id, action_digest, requested_by, preview, expires_at)
                       VALUES (%s,%s,%s,%s,%s::jsonb,now() + (%s * interval '1 second'))
                       ON CONFLICT (tenant_id, action_digest, requested_by)
                       WHERE status='pending' DO NOTHING
                       RETURNING id, status, created_at, expires_at""",
                    (tenant_id, incident_id, digest, requested_by, encoded, expires_in_seconds),
                )
                row = cursor.fetchone()
                created = row is not None
                if row is None:
                    cursor.execute(
                        """SELECT id, status, created_at, expires_at
                           FROM asi_response_approvals
                           WHERE tenant_id=%s AND action_digest=%s
                             AND requested_by=%s AND status='pending'
                           FOR SHARE""",
                        (tenant_id, digest, requested_by),
                    )
                    row = cursor.fetchone()
                if row is None:
                    raise ResponseApprovalStoreError("Approval request could not be created or retrieved.")
                approval_id, status, created_at, expires_at = row
                if created:
                    append_audit_event(
                        cursor,
                        tenant_id=tenant_id,
                        action="asi.response_approval_requested",
                        resource_type="asi_response_approval",
                        resource_id=str(approval_id),
                        authorization_reference=None,
                        event_data={
                            "incident_id": incident_id,
                            "action_digest": digest,
                            "expires_in_seconds": expires_in_seconds,
                        },
                        actor_user_id=requested_by,
                    )
        return {
            "approval_id": str(approval_id),
            "incident_id": incident_id,
            "action_digest": digest,
            "requested_by": requested_by,
            "status": status,
            "created_at": created_at.isoformat(),
            "expires_at": expires_at.isoformat(),
            "created": created,
            "execution_enabled": False,
            "production_mutations_enabled": False,
        }

    def decide(
        self, *, tenant_id: str, approval_id: str, decision: str, actor_user_id: str,
    ) -> dict[str, Any]:
        tenant_id = self._tenant(tenant_id)
        actor_user_id = self._actor(actor_user_id)
        try:
            approval_uuid = str(UUID(approval_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("approval_id must be a UUID") from exc
        if decision not in {"approved", "rejected"}:
            raise ValueError("decision must be approved or rejected")

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """SELECT incident_id, action_digest, requested_by, status, expires_at,
                              (expires_at <= now()) AS is_expired
                       FROM asi_response_approvals
                       WHERE tenant_id=%s AND id=%s FOR UPDATE""",
                    (tenant_id, approval_uuid),
                )
                row = cursor.fetchone()
                if row is None:
                    raise LookupError("Approval request not found.")
                incident_id, digest, requested_by, current_status, expires_at, is_expired = row
                if current_status != "pending":
                    raise ValueError("approval request is no longer pending")
                if actor_user_id == requested_by:
                    raise PermissionError("The requester cannot approve or reject their own response plan.")
                if is_expired:
                    cursor.execute(
                        """UPDATE asi_response_approvals
                           SET status='expired', decided_at=now()
                           WHERE tenant_id=%s AND id=%s""",
                        (tenant_id, approval_uuid),
                    )
                    append_audit_event(
                        cursor,
                        tenant_id=tenant_id,
                        action="asi.response_approval_expired",
                        resource_type="asi_response_approval",
                        resource_id=approval_uuid,
                        authorization_reference=None,
                        event_data={"incident_id": incident_id, "action_digest": digest},
                        actor_user_id=None,
                    )
                    return {
                        "approval_id": approval_uuid,
                        "status": "expired",
                        "execution_enabled": False,
                        "production_mutations_enabled": False,
                    }
                cursor.execute(
                    """UPDATE asi_response_approvals
                       SET status=%s, decided_by=%s, decided_at=now()
                       WHERE tenant_id=%s AND id=%s
                       RETURNING status, decided_at""",
                    (decision, actor_user_id, tenant_id, approval_uuid),
                )
                updated = cursor.fetchone()
                append_audit_event(
                    cursor,
                    tenant_id=tenant_id,
                    action=f"asi.response_approval_{decision}",
                    resource_type="asi_response_approval",
                    resource_id=approval_uuid,
                    authorization_reference=None,
                    event_data={
                        "incident_id": incident_id,
                        "action_digest": digest,
                        "requested_by": requested_by,
                        "decided_by": actor_user_id,
                    },
                    actor_user_id=actor_user_id,
                )
        return {
            "approval_id": approval_uuid,
            "status": updated[0],
            "decided_at": updated[1].isoformat(),
            "execution_enabled": False,
            "production_mutations_enabled": False,
            "notice": "Approval records authorize no execution in this release; a separate sandbox-tested action service is required.",
        }


    def list_requests(
        self, *, tenant_id: str, status: str | None = "pending", limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List approval records for the authenticated tenant."""
        tenant_id = self._tenant(tenant_id)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        if status is not None and status not in {"pending", "approved", "rejected", "expired"}:
            raise ValueError("status is invalid")
        query = """SELECT id, incident_id, action_digest, requested_by, decided_by,
                          status, preview, created_at, expires_at, decided_at
                   FROM asi_response_approvals WHERE tenant_id=%s"""
        params: list[Any] = [tenant_id]
        if status is not None:
            query += " AND status=%s"
            params.append(status)
        if status == "pending":
            query += " AND expires_at > now()"
        query += " ORDER BY created_at DESC, id DESC LIMIT %s"
        params.append(limit)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(query, tuple(params))
                rows = cursor.fetchall()
        return [{
            "approval_id": str(row[0]),
            "incident_id": row[1],
            "action_digest": str(row[2]).strip(),
            "requested_by": row[3],
            "decided_by": row[4],
            "status": row[5],
            "preview": row[6] if isinstance(row[6], dict) else json.loads(row[6]),
            "created_at": row[7].isoformat(),
            "expires_at": row[8].isoformat(),
            "decided_at": row[9].isoformat() if row[9] else None,
            "execution_enabled": False,
            "production_mutations_enabled": False,
        } for row in rows]
