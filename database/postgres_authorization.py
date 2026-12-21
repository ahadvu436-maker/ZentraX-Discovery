"""PostgreSQL persistence for customer-approved cloud discovery grants.

This repository stores authorization metadata and opaque credential references only.
It never stores cloud access keys, tokens, SDK clients, or raw credentials.
Every operation sets transaction-local tenant context and relies on PostgreSQL RLS.
"""
from __future__ import annotations

import os
from uuid import UUID
from typing import Any, Callable

from backend.app.cloud_authorization import (
    CloudAuthorizationError,
    CloudAuthorizationGrant,
)
from backend.app.postgres_audit_chain import append_audit_event


class PostgresAuthorizationStoreError(RuntimeError):
    """Raised when durable authorization storage is unavailable or misconfigured."""


_COLUMNS = """
grant_id, tenant_id, authorization_reference, provider, credential_reference,
approved_by, approved_at, expires_at, account_id, regions, subscription_ids,
project_ids, allowed_actions
"""


class PostgresCloudAuthorizationRepository:
    """Tenant-scoped grant store. Supply a connection factory for tests."""

    def __init__(
        self,
        *,
        dsn: str | None = None,
        connect_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise PostgresAuthorizationStoreError(
                "ZENTRAX_POSTGRES_DSN is required for durable cloud authorization storage."
            )
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise PostgresAuthorizationStoreError(
                "PostgreSQL support is not installed; install the project requirements."
            ) from exc
        return pooled_connection()

    @staticmethod
    def _normalize_tenant_id(tenant_id: str) -> str:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise CloudAuthorizationError("An authenticated tenant context is required.")
        try:
            return str(UUID(tenant_id))
        except (ValueError, AttributeError) as exc:
            raise CloudAuthorizationError(
                "PostgreSQL tenant context must be a UUID."
            ) from exc

    @classmethod
    def _set_tenant(cls, cursor: Any, tenant_id: str) -> str:
        normalized_tenant_id = cls._normalize_tenant_id(tenant_id)
        cursor.execute(
            "SELECT set_config('app.tenant_id', %s, true)",
            (normalized_tenant_id,),
        )
        return normalized_tenant_id

    @staticmethod
    def _to_grant(row: tuple[Any, ...]) -> CloudAuthorizationGrant:
        return CloudAuthorizationGrant(
            grant_id=row[0],
            tenant_id=str(row[1]),
            authorization_reference=row[2],
            provider=row[3],
            credential_reference=row[4],
            approved_by=row[5],
            approved_at=row[6],
            expires_at=row[7],
            account_id=row[8],
            regions=tuple(row[9] or ()),
            subscription_ids=tuple(row[10] or ()),
            project_ids=tuple(row[11] or ()),
            allowed_actions=tuple(row[12] or ()),
        )

    def save(self, grant: CloudAuthorizationGrant, *, actor_user_id: str | None = None) -> None:
        """Persist a validated grant. Existing IDs are never silently overwritten."""
        grant.validate()
        tenant_id = self._normalize_tenant_id(grant.tenant_id)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                self._set_tenant(cursor, tenant_id)
                cursor.execute(
                    """
                    INSERT INTO cloud_authorization_grants (
                        grant_id, tenant_id, authorization_reference, provider,
                        credential_reference, approved_by, approved_at, expires_at,
                        account_id, regions, subscription_ids, project_ids, allowed_actions
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        grant.grant_id, tenant_id, grant.authorization_reference,
                        grant.provider, grant.credential_reference, grant.approved_by,
                        grant.approved_at, grant.expires_at, grant.account_id,
                        list(grant.regions), list(grant.subscription_ids),
                        list(grant.project_ids), list(grant.allowed_actions),
                    ),
                )
                append_audit_event(
                    cursor, tenant_id=tenant_id, actor_user_id=actor_user_id,
                    action="cloud_authorization.grant_created",
                    resource_type="cloud_authorization_grant",
                    resource_id=grant.grant_id,
                    authorization_reference=grant.authorization_reference,
                    event_data={
                        "provider": grant.provider,
                        "approved_by": grant.approved_by,
                        "approved_at": grant.approved_at.isoformat(),
                        "expires_at": grant.expires_at.isoformat(),
                        "scope": {
                            "account_id": grant.account_id,
                            "regions": list(grant.regions),
                            "subscription_ids": list(grant.subscription_ids),
                            "project_ids": list(grant.project_ids),
                        },
                    },
                )

    def get(self, *, tenant_id: str, grant_id: str) -> CloudAuthorizationGrant | None:
        """Return an active, unexpired grant visible to the authenticated tenant."""
        if not isinstance(grant_id, str) or not grant_id.strip():
            raise CloudAuthorizationError("A grant identifier is required.")
        tenant_id = self._normalize_tenant_id(tenant_id)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                self._set_tenant(cursor, tenant_id)
                cursor.execute(
                    f"SELECT {_COLUMNS} FROM cloud_authorization_grants "
                    "WHERE tenant_id = %s AND grant_id = %s "
                    "AND revoked_at IS NULL AND expires_at > now()",
                    (tenant_id, grant_id),
                )
                row = cursor.fetchone()
        if row is None:
            return None
        grant = self._to_grant(row)
        grant.validate()
        return grant

    def list(self, *, tenant_id: str, limit: int = 100) -> list[CloudAuthorizationGrant]:
        """List unrevoked, unexpired grants for one tenant."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("Grant limit must be between 1 and 200.")
        tenant_id = self._normalize_tenant_id(tenant_id)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                self._set_tenant(cursor, tenant_id)
                cursor.execute(
                    f"SELECT {_COLUMNS} FROM cloud_authorization_grants "
                    "WHERE tenant_id=%s AND revoked_at IS NULL AND expires_at > now() "
                    "ORDER BY created_at DESC LIMIT %s",
                    (tenant_id, limit),
                )
                rows = cursor.fetchall()
        grants = [self._to_grant(row) for row in rows]
        for grant in grants:
            grant.validate()
        return grants

    def revoke(self, *, tenant_id: str, grant_id: str, actor_user_id: str | None = None) -> bool:
        """Revoke only a grant owned by this tenant; repeated revocation is harmless."""
        if not isinstance(grant_id, str) or not grant_id.strip():
            raise CloudAuthorizationError("A grant identifier is required.")
        tenant_id = self._normalize_tenant_id(tenant_id)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                self._set_tenant(cursor, tenant_id)
                cursor.execute(
                    """
                    UPDATE cloud_authorization_grants
                    SET revoked_at = now()
                    WHERE tenant_id = %s AND grant_id = %s AND revoked_at IS NULL
                    RETURNING grant_id, authorization_reference
                    """,
                    (tenant_id, grant_id),
                )
                row = cursor.fetchone()
                if row is not None:
                    append_audit_event(
                        cursor, tenant_id=tenant_id, actor_user_id=actor_user_id,
                        action="cloud_authorization.grant_revoked",
                        resource_type="cloud_authorization_grant",
                        resource_id=grant_id,
                        authorization_reference=row[1],
                        event_data={},
                    )
                return row is not None
