"""Tenant-scoped, read-only PostgreSQL membership lookup.

This repository deliberately exposes no membership mutation API. Role changes
must be handled by a separately authenticated administrative workflow.
"""
from __future__ import annotations

import os
from typing import Any, Callable
from uuid import UUID


class PostgresMembershipStoreError(RuntimeError):
    """Raised when membership storage is unavailable or misconfigured."""


class PostgresTenantMembershipRepository:
    def __init__(
        self, *, dsn: str | None = None,
        connect_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise PostgresMembershipStoreError("ZENTRAX_POSTGRES_DSN is required.")
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise PostgresMembershipStoreError(
                "PostgreSQL support is not installed."
            ) from exc
        return pooled_connection()

    @staticmethod
    def _tenant_id(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Tenant ID must be a UUID.") from exc

    @staticmethod
    def _user_id(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("User ID must be a UUID.") from exc

    def get_role(self, *, tenant_id: str, user_id: str) -> str | None:
        """Return a user's role only within the supplied tenant context."""
        tenant_id = self._tenant_id(tenant_id)
        user_id = self._user_id(user_id)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('app.tenant_id', %s, true)", (tenant_id,)
                )
                cursor.execute(
                    """SELECT role FROM tenant_memberships
                    WHERE tenant_id = %s AND user_id = %s AND is_active = TRUE""",
                    (tenant_id, user_id),
                )
                row = cursor.fetchone()
        return row[0] if row else None

    def list_members(self, *, tenant_id: str) -> list[dict[str, str]]:
        """List membership identifiers and roles for one tenant; no email/PII."""
        tenant_id = self._tenant_id(tenant_id)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('app.tenant_id', %s, true)", (tenant_id,)
                )
                cursor.execute(
                    """SELECT user_id::text, role FROM tenant_memberships
                    WHERE tenant_id = %s ORDER BY user_id""",
                    (tenant_id,),
                )
                rows = cursor.fetchall()
        return [{"user_id": row[0], "role": row[1]} for row in rows]

    def get_role_for_identity(
        self, *, tenant_id: str, issuer: str, subject: str
    ) -> str | None:
        """Resolve a verified OIDC (issuer, subject) pair to a tenant role.

        The caller must pass claims only after cryptographic OIDC validation.
        Identity lookup and membership lookup occur under the same tenant RLS
        context; this method never provisions users or memberships.
        """
        tenant_id = self._tenant_id(tenant_id)
        if not isinstance(issuer, str) or not issuer or len(issuer) > 2048:
            raise ValueError("OIDC issuer must be a non-empty string.")
        if not isinstance(subject, str) or not subject or len(subject) > 255:
            raise ValueError("OIDC subject must be a non-empty string of at most 255 characters.")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('app.tenant_id', %s, true)", (tenant_id,)
                )
                cursor.execute(
                    """SELECT m.role
                    FROM tenant_memberships AS m
                    JOIN users AS u ON u.id = m.user_id
                    WHERE m.tenant_id = %s
                      AND u.identity_provider = %s
                      AND u.identity_subject = %s
                      AND m.is_active = TRUE""",
                    (tenant_id, issuer, subject),
                )
                row = cursor.fetchone()
        return row[0] if row else None
