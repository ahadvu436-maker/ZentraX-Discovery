"""Tenant-scoped PostgreSQL connection and migration helpers.

The application must use a non-owner PostgreSQL runtime role. Every tenant
transaction sets app.tenant_id locally so PostgreSQL RLS policies fail closed
when the tenant context is absent.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from uuid import UUID

import psycopg
from psycopg import Connection
from psycopg.rows import dict_row

_MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "database" / "migrations"


class PostgresConfigurationError(RuntimeError):
    """Raised when PostgreSQL is configured unsafely or incompletely."""


def get_database_url() -> str:
    """Return the configured PostgreSQL URL; never silently fall back to SQLite."""
    value = os.getenv("ZENTRAX_DATABASE_URL", "").strip()
    if not value:
        raise PostgresConfigurationError("ZENTRAX_DATABASE_URL is not configured")
    if not value.startswith(("postgresql://", "postgres://")):
        raise PostgresConfigurationError("ZENTRAX_DATABASE_URL must use PostgreSQL")
    return value


def normalize_tenant_id(tenant_id: str) -> str:
    """Validate and canonicalize the tenant UUID used by PostgreSQL RLS."""
    try:
        return str(UUID(tenant_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise PostgresConfigurationError("tenant_id must be a valid UUID") from exc


@contextmanager
def tenant_connection(tenant_id: str) -> Iterator[Connection]:
    """Open a transaction with a transaction-local tenant RLS context.

    set_config(..., true) is transaction-local and is cleared at transaction
    end. Connections are deliberately not shared between requests.
    """
    tenant_uuid = normalize_tenant_id(tenant_id)
    conn = psycopg.connect(get_database_url(), row_factory=dict_row)
    try:
        with conn.transaction():
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_uuid,))
            yield conn
    finally:
        conn.close()


def run_migrations() -> None:
    """Apply all ordered SQL migrations that have not yet been recorded."""
    migration_paths = sorted(_MIGRATIONS_DIR.glob("[0-9][0-9][0-9]_*.sql"))
    if not migration_paths:
        raise PostgresConfigurationError("No SQL migration files were found")

    with psycopg.connect(get_database_url(), autocommit=False) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
        )
        for migration_path in migration_paths:
            migration_name = migration_path.name
            migration_sql = migration_path.read_text(encoding="utf-8")
            if not migration_sql.strip():
                raise PostgresConfigurationError(f"Migration file is empty: {migration_name}")
            already_applied = conn.execute(
                "SELECT 1 FROM schema_migrations WHERE version = %s",
                (migration_name,),
            ).fetchone()
            if already_applied:
                continue
            # Migration files intentionally contain multi-statement SQL and DO blocks.
            conn.execute(migration_sql, prepare=False)
            conn.execute(
                "INSERT INTO schema_migrations(version) VALUES (%s)",
                (migration_name,),
            )


def assert_runtime_role_is_not_superuser(conn: Connection) -> None:
    """Require a non-superuser, non-BYPASSRLS role that owns no protected tables."""
    row = conn.execute(
        """
        SELECT r.rolsuper, r.rolbypassrls,
               EXISTS (
                   SELECT 1 FROM pg_class c
                   JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE n.nspname = current_schema()
                     AND c.relname IN
                       ('cloud_connections','authorization_records','scans','assets','dependencies','findings','audit_events','discovery_jobs','tenant_memberships','user_sessions','exposure_observations')
                     AND c.relowner = r.oid
               ) AS owns_protected_tables
        FROM pg_roles r WHERE r.rolname = current_user
        """
    ).fetchone()
    if (
        row is None
        or row["rolsuper"]
        or row["rolbypassrls"]
        or row["owns_protected_tables"]
    ):
        raise PostgresConfigurationError(
            "PostgreSQL runtime role must not be superuser, BYPASSRLS, or own protected tables"
        )
