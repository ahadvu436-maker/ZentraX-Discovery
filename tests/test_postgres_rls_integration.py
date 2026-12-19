"""Live PostgreSQL integration tests for tenant RLS.

These tests use a disposable PostgreSQL instance and a non-superuser,
non-table-owner application role. They do not use mocks or SQLite.
"""
from __future__ import annotations

import os
from uuid import UUID

import psycopg
import pytest

from backend.app.persistence.postgres import (
    assert_runtime_role_is_not_superuser,
    run_migrations,
    tenant_connection,
)

ADMIN_DSN = os.getenv("ZENTRAX_DATABASE_URL")
RUNTIME_DSN = "postgresql://zentrax_test_runtime:test-only-runtime-password@localhost:5432/zentrax_test"
pytestmark = pytest.mark.skipif(
    not ADMIN_DSN,
    reason="Live PostgreSQL tests run only in the postgres-rls CI job",
)

TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"
SCAN_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SCAN_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


@pytest.fixture(scope="module", autouse=True)
def migrated_database_and_runtime_role():
    # Migrations run with the administrative CI role, never the application role.
    run_migrations()
    run_migrations()  # idempotence check

    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        # Fixed, test-only identifier and password; this database is disposable CI infrastructure.
        admin.execute(
            "CREATE ROLE zentrax_test_runtime LOGIN PASSWORD 'test-only-runtime-password'"
        )
        admin.execute("GRANT CONNECT ON DATABASE zentrax_test TO zentrax_test_runtime")
        admin.execute("GRANT USAGE ON SCHEMA public TO zentrax_test_runtime")
        admin.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON scans TO zentrax_test_runtime")
        admin.execute(
            "INSERT INTO tenants (id, name) VALUES (%s, %s), (%s, %s)",
            (TENANT_A, "Tenant A", TENANT_B, "Tenant B"),
        )
    yield
    # CI owns this ephemeral database; no customer data or credentials are used.


def test_non_superuser_runtime_role_and_tenant_row_isolation(monkeypatch):
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", RUNTIME_DSN)

    with tenant_connection(TENANT_A) as conn:
        assert_runtime_role_is_not_superuser(conn)
        role = conn.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        assert role["rolsuper"] is False
        assert role["rolbypassrls"] is False
        conn.execute(
            "INSERT INTO scans (id, tenant_id, status, authorization_reference, scope) "
            "VALUES (%s, %s, 'succeeded', 'AUTH-A', '[]'::jsonb)",
            (SCAN_A, TENANT_A),
        )

    with tenant_connection(TENANT_B) as conn:
        conn.execute(
            "INSERT INTO scans (id, tenant_id, status, authorization_reference, scope) "
            "VALUES (%s, %s, 'succeeded', 'AUTH-B', '[]'::jsonb)",
            (SCAN_B, TENANT_B),
        )
        visible = conn.execute("SELECT id FROM scans ORDER BY id").fetchall()
        assert [row["id"] for row in visible] == [UUID(SCAN_B)]

        # A cross-tenant update is filtered by RLS, not applied.
        result = conn.execute(
            "UPDATE scans SET status='failed' WHERE id=%s", (SCAN_A,)
        )
        assert result.rowcount == 0

        # A tenant cannot insert a row while claiming another tenant's ID.
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "INSERT INTO scans (id, tenant_id, status, authorization_reference, scope) "
                "VALUES (%s, %s, 'succeeded', 'FORGED', '[]'::jsonb)",
                ("cccccccc-cccc-4ccc-8ccc-cccccccccccc", TENANT_A),
            )

    with tenant_connection(TENANT_A) as conn:
        visible = conn.execute("SELECT id FROM scans ORDER BY id").fetchall()
        assert [row["id"] for row in visible] == [UUID(SCAN_A)]


def test_rls_fails_closed_without_tenant_context(monkeypatch):
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", RUNTIME_DSN)
    with psycopg.connect(RUNTIME_DSN) as conn:
        # No app.tenant_id is set. RLS must expose no tenant-owned scan rows.
        rows = conn.execute("SELECT id FROM scans").fetchall()
        assert rows == []


def test_transaction_local_tenant_context_is_cleared(monkeypatch):
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", RUNTIME_DSN)
    with psycopg.connect(RUNTIME_DSN) as conn:
        with conn.transaction():
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (TENANT_A,))
            assert conn.execute(
                "SELECT current_setting('app.tenant_id', true)"
            ).fetchone()[0] == TENANT_A
        # The transaction-local setting must not leak into the next transaction.
        value = conn.execute(
            "SELECT current_setting('app.tenant_id', true)"
        ).fetchone()[0]
        assert value in (None, "")
