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
ASSET_A = "aaaaaaaa-1111-4111-8111-111111111111"
ASSET_B = "bbbbbbbb-2222-4222-8222-222222222222"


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
        admin.execute("GRANT SELECT ON users, tenant_memberships TO zentrax_test_runtime")
        admin.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON "
            "cloud_connections, scans, assets, dependencies, findings, audit_events, discovery_jobs, user_sessions "
            "TO zentrax_test_runtime"
        )
        admin.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO zentrax_test_runtime")
        admin.execute(
            "INSERT INTO tenants (id, name) VALUES (%s, %s), (%s, %s)",
            (TENANT_A, "Tenant A", TENANT_B, "Tenant B"),
        )
        admin.execute(
            """INSERT INTO users (id,email,display_name,identity_provider,identity_subject)
               VALUES ('33333333-3333-4333-8333-333333333333',
                       'user-a@example.test','User A','https://idp.example.test','subject-a')"""
        )
        admin.execute(
            """INSERT INTO tenant_memberships (tenant_id,user_id,role)
               VALUES (%s,'33333333-3333-4333-8333-333333333333','owner')""",
            (TENANT_A,),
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
        conn.execute(
            """INSERT INTO assets
               (id, tenant_id, scan_id, provider, external_id, asset_type, name)
               VALUES (%s, %s, %s, 'demo', 'asset-a', 'compute', 'tenant-a-asset')""",
            (ASSET_A, TENANT_A, SCAN_A),
        )

    with tenant_connection(TENANT_B) as conn:
        conn.execute(
            "INSERT INTO scans (id, tenant_id, status, authorization_reference, scope) "
            "VALUES (%s, %s, 'succeeded', 'AUTH-B', '[]'::jsonb)",
            (SCAN_B, TENANT_B),
        )
        conn.execute(
            """INSERT INTO assets
               (id, tenant_id, scan_id, provider, external_id, asset_type, name)
               VALUES (%s, %s, %s, 'demo', 'asset-b', 'compute', 'tenant-b-asset')""",
            (ASSET_B, TENANT_B, SCAN_B),
        )
        # Even with valid RLS context, composite foreign keys prevent
        # cross-tenant/cross-scan references hidden behind FK checks.
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            with conn.transaction():
                conn.execute(
                    """INSERT INTO dependencies
                       (tenant_id, scan_id, source_asset_id, target_asset_id, relation, evidence)
                       VALUES (%s, %s, %s, %s, 'depends_on', '{}'::jsonb)""",
                    (TENANT_B, SCAN_B, ASSET_A, ASSET_B),
                )
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            with conn.transaction():
                conn.execute(
                    """INSERT INTO findings
                       (tenant_id, scan_id, asset_id, severity, code, message, evidence)
                       VALUES (%s, %s, %s, 'high', 'FORGED', 'cross-tenant asset', '{}'::jsonb)""",
                    (TENANT_B, SCAN_B, ASSET_A),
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
        visible_ids = {row["id"] for row in visible}
        assert UUID(SCAN_A) in visible_ids
        assert UUID(SCAN_B) not in visible_ids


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



def test_fastapi_scan_endpoints_use_postgres_repository(monkeypatch):
    """Exercise API create/read/report routes against the live RLS database."""
    import hashlib
    import json

    from fastapi.testclient import TestClient

    api_key = "test-only-tenant-a-api-key"
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", RUNTIME_DSN)
    monkeypatch.setenv(
        "ZENTRAX_TENANT_API_KEY_HASHES",
        json.dumps({hashlib.sha256(api_key.encode()).hexdigest(): TENANT_A}),
    )
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({TENANT_A: "owner"}))

    from backend.app.main import app

    with TestClient(app) as client:
        headers = {"X-API-Key": api_key}
        created = client.post(
            "/api/v1/scans",
            headers=headers,
            json={"authorization_reference": "AUTH-API-TEST", "scope": ["test-project"]},
        )
        assert created.status_code == 200, created.text
        scan_id = created.json()["scan_id"]

        scans = client.get("/api/v1/scans", headers=headers)
        assert scans.status_code == 200
        assert any(item["scan_id"] == scan_id for item in scans.json())

        assets = client.get(f"/api/v1/scans/{scan_id}/assets", headers=headers)
        assert assets.status_code == 200
        assert len(assets.json()) == 4

        dependencies = client.get(f"/api/v1/scans/{scan_id}/dependencies", headers=headers)
        assert dependencies.status_code == 200
        assert len(dependencies.json()) == 3

        findings = client.get(f"/api/v1/scans/{scan_id}/findings", headers=headers)
        assert findings.status_code == 200
        assert len(findings.json()) == 2

        report = client.get(f"/api/v1/scans/{scan_id}/report", headers=headers)
        assert report.status_code == 200
        assert report.json()["summary"]["asset_count"] == 4

        audit = client.get("/api/v1/audit", headers=headers)
        assert audit.status_code == 200
        assert any(item["resource_id"] == scan_id for item in audit.json())

        # A second tenant cannot read the first tenant's scan.
        key_b = "test-only-tenant-b-api-key"
        monkeypatch.setenv(
            "ZENTRAX_TENANT_API_KEY_HASHES",
            json.dumps({
                hashlib.sha256(api_key.encode()).hexdigest(): TENANT_A,
                hashlib.sha256(key_b.encode()).hexdigest(): TENANT_B,
            }),
        )
        hidden = client.get(
            f"/api/v1/scans/{scan_id}", headers={"X-API-Key": key_b}
        )
        assert hidden.status_code == 404



def test_postgres_durable_queue_has_atomic_leases_and_tenant_isolation(monkeypatch):
    from backend.app.jobs.postgres_queue import (
        PostgresJobQueueError, cancel, claim, enqueue, finish, heartbeat,
    )

    monkeypatch.setenv("ZENTRAX_DATABASE_URL", RUNTIME_DSN)
    job_id = enqueue(
        tenant_id=TENANT_A, job_type="test_scan",
        payload={"provider": "demo", "scope": ["test-only"]}, max_attempts=2,
    )

    # A different tenant cannot see or claim the queued job.
    assert claim(tenant_id=TENANT_B, worker_id="worker-b") is None
    job = claim(tenant_id=TENANT_A, worker_id="worker-a", lease_seconds=30)
    assert job is not None
    assert job["id"] == job_id
    assert job["tenant_id"] == TENANT_A
    assert job["payload"] == {"provider": "demo", "scope": ["test-only"]}
    assert job["attempts"] == 1

    # Tenant and worker identity are both required for lease operations.
    with pytest.raises(PostgresJobQueueError):
        heartbeat(tenant_id=TENANT_B, job_id=job_id, worker_id="worker-a")
    with pytest.raises(PostgresJobQueueError):
        finish(tenant_id=TENANT_A, job_id=job_id, worker_id="worker-b", success=True)

    heartbeat(tenant_id=TENANT_A, job_id=job_id, worker_id="worker-a", lease_seconds=30)
    finish(tenant_id=TENANT_A, job_id=job_id, worker_id="worker-a", success=True)
    assert claim(tenant_id=TENANT_A, worker_id="worker-a") is None

    queued_id = enqueue(tenant_id=TENANT_A, job_type="cancel_test", payload={})
    cancel(tenant_id=TENANT_A, job_id=queued_id)
    with pytest.raises(PostgresJobQueueError):
        cancel(tenant_id=TENANT_A, job_id=queued_id)

    # RLS must hide queue records when no tenant context is established.
    with psycopg.connect(RUNTIME_DSN) as conn:
        assert conn.execute("SELECT id FROM discovery_jobs").fetchall() == []



def test_browser_sessions_are_tenant_scoped_and_revocable(monkeypatch):
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", RUNTIME_DSN)
    session_id = "44444444-4444-4444-8444-444444444444"
    user_id = "33333333-3333-4333-8333-333333333333"
    expires = "2030-01-01T00:00:00+00:00"
    with tenant_connection(TENANT_A) as conn:
        conn.execute(
            "INSERT INTO user_sessions (id,tenant_id,user_id,expires_at) VALUES (%s,%s,%s,%s)",
            (session_id, TENANT_A, user_id, expires),
        )
        assert conn.execute(
            "SELECT id FROM user_sessions WHERE id=%s", (session_id,)
        ).fetchone() is not None
    with tenant_connection(TENANT_B) as conn:
        assert conn.execute(
            "SELECT id FROM user_sessions WHERE id=%s", (session_id,)
        ).fetchone() is None
        assert conn.execute(
            "UPDATE user_sessions SET revoked_at=now() WHERE id=%s", (session_id,)
        ).rowcount == 0
    with tenant_connection(TENANT_A) as conn:
        conn.execute(
            "UPDATE user_sessions SET revoked_at=now() WHERE id=%s", (session_id,)
        )
        assert conn.execute(
            "SELECT revoked_at FROM user_sessions WHERE id=%s", (session_id,)
        ).fetchone()["revoked_at"] is not None
    with psycopg.connect(RUNTIME_DSN) as conn:
        assert conn.execute(
            "SELECT id FROM user_sessions WHERE id=%s", (session_id,)
        ).fetchall() == []



def test_postgres_queue_rejects_stale_worker_after_lease_expiry(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from backend.app.jobs.postgres_queue import (
        PostgresJobQueueError, claim, enqueue, finish, heartbeat,
    )
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", RUNTIME_DSN)
    job_id = enqueue(
        tenant_id=TENANT_A, job_type="lease_expiry_test", payload={}, max_attempts=2,
    )
    job = claim(tenant_id=TENANT_A, worker_id="stale-worker", lease_seconds=30)
    assert job["id"] == job_id
    with tenant_connection(TENANT_A) as conn:
        conn.execute(
            "UPDATE discovery_jobs SET lease_expires_at=%s WHERE id=%s",
            (datetime.now(timezone.utc) - timedelta(seconds=1), job_id),
        )
    with pytest.raises(PostgresJobQueueError):
        heartbeat(tenant_id=TENANT_A, job_id=job_id, worker_id="stale-worker")
    with pytest.raises(PostgresJobQueueError):
        finish(tenant_id=TENANT_A, job_id=job_id, worker_id="stale-worker", success=True)
    recovered = claim(tenant_id=TENANT_A, worker_id="replacement-worker", lease_seconds=30)
    assert recovered["id"] == job_id
    assert recovered["attempts"] == 2
