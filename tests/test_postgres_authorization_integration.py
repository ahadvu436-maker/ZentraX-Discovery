"""Real PostgreSQL integration tests; run against an ephemeral, non-superuser DB role."""
from datetime import datetime, timedelta, timezone
import os

import psycopg
import pytest

from backend.app.cloud_authorization import CloudAuthorizationGrant
from database.postgres_authorization import PostgresCloudAuthorizationRepository


DSN = os.getenv("ZENTRAX_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="ZENTRAX_POSTGRES_DSN is not configured")


def _grant(tenant_id: str, grant_id: str) -> CloudAuthorizationGrant:
    now = datetime.now(timezone.utc)
    return CloudAuthorizationGrant(
        grant_id=grant_id,
        tenant_id=tenant_id,
        authorization_reference=f"customer-approval-{grant_id}",
        provider="aws",
        credential_reference=f"vault://{tenant_id}/aws-readonly",
        approved_by="integration-test-admin",
        approved_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(hours=1),
        account_id="123456789012",
        regions=("us-east-1",),
    )


def test_real_postgres_persists_grants_and_enforces_rls_between_tenants():
    assert DSN
    with psycopg.connect(DSN) as connection:
        assert connection.execute("SELECT current_user").fetchone()[0] == "zentrax_app"
        role = connection.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        assert role == (False, False), "integration role must not bypass RLS"
        # Missing tenant context must expose no tenant-owned grant rows.
        assert connection.execute(
            "SELECT count(*) FROM cloud_authorization_grants"
        ).fetchone()[0] == 0

    repo = PostgresCloudAuthorizationRepository(dsn=DSN)
    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    grant_a = _grant(tenant_a, "integration-grant-tenant-a")
    grant_b = _grant(tenant_b, "integration-grant-tenant-b")

    repo.save(grant_a)
    repo.save(grant_b)

    assert repo.get(tenant_id=tenant_a, grant_id=grant_a.grant_id) == grant_a
    assert repo.get(tenant_id=tenant_b, grant_id=grant_b.grant_id) == grant_b
    assert repo.get(tenant_id=tenant_b, grant_id=grant_a.grant_id) is None
    assert repo.get(tenant_id=tenant_a, grant_id=grant_b.grant_id) is None

    assert repo.revoke(tenant_id=tenant_b, grant_id=grant_a.grant_id) is False
    assert repo.revoke(tenant_id=tenant_a, grant_id=grant_a.grant_id) is True
    assert repo.get(tenant_id=tenant_a, grant_id=grant_a.grant_id) is None
    assert repo.get(tenant_id=tenant_b, grant_id=grant_b.grant_id) == grant_b
