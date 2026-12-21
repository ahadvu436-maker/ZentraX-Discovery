"""Real PostgreSQL integration tests; run against an ephemeral, non-superuser DB role."""
from datetime import datetime, timedelta, timezone
import os

import psycopg
import pytest

from backend.app.cloud_authorization import CloudAuthorizationGrant
from database.postgres_authorization import PostgresCloudAuthorizationRepository


DSN = os.getenv("ZENTRAX_POSTGRES_DSN")
ADMIN_DSN = os.getenv("POSTGRES_ADMIN_DSN")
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
    assert repo.list(tenant_id=tenant_a) == []
    assert [grant.grant_id for grant in repo.list(tenant_id=tenant_b)] == [grant_b.grant_id]

    from backend.app.postgres_audit_chain import PostgresAuditChainRepository
    audit = PostgresAuditChainRepository(dsn=DSN)
    assert audit.verify(tenant_id=tenant_a)["checked_events"] == 2
    assert audit.verify(tenant_id=tenant_b)["checked_events"] == 1


def test_real_postgres_persists_scan_assets_with_tenant_row_level_isolation():
    from backend.app.postgres_scan_repository import PostgresCloudScanRepository

    store = PostgresCloudScanRepository(dsn=DSN)
    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    saved = store.save_completed_scan(
        tenant_id=tenant_a,
        authorization_reference="customer-approved-scan-001",
        provider="aws",
        scope={"account_id": "123456789012", "regions": ["us-east-1"]},
        result={
            "assets": [{
                "resource_id": "arn:aws:ec2:us-east-1:123456789012:instance/i-test",
                "asset_type": "compute_instance",
                "name": "integration-instance",
                "region": "us-east-1",
                "observed": {"state": "running"},
                "evidence_source": "ec2.describe_instances",
            }],
            "collection_errors": [],
            "limitations": ["Integration fixture only."],
        },
    )
    assert saved["status"] == "succeeded"
    assert saved["assets_discovered"] == 1

    with psycopg.connect(DSN) as connection:
        # No tenant context cannot read any scan or asset rows.
        assert connection.execute("SELECT count(*) FROM scans").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM assets").fetchone()[0] == 0

        connection.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_a,))
        own = connection.execute(
            "SELECT id, status FROM scans WHERE id = %s", (saved["scan_id"],)
        ).fetchone()
        own_asset = connection.execute(
            "SELECT name, provider FROM assets WHERE scan_id = %s", (saved["scan_id"],)
        ).fetchone()
        assert (str(own[0]), own[1]) == (saved["scan_id"], "succeeded")
        assert own_asset == ("integration-instance", "aws")

        connection.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_b,))
        assert connection.execute(
            "SELECT count(*) FROM scans WHERE id = %s", (saved["scan_id"],)
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT count(*) FROM assets WHERE scan_id = %s", (saved["scan_id"],)
        ).fetchone()[0] == 0


def test_real_postgres_cloud_job_queue_is_durable_and_tenant_scoped():
    from backend.app.postgres_cloud_jobs import PostgresCloudJobRepository

    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    jobs = PostgresCloudJobRepository(dsn=DSN)
    with psycopg.connect(DSN) as connection:
        assert connection.execute("SELECT count(*) FROM cloud_discovery_jobs").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 0
    queued = jobs.enqueue(
        tenant_id=tenant_a,
        grant_id="integration-grant-queue-a",
        authorization_reference="customer-approved-queue-test",
        provider="aws",
        scope={"account_id": "123456789012", "regions": ["us-east-1"]},
    )
    assert queued["status"] == "queued"
    assert jobs.get(tenant_id=tenant_a, job_id=queued["job_id"])["status"] == "queued"
    assert jobs.get(tenant_id=tenant_b, job_id=queued["job_id"]) is None

    claimed = jobs.claim_next(tenant_id=tenant_a, worker_id="integration-worker-a")
    assert claimed is not None
    assert claimed["job_id"] == queued["job_id"]
    assert claimed["attempts"] == 1
    assert jobs.get(tenant_id=tenant_a, job_id=queued["job_id"])["status"] == "running"

    jobs.fail(
        tenant_id=tenant_a, job_id=queued["job_id"], scan_id=queued["scan_id"],
        error_code="integration_retry", retry=True, worker_id="integration-worker-a",
    )
    retry_state = jobs.get(tenant_id=tenant_a, job_id=queued["job_id"])
    assert retry_state["status"] == "queued"
    assert retry_state["last_error"] == "integration_retry"
    assert jobs.get(tenant_id=tenant_b, job_id=queued["job_id"]) is None

    from backend.app.postgres_audit_chain import PostgresAuditChainRepository
    audit = PostgresAuditChainRepository(dsn=DSN)
    verified = audit.verify(tenant_id=tenant_a)
    assert verified["valid"] is True
    assert verified["checked_events"] == 5
    events = audit.list_events(tenant_id=tenant_a)
    assert [event["action"] for event in events] == [
        "cloud_discovery.job_retry_scheduled",
        "cloud_discovery.job_started",
        "cloud_discovery.job_queued",
        "cloud_authorization.grant_revoked",
        "cloud_authorization.grant_created",
    ]
    assert audit.verify(tenant_id=tenant_b)["checked_events"] == 1

    with psycopg.connect(DSN) as connection:
        # No tenant context cannot read audit rows.
        assert connection.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 0

    # Use the migration/admin role to prove the database trigger rejects mutation,
    # independently of the runtime role's missing UPDATE/DELETE privileges.
    with psycopg.connect(ADMIN_DSN or DSN) as connection:
        connection.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_a,))
        with pytest.raises(psycopg.Error, match="append-only"):
            connection.execute(
                "UPDATE audit_events SET action='tampered' WHERE tenant_id=%s",
                (tenant_a,),
            )
        connection.rollback()
        connection.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_a,))
        with pytest.raises(psycopg.Error, match="append-only"):
            connection.execute(
                "DELETE FROM audit_events WHERE tenant_id=%s",
                (tenant_a,),
            )



def test_real_postgres_external_audit_anchor_registry_is_tenant_scoped():
    from datetime import timedelta
    from backend.app.audit_anchor import PostgresAuditAnchorRepository
    from backend.app.postgres_audit_chain import append_audit_event

    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    with psycopg.connect(DSN) as connection:
        assert connection.execute("SELECT count(*) FROM audit_external_anchors").fetchone()[0] == 0
        with connection.cursor() as cursor:
            cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_a,))
            event = append_audit_event(
                cursor, tenant_id=tenant_a, action="integration.anchor_test",
                resource_type="test", resource_id="external-anchor-test",
                authorization_reference="customer-approved-integration-test",
                event_data={"test": True},
            )

    repo = PostgresAuditAnchorRepository(dsn=DSN)
    head = {
        "event_id": event["id"], "event_hash": event["event_hash"],
        "previous_hash": event["previous_hash"], "created_at": event["created_at"],
    }
    saved = repo.save_anchor(
        tenant_id=tenant_a, head=head,
        stored={
            "bucket": "integration-immutable-bucket",
            "key": f"zentrax-audit/v1/{tenant_a}/{event['id']}/{event['event_hash']}.json",
            "version_id": "integration-version-1",
            "etag": '"integration-etag"',
            "retention_until": datetime.now(timezone.utc) + timedelta(days=365),
        },
    )
    assert saved["anchor_id"]
    assert repo.list_anchors(tenant_id=tenant_a)[0]["event_hash"] == event["event_hash"]
    assert repo.list_anchors(tenant_id=tenant_b) == []

    with psycopg.connect(DSN) as connection:
        assert connection.execute("SELECT count(*) FROM audit_external_anchors").fetchone()[0] == 0


def test_real_postgres_tenant_memberships_are_row_level_isolated():
    from uuid import uuid4

    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    user_a, user_b = str(uuid4()), str(uuid4())

    from database.postgres_memberships import PostgresTenantMembershipRepository

    membership_repo = PostgresTenantMembershipRepository(dsn=DSN)

    # Seed identity and membership records with the migration/admin connection.
    with psycopg.connect(ADMIN_DSN or DSN) as connection:
        connection.execute(
            """INSERT INTO users
            (id, email, display_name, identity_provider, identity_subject)
            VALUES (%s, %s, %s, %s, %s), (%s, %s, %s, %s, %s)""",
            (
                user_a, f"{user_a}@membership.test", "Tenant A Analyst",
                "https://idp.example", "subject-tenant-a",
                user_b, f"{user_b}@membership.test", "Tenant B Viewer",
                "https://idp.example", "subject-tenant-b",
            ),
        )
        connection.execute(
            "INSERT INTO tenant_memberships (tenant_id, user_id, role) VALUES (%s, %s, %s), (%s, %s, %s)",
            (tenant_a, user_a, "analyst", tenant_b, user_b, "viewer"),
        )

    with psycopg.connect(DSN) as connection:
        # Missing tenant context must reveal no membership records.
        assert connection.execute(
            "SELECT count(*) FROM tenant_memberships"
        ).fetchone()[0] == 0

        connection.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_a,))
        rows_a = connection.execute(
            "SELECT user_id::text, role FROM tenant_memberships"
        ).fetchall()
        assert rows_a == [(user_a, "analyst")]

        connection.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_b,))
        rows_b = connection.execute(
            "SELECT user_id::text, role FROM tenant_memberships"
        ).fetchall()
        assert rows_b == [(user_b, "viewer")]

        # The runtime role can read memberships but cannot mutate role assignments.
        with pytest.raises(psycopg.Error):
            connection.execute(
                "UPDATE tenant_memberships SET role='owner' WHERE tenant_id=%s",
                (tenant_b,),
            )

    # Repository lookups must apply tenant context and never disclose another
    # tenant's role or membership identifiers.
    assert membership_repo.get_role(tenant_id=tenant_a, user_id=user_a) == "analyst"
    assert membership_repo.get_role(tenant_id=tenant_a, user_id=user_b) is None
    assert membership_repo.get_role(tenant_id=tenant_b, user_id=user_b) == "viewer"
    assert membership_repo.get_role(tenant_id=tenant_b, user_id=user_a) is None
    # Verified OIDC issuer/subject pairs resolve only inside their tenant.
    assert membership_repo.get_role_for_identity(
        tenant_id=tenant_a, issuer="https://idp.example", subject="subject-tenant-a"
    ) == "analyst"
    assert membership_repo.get_role_for_identity(
        tenant_id=tenant_a, issuer="https://idp.example", subject="subject-tenant-b"
    ) is None
    assert membership_repo.get_role_for_identity(
        tenant_id=tenant_b, issuer="https://idp.example", subject="subject-tenant-a"
    ) is None
    assert membership_repo.get_role_for_identity(
        tenant_id=tenant_b, issuer="https://other-idp.example", subject="subject-tenant-b"
    ) is None
    assert membership_repo.list_members(tenant_id=tenant_a) == [
        {"user_id": user_a, "role": "analyst"}
    ]
    assert membership_repo.list_members(tenant_id=tenant_b) == [
        {"user_id": user_b, "role": "viewer"}
    ]


def test_real_postgres_reclaims_worker_job_after_expired_lease():
    """A worker process crash is modeled by expiring its persisted heartbeat lease."""
    from backend.app.postgres_cloud_jobs import PostgresCloudJobRepository

    tenant_id = "11111111-1111-4111-8111-111111111111"
    jobs = PostgresCloudJobRepository(dsn=DSN)
    queued = jobs.enqueue(
        tenant_id=tenant_id,
        grant_id="worker-crash-recovery-test",
        authorization_reference="CI-WORKER-RECOVERY",
        provider="aws",
        scope={"account_id": "123456789012", "regions": ["us-east-1"]},
        max_attempts=3,
    )
    try:
        first_claim = jobs.claim_next(tenant_id=tenant_id, worker_id="ci-worker-before-crash")
        assert first_claim is not None
        assert first_claim["job_id"] == queued["job_id"]
        assert first_claim["attempts"] == 1

        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute(
                """UPDATE cloud_discovery_jobs
                   SET locked_at=now() - interval '11 minutes'
                   WHERE id=%s""",
                (queued["job_id"],),
            )

        recovered = jobs.claim_next(tenant_id=tenant_id, worker_id="ci-worker-after-restart")
        assert recovered is not None
        assert recovered["job_id"] == queued["job_id"]
        assert recovered["attempts"] == 2

        state = jobs.get(tenant_id=tenant_id, job_id=queued["job_id"])
        assert state is not None
        assert state["status"] == "running"
        assert state["attempts"] == 2
    finally:
        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute("DELETE FROM scans WHERE id=%s", (queued["scan_id"],))


def test_real_postgres_membership_deactivation_revokes_existing_sessions_atomically():
    if not ADMIN_DSN:
        pytest.skip("POSTGRES_ADMIN_DSN is required for membership lifecycle integration")
    import uuid

    tenant_id, owner_id, member_id = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    owner_email = f"owner-{owner_id}@integration.invalid"
    member_email = f"member-{member_id}@integration.invalid"
    token_hash = f"deactivation-session-{member_id}"
    try:
        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute("INSERT INTO tenants(id,name) VALUES (%s,%s)", (tenant_id, "deactivation-test"))
            admin.execute(
                """INSERT INTO users(id,email,display_name,identity_provider,identity_subject)
                   VALUES (%s,%s,%s,%s,%s),(%s,%s,%s,%s,%s)""",
                (owner_id, owner_email, "Owner", "https://idp.integration.invalid", "owner-sub",
                 member_id, member_email, "Member", "https://idp.integration.invalid", "member-sub"),
            )
            admin.execute(
                "INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES (%s,%s,'owner'),(%s,%s,'viewer')",
                (tenant_id, owner_id, tenant_id, member_id),
            )

        with psycopg.connect(DSN) as runtime:
            runtime.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            runtime.execute(
                "INSERT INTO auth_sessions(token_hash,tenant_id,user_id,expires_at) VALUES (%s,%s,%s,now()+interval '1 hour')",
                (token_hash, tenant_id, member_id),
            )
            runtime.execute(
                "SELECT set_tenant_membership_active(%s,%s,FALSE)",
                (tenant_id, member_id),
            )
            assert runtime.execute(
                "SELECT is_active FROM tenant_memberships WHERE tenant_id=%s AND user_id=%s",
                (tenant_id, member_id),
            ).fetchone()[0] is False
            assert runtime.execute(
                "SELECT count(*) FROM auth_sessions WHERE tenant_id=%s AND user_id=%s",
                (tenant_id, member_id),
            ).fetchone()[0] == 0

            # A deactivated member cannot be restored to an authenticated session
            # merely by retaining or replaying the previously issued cookie.
            assert runtime.execute(
                """SELECT count(*) FROM auth_sessions s
                   JOIN tenant_memberships m ON m.tenant_id=s.tenant_id AND m.user_id=s.user_id
                   WHERE s.token_hash=%s AND m.is_active=TRUE""",
                (token_hash,),
            ).fetchone()[0] == 0

        from database.postgres_memberships import PostgresTenantMembershipRepository
        memberships = PostgresTenantMembershipRepository(dsn=DSN)
        assert memberships.get_role(tenant_id=tenant_id, user_id=member_id) is None
        assert memberships.get_role_for_identity(
            tenant_id=tenant_id, issuer="https://idp.integration.invalid",
            subject="member-sub",
        ) is None
    finally:
        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute("DELETE FROM tenants WHERE id=%s", (tenant_id,))
            admin.execute("DELETE FROM users WHERE id IN (%s,%s)", (owner_id, member_id))
