from datetime import datetime, timedelta, timezone

import pytest

from backend.app.cloud_authorization import CloudAuthorizationGrant
from database.postgres_authorization import (
    PostgresAuthorizationStoreError,
    PostgresCloudAuthorizationRepository,
)


NOW = datetime.now(timezone.utc)


class FakeCursor:
    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, query, params=None):
        self.calls.append((query, params))

    def fetchone(self):
        query = self.calls[-1][0] if self.calls else ""
        if "SELECT event_hash" in query:
            return None
        if "SELECT clock_timestamp" in query:
            return (NOW,)
        if "RETURNING id, created_at" in query:
            return (1, NOW)
        return self.row

    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, cursor):
        self.fake_cursor = cursor

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def cursor(self):
        return self.fake_cursor


def make_grant():
    return CloudAuthorizationGrant(
        grant_id="grant-001",
        tenant_id="11111111-1111-4111-8111-111111111111",
        authorization_reference="CUSTOMER-AUTH-001",
        provider="aws",
        credential_reference="vault://tenant-a/aws-readonly",
        approved_by="customer-admin",
        approved_at=NOW - timedelta(minutes=1),
        expires_at=NOW + timedelta(hours=1),
        account_id="123456789012",
        regions=("us-east-1",),
    )


def repository_for(cursor):
    connection = FakeConnection(cursor)
    return PostgresCloudAuthorizationRepository(
        dsn="postgresql://test",
        connect_factory=lambda _dsn: connection,
    ), cursor


def test_save_validates_grant_and_sets_transaction_local_tenant():
    repo, cursor = repository_for(FakeCursor())
    repo.save(make_grant())
    assert "set_config('app.tenant_id'" in cursor.calls[0][0]
    assert cursor.calls[0][1] == ("11111111-1111-4111-8111-111111111111",)
    insert_sql, values = cursor.calls[1]
    assert "INSERT INTO cloud_authorization_grants" in insert_sql
    assert values[1] == "11111111-1111-4111-8111-111111111111"
    assert values[4] == "vault://tenant-a/aws-readonly"
    assert "access_key" not in insert_sql.lower()


def test_get_uses_tenant_filter_and_returns_validated_grant():
    grant = make_grant()
    row = (
        grant.grant_id, grant.tenant_id, grant.authorization_reference,
        grant.provider, grant.credential_reference, grant.approved_by,
        grant.approved_at, grant.expires_at, grant.account_id,
        list(grant.regions), [], [], ["inventory.read"],
    )
    repo, cursor = repository_for(FakeCursor(row))
    loaded = repo.get(tenant_id="11111111-1111-4111-8111-111111111111", grant_id="grant-001")
    assert loaded == grant
    query, params = cursor.calls[1]
    assert "tenant_id = %s" in query
    assert "revoked_at IS NULL" in query
    assert params == ("11111111-1111-4111-8111-111111111111", "grant-001")


def test_get_returns_none_for_missing_or_revoked_grant():
    repo, _ = repository_for(FakeCursor(None))
    assert repo.get(tenant_id="11111111-1111-4111-8111-111111111111", grant_id="missing") is None


def test_revoke_is_tenant_scoped_and_reports_whether_row_changed():
    repo, cursor = repository_for(FakeCursor(("grant-001", "CUSTOMER-AUTH-001")))
    assert repo.revoke(tenant_id="11111111-1111-4111-8111-111111111111", grant_id="grant-001") is True
    query, params = cursor.calls[1]
    assert "WHERE tenant_id = %s AND grant_id = %s" in query
    assert params == ("11111111-1111-4111-8111-111111111111", "grant-001")


def test_missing_postgres_dsn_fails_closed(monkeypatch):
    monkeypatch.delenv("ZENTRAX_POSTGRES_DSN", raising=False)
    repo = PostgresCloudAuthorizationRepository()
    with pytest.raises(PostgresAuthorizationStoreError, match="DSN is required"):
        repo.get(tenant_id="11111111-1111-4111-8111-111111111111", grant_id="grant-001")

def test_postgres_repository_rejects_non_uuid_tenant_before_database_access():
    repo = PostgresCloudAuthorizationRepository(
        dsn="postgresql://test",
        connect_factory=lambda _dsn: (_ for _ in ()).throw(
            AssertionError("database must not be opened for invalid tenant context")
        ),
    )
    from backend.app.cloud_authorization import CloudAuthorizationError
    with pytest.raises(CloudAuthorizationError, match="must be a UUID"):
        repo.get(tenant_id="tenant-a", grant_id="grant-001")


def test_list_returns_only_active_tenant_grants_and_sets_tenant_context():
    grant = make_grant()
    row = (
        grant.grant_id, grant.tenant_id, grant.authorization_reference,
        grant.provider, grant.credential_reference, grant.approved_by,
        grant.approved_at, grant.expires_at, grant.account_id,
        list(grant.regions), [], [], ["inventory.read"],
    )
    repo, cursor = repository_for(FakeCursor(rows=[row]))
    grants = repo.list(
        tenant_id="11111111-1111-4111-8111-111111111111", limit=25
    )
    assert grants == [grant]
    query, params = cursor.calls[1]
    assert "revoked_at IS NULL" in query
    assert "expires_at > now()" in query
    assert params == ("11111111-1111-4111-8111-111111111111", 25)


def test_list_rejects_out_of_range_limits_before_database_access():
    repo = PostgresCloudAuthorizationRepository(
        dsn="postgresql://test",
        connect_factory=lambda _dsn: (_ for _ in ()).throw(
            AssertionError("database must not be opened for invalid limit")
        ),
    )
    with pytest.raises(ValueError, match="between 1 and 200"):
        repo.list(tenant_id="11111111-1111-4111-8111-111111111111", limit=201)
