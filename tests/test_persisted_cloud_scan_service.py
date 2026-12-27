from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from backend.app.cloud_authorization import (
    CloudAuthorizationError,
    CloudAuthorizationGrant,
    ResolvedCloudCredential,
)
from backend.app.cloud_scan_service import run_persisted_authorized_cloud_discovery


class FakeRepository:
    def __init__(self, grant):
        self.grant = grant
        self.calls = []

    def get(self, *, tenant_id, grant_id):
        self.calls.append((tenant_id, grant_id))
        return self.grant


class FakeResolver:
    def __init__(self):
        self.calls = []

    def resolve(self, *, tenant_id, provider, credential_reference):
        self.calls.append((tenant_id, provider, credential_reference))
        return ResolvedCloudCredential(client=FakeGcpClient())


class FakeGcpClient:
    def search_all_resources(self, request, **_kwargs):
        return iter([])


def make_grant(tenant_id):
    now = datetime.now(timezone.utc)
    return CloudAuthorizationGrant(
        grant_id="persisted-grant-001",
        tenant_id=tenant_id,
        authorization_reference="CUSTOMER-APPROVAL-001",
        provider="gcp",
        credential_reference="vault://tenant/gcp-readonly",
        approved_by="customer-admin",
        approved_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(hours=1),
        project_ids=("zentrax-test-project",),
        allowed_actions=("inventory.read",),
    )


def test_persisted_grant_is_loaded_for_authenticated_tenant_before_discovery():
    tenant_id = str(uuid4())
    grant = make_grant(tenant_id)
    repository = FakeRepository(grant)
    resolver = FakeResolver()

    result = run_persisted_authorized_cloud_discovery(
        tenant_id=tenant_id,
        grant_id=grant.grant_id,
        authorization_repository=repository,
        credential_resolver=resolver,
        provider="gcp",
        project_ids=("zentrax-test-project",),
    )

    assert repository.calls == [(tenant_id, grant.grant_id)]
    assert resolver.calls == [(tenant_id, "gcp", grant.credential_reference)]
    assert result["read_only"] is True
    assert result["authorization"]["grant_id"] == grant.grant_id


def test_missing_persisted_grant_fails_before_credential_resolution():
    tenant_id = str(uuid4())
    repository = FakeRepository(None)
    resolver = FakeResolver()

    with pytest.raises(CloudAuthorizationError, match="No active authorization grant"):
        run_persisted_authorized_cloud_discovery(
            tenant_id=tenant_id,
            grant_id="missing-grant",
            authorization_repository=repository,
            credential_resolver=resolver,
            provider="gcp",
            project_ids=("zentrax-test-project",),
        )

    assert repository.calls == [(tenant_id, "missing-grant")]
    assert resolver.calls == []


def test_invalid_repository_result_fails_closed():
    tenant_id = str(uuid4())
    repository = FakeRepository({"grant_id": "untrusted"})
    resolver = FakeResolver()

    with pytest.raises(CloudAuthorizationError, match="invalid grant"):
        run_persisted_authorized_cloud_discovery(
            tenant_id=tenant_id,
            grant_id="untrusted",
            authorization_repository=repository,
            credential_resolver=resolver,
            provider="gcp",
            project_ids=("zentrax-test-project",),
        )

    assert resolver.calls == []
