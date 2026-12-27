from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from backend.app.cloud_authorization import (
    CloudAuthorizationError,
    CloudAuthorizationGrant,
    ResolvedCloudCredential,
)
from backend.app.cloud_scan_service import run_authorized_cloud_discovery


NOW = datetime.now(timezone.utc)


class FakeResolver:
    def __init__(self, resolved):
        self.resolved = resolved
        self.calls = []

    def resolve(self, *, tenant_id, provider, credential_reference):
        self.calls.append((tenant_id, provider, credential_reference))
        return self.resolved


class EmptyPaginator:
    def paginate(self, **kwargs):
        return iter([])


class FakeAwsClient:
    def get_paginator(self, operation):
        return EmptyPaginator()
    def list_buckets(self):
        return {"Buckets": []}
    def get_caller_identity(self):
        return {"Account": "123456789012"}


class FakeAwsSession:
    def client(self, service, **kwargs):
        return FakeAwsClient()


class FakeAzureClient:
    def resources(self, request, **_kwargs):
        return SimpleNamespace(data=[], skip_token=None)


class FakeGcpClient:
    def search_all_resources(self, request, **_kwargs):
        return iter([])


def grant(provider, **scope):
    return CloudAuthorizationGrant(
        grant_id="grant-001",
        tenant_id="tenant-a",
        authorization_reference="CUSTOMER-AUTH-001",
        provider=provider,
        credential_reference="vault://tenant-a/cloud-readonly",
        approved_by="customer-admin-1",
        approved_at=NOW - timedelta(minutes=1),
        expires_at=NOW + timedelta(hours=1),
        **scope,
    )


def test_aws_discovery_requires_exact_tenant_bound_authorization_and_resolved_session():
    resolver = FakeResolver(ResolvedCloudCredential(session=FakeAwsSession()))
    approved = grant("aws", account_id="123456789012", regions=("us-east-1",))
    result = run_authorized_cloud_discovery(
        tenant_id="tenant-a", grant=approved, credential_resolver=resolver,
        provider="aws", account_id="123456789012", regions=("us-east-1",),
    )
    assert result["provider"] == "aws"
    assert result["read_only"] is True
    assert result["authorization"]["grant_id"] == "grant-001"
    assert "session" not in result and "credential" not in result
    assert resolver.calls == [("tenant-a", "aws", "vault://tenant-a/cloud-readonly")]


@pytest.mark.parametrize("tenant_id", ["tenant-b", "", None])
def test_rejects_missing_or_cross_tenant_context_before_resolving_credentials(tenant_id):
    resolver = FakeResolver(ResolvedCloudCredential(session=FakeAwsSession()))
    approved = grant("aws", account_id="123456789012", regions=("us-east-1",))
    with pytest.raises(CloudAuthorizationError):
        run_authorized_cloud_discovery(
            tenant_id=tenant_id, grant=approved, credential_resolver=resolver,
            provider="aws", account_id="123456789012", regions=("us-east-1",),
        )
    assert resolver.calls == []


def test_rejects_scope_expansion_and_provider_mismatch_before_credential_resolution():
    resolver = FakeResolver(ResolvedCloudCredential(session=FakeAwsSession()))
    approved = grant("aws", account_id="123456789012", regions=("us-east-1",))
    with pytest.raises(CloudAuthorizationError, match="exactly match"):
        run_authorized_cloud_discovery(
            tenant_id="tenant-a", grant=approved, credential_resolver=resolver,
            provider="aws", account_id="123456789012",
            regions=("us-east-1", "us-west-2"),
        )
    with pytest.raises(CloudAuthorizationError, match="provider"):
        run_authorized_cloud_discovery(
            tenant_id="tenant-a", grant=approved, credential_resolver=resolver,
            provider="gcp", project_ids=("demo-project",),
        )
    assert resolver.calls == []


def test_rejects_expired_or_non_read_authorization():
    approved = grant("aws", account_id="123456789012", regions=("us-east-1",))
    expired = CloudAuthorizationGrant(
        **{**approved.__dict__, "expires_at": NOW - timedelta(seconds=1)}
    )
    resolver = FakeResolver(ResolvedCloudCredential(session=FakeAwsSession()))
    with pytest.raises(CloudAuthorizationError, match="not currently valid"):
        run_authorized_cloud_discovery(
            tenant_id="tenant-a", grant=expired, credential_resolver=resolver,
            provider="aws", account_id="123456789012", regions=("us-east-1",),
        )
    no_read = CloudAuthorizationGrant(
        **{**approved.__dict__, "allowed_actions": ("inventory.write",)}
    )
    with pytest.raises(CloudAuthorizationError, match="read-only inventory only"):
        run_authorized_cloud_discovery(
            tenant_id="tenant-a", grant=no_read, credential_resolver=resolver,
            provider="aws", account_id="123456789012", regions=("us-east-1",),
        )
    assert resolver.calls == []


@pytest.mark.parametrize(
    "provider,scope,resolved,kwargs",
    [
        (
            "azure",
            {"subscription_ids": ("11111111-1111-4111-8111-111111111111",)},
            ResolvedCloudCredential(client=FakeAzureClient()),
            {"subscription_ids": ("11111111-1111-4111-8111-111111111111",)},
        ),
        (
            "gcp",
            {"project_ids": ("demo-project",)},
            ResolvedCloudCredential(client=FakeGcpClient()),
            {"project_ids": ("demo-project",)},
        ),
    ],
)
def test_azure_and_gcp_use_server_resolved_clients(provider, scope, resolved, kwargs):
    resolver = FakeResolver(resolved)
    result = run_authorized_cloud_discovery(
        tenant_id="tenant-a",
        grant=grant(provider, **scope),
        credential_resolver=resolver,
        provider=provider,
        **kwargs,
    )
    assert result["provider"] == provider
    assert result["read_only"] is True
    assert len(result["assets"]) == 0
    assert len(resolver.calls) == 1


def test_rejects_missing_provider_credential_after_authorization():
    resolver = FakeResolver(ResolvedCloudCredential())
    approved = grant("gcp", project_ids=("demo-project",))
    with pytest.raises(CloudAuthorizationError, match="No server-side GCP client"):
        run_authorized_cloud_discovery(
            tenant_id="tenant-a", grant=approved, credential_resolver=resolver,
            provider="gcp", project_ids=("demo-project",),
        )


@pytest.mark.parametrize(
    "provider,scope",
    [
        ("aws", {"account_id": "123456789012", "regions": ("not-a-region",)}),
        ("azure", {"subscription_ids": ("not-a-uuid",)}),
        ("gcp", {"project_ids": ("INVALID_PROJECT",)}),
    ],
)
def test_grants_reject_malformed_provider_scope_before_credential_resolution(provider, scope):
    resolver = FakeResolver(ResolvedCloudCredential(session=FakeAwsSession()))
    approved = grant(provider, **scope)
    with pytest.raises(CloudAuthorizationError):
        approved.validate()
    assert resolver.calls == []
