import json

import pytest

from backend.app.cloud_authorization import CloudAuthorizationError
from backend.app.server_cloud_credentials import ServerSideCloudCredentialResolver


class FakeSts:
    def __init__(self):
        self.kwargs = None

    def assume_role(self, **kwargs):
        self.kwargs = kwargs
        return {"Credentials": {
            "AccessKeyId": "temporary-access",
            "SecretAccessKey": "temporary-secret",
            "SessionToken": "temporary-token",
        }}


class FakeSession:
    def __init__(self, sts=None, **kwargs):
        self.sts = sts or FakeSts()
        self.kwargs = kwargs

    def client(self, name):
        assert name == "sts"
        return self.sts


class FakeSessionFactory:
    def __init__(self):
        self.source = FakeSession()
        self.assumed = None

    def __call__(self, **kwargs):
        if kwargs:
            self.assumed = FakeSession(**kwargs)
            return self.assumed
        return self.source


class FakeSecrets:
    def get(self, name):
        assert name == "ZX_TEST_AWS_EXTERNAL_ID"
        return "test-external-id"


def test_aws_resolver_assumes_only_tenant_bound_server_configured_role(monkeypatch):
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", json.dumps([{
        "tenant_id": "tenant-uuid",
        "provider": "aws",
        "credential_reference": "vault://tenant/aws-readonly",
        "role_arn": "arn:aws:iam::123456789012:role/ZentraXReadOnly",
        "external_id_env": "ZX_TEST_AWS_EXTERNAL_ID",
    }]))
    factory = FakeSessionFactory()
    resolver = ServerSideCloudCredentialResolver(
        session_factory=factory, secret_provider=FakeSecrets()
    )

    resolved = resolver.resolve(
        tenant_id="tenant-uuid",
        provider="aws",
        credential_reference="vault://tenant/aws-readonly",
    )

    assert resolved.session is factory.assumed
    assert factory.source.sts.kwargs["RoleArn"] == "arn:aws:iam::123456789012:role/ZentraXReadOnly"
    assert factory.source.sts.kwargs["ExternalId"] == "test-external-id"
    assert factory.source.sts.kwargs["DurationSeconds"] == 900
    assert "SecretAccessKey" not in repr(resolved)


def test_aws_resolver_rejects_cross_tenant_reference_before_sts(monkeypatch):
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", json.dumps([{
        "tenant_id": "tenant-a",
        "provider": "aws",
        "credential_reference": "vault://tenant/aws-readonly",
        "role_arn": "arn:aws:iam::123456789012:role/ZentraXReadOnly",
        "external_id_env": "ZX_TEST_AWS_EXTERNAL_ID",
    }]))
    factory = FakeSessionFactory()
    resolver = ServerSideCloudCredentialResolver(
        session_factory=factory, secret_provider=FakeSecrets()
    )

    with pytest.raises(CloudAuthorizationError, match="No unique"):
        resolver.resolve(
            tenant_id="tenant-b",
            provider="aws",
            credential_reference="vault://tenant/aws-readonly",
        )

    assert factory.source.sts.kwargs is None


def test_azure_and_gcp_fail_closed_until_tenant_isolated_adapters_exist(monkeypatch):
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", "[]")
    resolver = ServerSideCloudCredentialResolver(
        session_factory=FakeSessionFactory(), secret_provider=FakeSecrets()
    )
    with pytest.raises(CloudAuthorizationError, match="no approved tenant-isolated"):
        resolver.resolve(
            tenant_id="tenant-a", provider="gcp", credential_reference="vault://tenant/gcp"
        )
