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


class FakeSecretsManager:
    def __init__(self):
        self.kwargs = None

    def get_secret_value(self, **kwargs):
        self.kwargs = kwargs
        return {"SecretString": "test-external-id"}


class FakeSession:
    def __init__(self, sts=None, secrets=None, **kwargs):
        self.sts = sts or FakeSts()
        self.secrets = secrets or FakeSecretsManager()
        self.kwargs = kwargs

    def client(self, name):
        if name == "sts":
            return self.sts
        if name == "secretsmanager":
            return self.secrets
        raise AssertionError("Unexpected AWS service client")


class FakeSessionFactory:
    def __init__(self):
        self.source = FakeSession()
        self.assumed = None

    def __call__(self, **kwargs):
        if kwargs:
            self.assumed = FakeSession(**kwargs)
            return self.assumed
        return self.source


def _binding(tenant_id="tenant-uuid"):
    return {
        "tenant_id": tenant_id,
        "provider": "aws",
        "credential_reference": "vault://tenant/aws-readonly",
        "role_arn": "arn:aws:iam::123456789012:role/ZentraXReadOnly",
        "external_id_secret_arn": (
            "arn:aws:secretsmanager:us-east-1:123456789012:"
            "secret:tenant-a-external-id-AbCdEf"
        ),
    }


def test_aws_resolver_reads_external_id_from_managed_secret_then_assumes_role(monkeypatch):
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", json.dumps([_binding()]))
    factory = FakeSessionFactory()
    resolver = ServerSideCloudCredentialResolver(session_factory=factory)

    resolved = resolver.resolve(
        tenant_id="tenant-uuid",
        provider="aws",
        credential_reference="vault://tenant/aws-readonly",
    )

    assert resolved.session is factory.assumed
    assert factory.source.secrets.kwargs["SecretId"] == _binding()["external_id_secret_arn"]
    assert factory.source.sts.kwargs["RoleArn"] == _binding()["role_arn"]
    assert factory.source.sts.kwargs["ExternalId"] == "test-external-id"
    assert factory.source.sts.kwargs["DurationSeconds"] == 900
    assert "SecretAccessKey" not in repr(resolved)


def test_aws_resolver_rejects_cross_tenant_reference_before_secret_lookup(monkeypatch):
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", json.dumps([_binding("tenant-a")]))
    factory = FakeSessionFactory()
    resolver = ServerSideCloudCredentialResolver(session_factory=factory)

    with pytest.raises(CloudAuthorizationError, match="No unique"):
        resolver.resolve(
            tenant_id="tenant-b",
            provider="aws",
            credential_reference="vault://tenant/aws-readonly",
        )

    assert factory.source.secrets.kwargs is None
    assert factory.source.sts.kwargs is None


def test_aws_resolver_rejects_invalid_secret_arn_before_secret_lookup(monkeypatch):
    binding = _binding()
    binding["external_id_secret_arn"] = "not-a-secret-arn"
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", json.dumps([binding]))
    factory = FakeSessionFactory()
    resolver = ServerSideCloudCredentialResolver(session_factory=factory)

    with pytest.raises(CloudAuthorizationError, match="secret ARN is invalid"):
        resolver.resolve(
            tenant_id="tenant-uuid",
            provider="aws",
            credential_reference="vault://tenant/aws-readonly",
        )
    assert factory.source.secrets.kwargs is None


def test_azure_and_gcp_fail_closed_until_tenant_isolated_adapters_exist(monkeypatch):
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", "[]")
    resolver = ServerSideCloudCredentialResolver(session_factory=FakeSessionFactory())
    with pytest.raises(CloudAuthorizationError, match="no approved tenant-isolated"):
        resolver.resolve(
            tenant_id="tenant-a", provider="gcp", credential_reference="vault://tenant/gcp"
        )
