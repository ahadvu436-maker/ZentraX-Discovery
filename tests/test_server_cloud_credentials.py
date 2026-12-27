import json
import sys
import types

import pytest

from backend.app.cloud_authorization import CloudAuthorizationError
from backend.app.server_cloud_credentials import ServerSideCloudCredentialResolver


SECRET_ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:tenant-secret-AbCdEf"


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


class FakeSecrets:
    def __init__(self, value="test-secret"):
        self.value = value
        self.kwargs = None

    def get_secret_value(self, **kwargs):
        self.kwargs = kwargs
        return {"SecretString": self.value}


class FakeSession:
    def __init__(self, secrets=None, sts=None, **kwargs):
        self.secrets = secrets or FakeSecrets()
        self.sts = sts or FakeSts()
        self.kwargs = kwargs
        self.client_options = {}

    def client(self, name, **kwargs):
        self.client_options[name] = kwargs
        if name == "secretsmanager":
            return self.secrets
        if name == "sts":
            return self.sts
        raise AssertionError(name)


class SessionFactory:
    def __init__(self, secret_value="test-secret"):
        self.source = FakeSession(secrets=FakeSecrets(secret_value))
        self.assumed = None

    def __call__(self, **kwargs):
        if kwargs:
            self.assumed = FakeSession(**kwargs)
            return self.assumed
        return self.source


def _binding(provider, **extra):
    return {
        "tenant_id": "tenant-a",
        "provider": provider,
        "credential_reference": f"vault://tenant-a/{provider}",
        **extra,
    }


def _resolver(monkeypatch, binding, factory):
    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", json.dumps([binding]))
    return ServerSideCloudCredentialResolver(session_factory=factory)


def test_aws_resolver_uses_managed_external_id_and_sts_assume_role(monkeypatch):
    binding = _binding(
        "aws",
        role_arn="arn:aws:iam::123456789012:role/ZentraXReadOnly",
        external_id_secret_arn=SECRET_ARN,
    )
    factory = SessionFactory()
    resolver = _resolver(monkeypatch, binding, factory)

    resolved = resolver.resolve(
        tenant_id="tenant-a", provider="aws",
        credential_reference="vault://tenant-a/aws",
    )

    assert resolved.session is factory.assumed
    assert factory.source.secrets.kwargs == {
        "SecretId": SECRET_ARN, "VersionStage": "AWSCURRENT"
    }
    assert factory.source.sts.kwargs["ExternalId"] == "test-secret"
    assert factory.source.sts.kwargs["DurationSeconds"] == 900
    for service in ("secretsmanager", "sts"):
        config = factory.source.client_options[service]["config"]
        assert config.connect_timeout == 10.0
        assert config.read_timeout == 60.0
        assert config.retries["total_max_attempts"] == 3


def test_azure_resolver_builds_service_principal_from_secret(monkeypatch):
    identity = types.ModuleType("azure.identity")
    identity.ClientSecretCredential = lambda **kwargs: ("azure-credential", kwargs)
    azure = types.ModuleType("azure")
    azure.identity = identity
    monkeypatch.setitem(sys.modules, "azure", azure)
    monkeypatch.setitem(sys.modules, "azure.identity", identity)

    binding = _binding(
        "azure", azure_tenant_id="directory-id", azure_client_id="application-id",
        client_secret_arn=SECRET_ARN,
    )
    factory = SessionFactory("azure-client-secret")
    resolver = _resolver(monkeypatch, binding, factory)

    resolved = resolver.resolve(
        tenant_id="tenant-a", provider="azure",
        credential_reference="vault://tenant-a/azure",
    )

    assert resolved.credential[0] == "azure-credential"
    assert resolved.credential[1] == {
        "tenant_id": "directory-id", "client_id": "application-id",
        "client_secret": "azure-client-secret",
    }


def test_gcp_resolver_builds_read_only_service_account_client(monkeypatch):
    info = {"type": "service_account", "project_id": "demo-project"}
    factory = SessionFactory(json.dumps(info))
    credentials = object()
    client = object()

    service_account = types.ModuleType("google.oauth2.service_account")
    class Credentials:
        @staticmethod
        def from_service_account_info(document, scopes):
            assert document == info
            assert scopes == ["https://www.googleapis.com/auth/cloud-platform.read-only"]
            return credentials
    service_account.Credentials = Credentials

    asset_v1 = types.ModuleType("google.cloud.asset_v1")
    asset_v1.AssetServiceClient = lambda credentials: client

    google = types.ModuleType("google")
    oauth2 = types.ModuleType("google.oauth2")
    cloud = types.ModuleType("google.cloud")
    oauth2.service_account = service_account
    cloud.asset_v1 = asset_v1
    google.oauth2 = oauth2
    google.cloud = cloud
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.oauth2", oauth2)
    monkeypatch.setitem(sys.modules, "google.oauth2.service_account", service_account)
    monkeypatch.setitem(sys.modules, "google.cloud", cloud)
    monkeypatch.setitem(sys.modules, "google.cloud.asset_v1", asset_v1)

    binding = _binding("gcp", service_account_secret_arn=SECRET_ARN)
    resolver = _resolver(monkeypatch, binding, factory)
    resolved = resolver.resolve(
        tenant_id="tenant-a", provider="gcp",
        credential_reference="vault://tenant-a/gcp",
    )

    assert resolved.credential is credentials
    assert resolved.client is client


def test_resolver_rejects_cross_tenant_and_ambiguous_bindings(monkeypatch):
    binding = _binding(
        "azure", azure_tenant_id="directory-id", azure_client_id="application-id",
        client_secret_arn=SECRET_ARN,
    )
    factory = SessionFactory()
    resolver = _resolver(monkeypatch, binding, factory)
    with pytest.raises(CloudAuthorizationError, match="No unique"):
        resolver.resolve(
            tenant_id="tenant-b", provider="azure",
            credential_reference="vault://tenant-a/azure",
        )
    assert factory.source.secrets.kwargs is None

    monkeypatch.setenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", json.dumps([binding, binding]))
    with pytest.raises(CloudAuthorizationError, match="No unique"):
        resolver.resolve(
            tenant_id="tenant-a", provider="azure",
            credential_reference="vault://tenant-a/azure",
        )


def test_resolver_rejects_invalid_secret_arn_before_fetch(monkeypatch):
    binding = _binding("gcp", service_account_secret_arn="not-an-arn")
    factory = SessionFactory()
    resolver = _resolver(monkeypatch, binding, factory)
    with pytest.raises(CloudAuthorizationError, match="secret ARN is invalid"):
        resolver.resolve(
            tenant_id="tenant-a", provider="gcp",
            credential_reference="vault://tenant-a/gcp",
        )
    assert factory.source.secrets.kwargs is None


def test_gcp_resolver_rejects_non_service_account_secret(monkeypatch):
    binding = _binding("gcp", service_account_secret_arn=SECRET_ARN)
    factory = SessionFactory('{"type":"authorized_user"}')
    resolver = _resolver(monkeypatch, binding, factory)
    with pytest.raises(CloudAuthorizationError, match="could not be initialized"):
        resolver.resolve(
            tenant_id="tenant-a", provider="gcp",
            credential_reference="vault://tenant-a/gcp",
        )


def test_aws_secret_rotation_is_observed_on_the_next_job(monkeypatch):
    binding = _binding(
        "aws",
        role_arn="arn:aws:iam::123456789012:role/ZentraXReadOnly",
        external_id_secret_arn=SECRET_ARN,
    )
    factory = SessionFactory("external-id-v1")
    resolver = _resolver(monkeypatch, binding, factory)

    resolver.resolve(
        tenant_id="tenant-a", provider="aws",
        credential_reference="vault://tenant-a/aws",
    )
    factory.source.secrets.value = "external-id-v2"
    resolver.resolve(
        tenant_id="tenant-a", provider="aws",
        credential_reference="vault://tenant-a/aws",
    )

    assert factory.source.sts.kwargs["ExternalId"] == "external-id-v2"
    assert factory.source.secrets.kwargs["VersionStage"] == "AWSCURRENT"
