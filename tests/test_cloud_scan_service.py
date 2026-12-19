from types import SimpleNamespace

import pytest

from backend.app.cloud_scan_service import run_authorized_cloud_discovery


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
    def resources(self, request):
        return SimpleNamespace(data=[], skip_token=None)


class FakeGcpClient:
    def search_all_resources(self, request):
        return iter([])


def test_dispatches_all_three_cloud_providers_read_only():
    aws = run_authorized_cloud_discovery(
        provider="aws", account_id="123456789012", regions=("us-east-1",),
        aws_session=FakeAwsSession(),
    )
    azure = run_authorized_cloud_discovery(
        provider="azure",
        subscription_ids=("11111111-1111-4111-8111-111111111111",),
        azure_client=FakeAzureClient(),
    )
    gcp = run_authorized_cloud_discovery(
        provider="gcp", project_ids=("demo-project",),
        gcp_client=FakeGcpClient(),
    )
    assert [aws["provider"], azure["provider"], gcp["provider"]] == [
        "aws", "azure", "gcp"
    ]
    assert all(result["read_only"] is True for result in (aws, azure, gcp))
    assert all(result["collection_errors"] == [] for result in (aws, azure, gcp))


def test_dispatch_rejects_unknown_provider_and_mixed_scope():
    with pytest.raises(ValueError, match="Unsupported"):
        run_authorized_cloud_discovery(provider="oracle")
    with pytest.raises(ValueError, match="Azure requires"):
        run_authorized_cloud_discovery(
            provider="azure", account_id="123456789012",
            subscription_ids=("11111111-1111-4111-8111-111111111111",),
            azure_client=FakeAzureClient(),
        )
