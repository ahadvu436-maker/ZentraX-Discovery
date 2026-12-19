from backend.app.cloud_discovery_api import CloudDiscoveryRequest


def test_cloud_discovery_request_accepts_only_explicit_provider_scope():
    request = CloudDiscoveryRequest(
        grant_id="customer-approved-grant",
        provider="aws",
        account_id="123456789012",
        regions=["us-east-1"],
    )
    assert request.provider == "aws"
    assert request.regions == ["us-east-1"]


def test_cloud_discovery_request_rejects_duplicate_or_padded_scope():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        CloudDiscoveryRequest(
            grant_id="customer-approved-grant",
            provider="aws",
            account_id="123456789012",
            regions=["us-east-1", "us-east-1"],
        )
    with pytest.raises(ValidationError):
        CloudDiscoveryRequest(
            grant_id="customer-approved-grant",
            provider="aws",
            account_id="123456789012",
            regions=[" us-east-1"],
        )


def test_main_api_registers_owner_gated_cloud_discovery_route():
    from backend.app.main import app

    paths = {route.path for route in app.routes}
    assert "/api/v1/cloud-discovery" in paths
