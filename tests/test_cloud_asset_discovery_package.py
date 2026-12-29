"""Import and tenant-boundary tests for the Cloud Asset Discovery package."""
import pytest

from backend.app.cloud_asset_discovery.core.discovery_engine import DiscoveryEngine
from backend.app.cloud_asset_discovery.models.discovery_error import TenantIsolationError
from backend.app.cloud_asset_discovery.schemas.discovery_request import DiscoveryRequest
from backend.app.cloud_asset_discovery.security.tenant_context import (
    TenantContext,
    current_tenant,
    tenant_scope,
)


def test_package_imports_and_public_types():
    assert DiscoveryEngine is not None
    assert DiscoveryRequest is not None


def test_tenant_scope_rejects_cross_tenant_nesting_and_restores_context():
    tenant_a = TenantContext("tenant-a", "principal-a", frozenset({"discovery:read"}))
    tenant_b = TenantContext("tenant-b", "principal-b", frozenset({"discovery:read"}))

    with tenant_scope(tenant_a):
        assert current_tenant() == tenant_a
        with pytest.raises(TenantIsolationError):
            with tenant_scope(tenant_b):
                pass
        assert current_tenant() == tenant_a

    with pytest.raises(TenantIsolationError):
        current_tenant()
