import inspect

from backend.app import main
from backend.app.cloud_discovery_api import router as cloud_router


def test_every_legacy_api_route_declares_an_explicit_permission_dependency():
    protected = [
        route for route in main.app.routes
        if getattr(route, "path", "").startswith("/api/v1/")
        and getattr(route, "methods", None)
    ]
    assert protected
    for route in protected:
        source = inspect.getsource(route.endpoint)
        assert "require_permission(" in source, (
            f"{route.path} must declare an explicit RBAC permission dependency"
        )


def test_every_cloud_discovery_route_checks_identity_and_permission():
    protected = [
        route for route in cloud_router.routes
        if getattr(route, "path", "").startswith("/api/v1/cloud-discovery")
        and getattr(route, "methods", None)
    ]
    assert protected
    for route in protected:
        source = inspect.getsource(route.endpoint)
        assert "_tenant_from_key(" in source, (
            f"{route.path} must resolve a tenant identity"
        )
        assert "_require_permission(" in source, (
            f"{route.path} must enforce an explicit permission"
        )
