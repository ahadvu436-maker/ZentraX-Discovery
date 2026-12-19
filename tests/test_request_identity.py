from fastapi import Request
from fastapi.testclient import TestClient
from fastapi import FastAPI, HTTPException
import pytest

from backend.app.auth import request_identity


def _request(cookie: str | None = None, method: str = "GET", origin: str | None = None) -> Request:
    headers = []
    if cookie is not None:
        headers.append((b"cookie", f"zentrax_session={cookie}".encode()))
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": "/api/v1/scans",
        "raw_path": b"/api/v1/scans",
        "query_string": b"",
        "headers": headers,
        "client": ("testclient", 50000),
        "server": ("testserver", 443),
    }
    return Request(scope)


def test_browser_identity_uses_current_database_role_not_stale_cookie_claim(monkeypatch):
    monkeypatch.setattr(
        request_identity,
        "_active_session",
        lambda _request: (
            {"tenant_id": "11111111-1111-4111-8111-111111111111", "role": "owner"},
            {"user_id": "22222222-2222-4222-8222-222222222222", "role": "viewer"},
        ),
    )
    identity = request_identity.resolve_request_identity(_request("signed-token"), None)
    assert identity["role"] == "viewer"
    assert identity["auth_type"] == "browser_session"


def test_invalid_browser_cookie_does_not_downgrade_to_api_key(monkeypatch):
    def reject(_request):
        raise HTTPException(status_code=401, detail="Browser session is invalid")
    monkeypatch.setattr(request_identity, "_active_session", reject)
    monkeypatch.setattr(
        request_identity,
        "resolve_tenant",
        lambda _key: "11111111-1111-4111-8111-111111111111",
    )
    with pytest.raises(HTTPException) as error:
        request_identity.resolve_request_identity(_request("invalid-token"), "valid-service-key")
    assert error.value.status_code == 401


def test_service_identity_keeps_api_key_auth_and_configured_role(monkeypatch):
    monkeypatch.setattr(
        request_identity,
        "resolve_tenant",
        lambda _key: "11111111-1111-4111-8111-111111111111",
    )
    monkeypatch.setenv(
        "ZENTRAX_TENANT_ROLES",
        '{"11111111-1111-4111-8111-111111111111":"analyst"}',
    )
    identity = request_identity.resolve_request_identity(_request(), "service-key")
    assert identity["role"] == "analyst"
    assert identity["auth_type"] == "service_api_key"


def test_browser_session_api_write_requires_exact_configured_origin(monkeypatch):
    monkeypatch.setenv(
        "ZENTRAX_OIDC_REDIRECT_URI",
        "https://app.example.test/auth/oidc/callback",
    )
    request_identity.validate_browser_csrf_origin(
        _request("signed-token", "POST", "https://app.example.test")
    )


@pytest.mark.parametrize("origin", [None, "https://evil.example", "null", "https://app.example.test/path"])
def test_browser_session_api_write_rejects_missing_or_untrusted_origin(monkeypatch, origin):
    monkeypatch.setenv(
        "ZENTRAX_OIDC_REDIRECT_URI",
        "https://app.example.test/auth/oidc/callback",
    )
    with pytest.raises(HTTPException) as error:
        request_identity.validate_browser_csrf_origin(
            _request("signed-token", "POST", origin)
        )
    assert error.value.status_code == 403


def test_browser_session_api_read_does_not_require_origin(monkeypatch):
    monkeypatch.setenv(
        "ZENTRAX_OIDC_REDIRECT_URI",
        "https://app.example.test/auth/oidc/callback",
    )
    request_identity.validate_browser_csrf_origin(_request("signed-token", "GET"))


def test_service_api_key_write_is_not_subject_to_browser_csrf_check(monkeypatch):
    monkeypatch.setenv(
        "ZENTRAX_OIDC_REDIRECT_URI",
        "https://app.example.test/auth/oidc/callback",
    )
    request_identity.validate_browser_csrf_origin(_request(method="POST"))
