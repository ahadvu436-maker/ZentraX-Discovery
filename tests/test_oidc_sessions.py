from __future__ import annotations

import pytest
from starlette.requests import Request
from fastapi import HTTPException

from backend.app.auth import oidc_sessions


def test_session_token_hash_is_one_way_and_deterministic():
    raw = "opaque-session-token"
    digest = oidc_sessions._hash(raw)
    assert digest == oidc_sessions._hash(raw)
    assert digest != raw
    assert len(digest) == 64


def test_pkce_challenge_encoding_is_url_safe_and_unpadded():
    challenge = oidc_sessions._b64(b"pkce verifier bytes")
    assert "=" not in challenge
    assert "+" not in challenge
    assert "/" not in challenge


def test_oidc_configuration_requires_all_values(monkeypatch):
    for key in (
        "ZENTRAX_OIDC_ISSUER", "ZENTRAX_OIDC_CLIENT_ID",
        "ZENTRAX_OIDC_REDIRECT_URI", "ZENTRAX_OIDC_TENANT_ID",
    ):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(HTTPException) as error:
        oidc_sessions._config()
    assert error.value.status_code == 503


def test_oidc_configuration_rejects_non_https_endpoints(monkeypatch):
    monkeypatch.setenv("ZENTRAX_OIDC_ISSUER", "http://issuer.example")
    monkeypatch.setenv("ZENTRAX_OIDC_CLIENT_ID", "zentrax-client")
    monkeypatch.setenv("ZENTRAX_OIDC_REDIRECT_URI", "https://app.example/auth/oidc/callback")
    monkeypatch.setenv("ZENTRAX_OIDC_TENANT_ID", "11111111-1111-4111-8111-111111111111")
    with pytest.raises(HTTPException) as error:
        oidc_sessions._config()
    assert error.value.status_code == 503


def test_session_resolution_without_cookie_is_anonymous():
    request = Request({"type": "http", "headers": [], "method": "GET", "path": "/auth/oidc/session", "query_string": b"", "server": ("test", 443), "scheme": "https", "client": ("127.0.0.1", 1234)})
    assert oidc_sessions.resolve_session(request) is None


@pytest.mark.parametrize(
    ("actor", "current", "new", "allowed"),
    [
        ("owner", "owner", "admin", True),
        ("owner", "admin", "owner", True),
        ("admin", "analyst", "viewer", True),
        ("admin", "owner", "admin", False),
        ("admin", None, "owner", False),
        ("analyst", "viewer", "admin", False),
        ("viewer", "viewer", "analyst", False),
    ],
)
def test_membership_role_change_requires_owner_for_owner_privileges(actor, current, new, allowed):
    if allowed:
        oidc_sessions._validate_role_change(actor, current, new)
    else:
        with pytest.raises(HTTPException) as error:
            oidc_sessions._validate_role_change(actor, current, new)
        assert error.value.status_code == 403
