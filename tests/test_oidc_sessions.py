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


def test_oidc_login_sets_browser_binding_cookie_and_stores_only_its_hash(monkeypatch):
    import hashlib
    from urllib.parse import parse_qs, urlsplit

    class FakeConnection:
        def __init__(self):
            self.statements = []
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
        def execute(self, statement, parameters=()):
            self.statements.append((statement, parameters))
            return self

    fake = FakeConnection()
    monkeypatch.setenv("ZENTRAX_OIDC_ISSUER", "https://issuer.example")
    monkeypatch.setenv("ZENTRAX_OIDC_CLIENT_ID", "zentrax-client")
    monkeypatch.setenv("ZENTRAX_OIDC_REDIRECT_URI", "https://app.example/auth/oidc/callback")
    monkeypatch.setenv("ZENTRAX_OIDC_TENANT_ID", "11111111-1111-4111-8111-111111111111")
    monkeypatch.setattr(oidc_sessions, "pooled_connection", lambda: fake)
    monkeypatch.setattr(
        oidc_sessions, "_discovery",
        lambda _issuer: {"authorization_endpoint": "https://issuer.example/authorize"},
    )

    response = oidc_sessions.login()
    state_cookie = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)[1]
    insert = next(
        params for sql, params in fake.statements
        if "INSERT INTO oidc_login_states" in sql
    )
    assert response.status_code == 302
    assert "HttpOnly" in response.headers["set-cookie"]
    assert "Secure" in response.headers["set-cookie"]
    assert insert[4] == hashlib.sha256(state_cookie.encode()).hexdigest()
    assert state_cookie not in repr(insert)
    params = parse_qs(urlsplit(response.headers["location"]).query)
    assert params["code_challenge_method"] == ["S256"]


def test_oidc_state_cookie_is_host_scoped_and_short_lived():
    assert oidc_sessions.STATE_COOKIE_NAME.startswith("__Host-")
    assert oidc_sessions.STATE_SECONDS <= 300


def test_state_changing_oidc_routes_reject_cross_origin_requests():
    cfg = {"ZENTRAX_OIDC_REDIRECT_URI": "https://app.example/auth/oidc/callback"}
    same_origin = Request({
        "type": "http", "headers": [(b"origin", b"https://app.example"),
                                    (b"sec-fetch-site", b"same-origin")],
        "method": "POST", "path": "/auth/oidc/logout", "query_string": b"",
        "server": ("app.example", 443), "scheme": "https",
    })
    oidc_sessions._require_same_origin(same_origin, cfg)

    cross_origin = Request({
        "type": "http", "headers": [(b"origin", b"https://attacker.example"),
                                    (b"sec-fetch-site", b"cross-site")],
        "method": "PUT", "path": "/auth/oidc/members/user/role", "query_string": b"",
        "server": ("app.example", 443), "scheme": "https",
    })
    with pytest.raises(HTTPException) as error:
        oidc_sessions._require_same_origin(cross_origin, cfg)
    assert error.value.status_code == 403


@pytest.mark.parametrize(
    "url",
    [
        "http://issuer.example/.well-known/openid-configuration",
        "https://user:password@issuer.example/.well-known/openid-configuration",
        "https://127.0.0.1/.well-known/openid-configuration",
        "https://[::1]/.well-known/openid-configuration",
        "https://issuer.example/.well-known/openid-configuration#fragment",
    ],
)
def test_oidc_json_fetch_rejects_unsafe_provider_urls_before_network(monkeypatch, url):
    def unexpected_network_call(*_args, **_kwargs):
        raise AssertionError("unsafe OIDC URL must be rejected before network access")

    monkeypatch.setattr(oidc_sessions.httpx, "stream", unexpected_network_call)
    with pytest.raises(HTTPException) as error:
        oidc_sessions._https_json(url)
    assert error.value.status_code == 502


@pytest.mark.parametrize(
    ("actor", "target", "active", "owners", "expected"),
    [
        ("owner", "viewer", False, 1, None),
        ("admin", "viewer", False, 2, None),
        ("analyst", "viewer", False, 2, 403),
        ("viewer", "viewer", True, 2, 403),
        ("admin", "owner", False, 2, 403),
        ("owner", "owner", False, 1, 409),
        ("owner", "owner", False, 2, None),
    ],
)
def test_membership_status_change_authorization_and_last_owner_guard(
    actor, target, active, owners, expected
):
    if expected is None:
        oidc_sessions._validate_member_deactivation(actor, target, active, owners)
    else:
        with pytest.raises(HTTPException) as error:
            oidc_sessions._validate_member_deactivation(actor, target, active, owners)
        assert error.value.status_code == expected
