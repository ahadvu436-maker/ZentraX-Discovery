from urllib.parse import parse_qs, urlparse
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
import psycopg

from backend.app.auth import browser_oidc


def configure(monkeypatch):
    values = {
        "ZENTRAX_OIDC_ISSUER": "https://idp.example.test",
        "ZENTRAX_OIDC_CLIENT_ID": "zentrax-test",
        "ZENTRAX_OIDC_CLIENT_SECRET": "test-client-secret",
        "ZENTRAX_OIDC_AUTHORIZATION_ENDPOINT": "https://idp.example.test/authorize",
        "ZENTRAX_OIDC_TOKEN_ENDPOINT": "https://idp.example.test/token",
        "ZENTRAX_OIDC_JWKS_URL": "https://idp.example.test/.well-known/jwks.json",
        "ZENTRAX_OIDC_REDIRECT_URI": "https://app.example.test/auth/oidc/callback",
        "ZENTRAX_SESSION_SECRET": "test-only-session-secret-that-is-long-enough",
        "ZENTRAX_ENV": "development",
        "ZENTRAX_COOKIE_SECURE": "false",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def app():
    instance = FastAPI()
    instance.include_router(browser_oidc.router)
    return instance


def test_login_uses_state_nonce_and_pkce_s256(monkeypatch):
    configure(monkeypatch)
    with TestClient(app()) as client:
        response = client.get(f"/auth/oidc/login/{uuid4()}", follow_redirects=False)
    assert response.status_code == 302
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["response_type"] == ["code"]
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["state"][0]) >= 32
    assert len(query["nonce"][0]) >= 32
    assert len(query["code_challenge"][0]) == 43
    cookie = response.cookies.get(browser_oidc.STATE_COOKIE)
    assert cookie
    assert "httponly" in response.headers["set-cookie"].lower()


def test_login_rejects_non_uuid_tenant(monkeypatch):
    configure(monkeypatch)
    with TestClient(app()) as client:
        response = client.get("/auth/oidc/login/not-a-uuid")
    assert response.status_code == 400


def test_callback_rejects_missing_or_mismatched_state(monkeypatch):
    configure(monkeypatch)
    with TestClient(app()) as client:
        response = client.get("/auth/oidc/callback?code=authorization-code&state=wrong")
    assert response.status_code == 400


def test_production_refuses_insecure_cookie_configuration(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setenv("ZENTRAX_ENV", "production")
    with TestClient(app()) as client:
        response = client.get(f"/auth/oidc/login/{uuid4()}")
    assert response.status_code == 503


from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import jwt


def _session_token(tenant_id):
    now = datetime.now(timezone.utc)
    return jwt.encode({
        "iss": browser_oidc.SESSION_ISSUER,
        "aud": browser_oidc.SESSION_AUDIENCE,
        "sub": "33333333-3333-4333-8333-333333333333",
        "tenant_id": tenant_id,
        "role": "security_admin",
        "email": "operator@example.test",
        "sid": "44444444-4444-4444-8444-444444444444",
        "iat": now,
        "exp": now + timedelta(hours=1),
    }, "test-only-session-secret-that-is-long-enough", algorithm="HS256")


def test_session_me_checks_server_side_revocation(monkeypatch):
    configure(monkeypatch)
    tenant_id = str(uuid4())
    row = {
        "id": "44444444-4444-4444-8444-444444444444",
        "user_id": "33333333-3333-4333-8333-333333333333",
        "expires_at": datetime.now(timezone.utc) + timedelta(hours=1),
        "revoked_at": datetime.now(timezone.utc),
        "email": "operator@example.test",
        "display_name": "Test Operator",
        "role": "security_admin",
    }

    @contextmanager
    def fake_tenant_connection(_tenant):
        class Connection:
            def execute(self, *_args):
                class Result:
                    def fetchone(self):
                        return row
                return Result()
        yield Connection()

    monkeypatch.setattr(browser_oidc, "tenant_connection", fake_tenant_connection)
    with TestClient(app()) as client:
        client.cookies.set(browser_oidc.SESSION_COOKIE, _session_token(tenant_id))
        response = client.get("/auth/me")
    assert response.status_code == 401
    assert "revoked" in response.json()["detail"]


def test_logout_revokes_database_session_and_clears_cookie(monkeypatch):
    configure(monkeypatch)
    tenant_id = str(uuid4())
    executed = []

    @contextmanager
    def fake_tenant_connection(_tenant):
        class Connection:
            def execute(self, query, params):
                executed.append((query, params))
        yield Connection()

    monkeypatch.setattr(browser_oidc, "tenant_connection", fake_tenant_connection)
    with TestClient(app()) as client:
        client.cookies.set(browser_oidc.SESSION_COOKIE, _session_token(tenant_id))
        response = client.post(
            "/auth/logout",
            headers={"Origin": "https://app.example.test"},
        )
    assert response.status_code == 200
    assert response.json() == {"status": "logged_out"}
    assert len(executed) == 1
    assert "UPDATE user_sessions SET revoked_at=now()" in executed[0][0]
    assert executed[0][1] == (
        "44444444-4444-4444-8444-444444444444", tenant_id,
    )
    assert browser_oidc.SESSION_COOKIE in response.headers.get("set-cookie", "")


def test_logout_reports_incomplete_when_session_store_is_unavailable(monkeypatch):
    configure(monkeypatch)
    tenant_id = str(uuid4())

    def unavailable_tenant_connection(_tenant):
        raise psycopg.OperationalError("database unavailable")

    monkeypatch.setattr(browser_oidc, "tenant_connection", unavailable_tenant_connection)
    with TestClient(app()) as client:
        client.cookies.set(browser_oidc.SESSION_COOKIE, _session_token(tenant_id))
        response = client.post(
            "/auth/logout",
            headers={"Origin": "https://app.example.test"},
        )
    assert response.status_code == 503
    assert response.json()["status"] == "logout_incomplete"
    assert browser_oidc.SESSION_COOKIE in response.headers.get("set-cookie", "")
