from urllib.parse import parse_qs, urlparse
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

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
