"""OIDC Authorization Code + PKCE browser login and revocable server sessions.

All endpoints require trusted deployment configuration. The callback accepts only
provider-signed ID tokens; membership is provisioned out of band and never inferred
from email. Access/refresh tokens are not stored in browser cookies.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlparse
from uuid import UUID

import httpx
import jwt
import psycopg
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from itsdangerous import BadSignature, URLSafeTimedSerializer
from jwt import PyJWKClient

from backend.app.auth.identity_store import MembershipNotFoundError, resolve_membership
from backend.app.auth.oidc import OIDCAuthenticationError, verify_oidc_token
from backend.app.persistence.postgres import (
    PostgresConfigurationError, normalize_tenant_id, tenant_connection,
)

router = APIRouter(prefix="/auth", tags=["browser-auth"])
SESSION_COOKIE = "zentrax_session"
STATE_COOKIE = "zentrax_oidc_state"
SESSION_ISSUER = "https://zentraxappai.com/session"
SESSION_AUDIENCE = "zentrax-discovery-browser"
SESSION_TTL_SECONDS = 8 * 60 * 60
STATE_TTL_SECONDS = 600


def _config() -> dict[str, str]:
    keys = {
        "issuer": "ZENTRAX_OIDC_ISSUER",
        "client_id": "ZENTRAX_OIDC_CLIENT_ID",
        "client_secret": "ZENTRAX_OIDC_CLIENT_SECRET",
        "authorization_endpoint": "ZENTRAX_OIDC_AUTHORIZATION_ENDPOINT",
        "token_endpoint": "ZENTRAX_OIDC_TOKEN_ENDPOINT",
        "jwks_url": "ZENTRAX_OIDC_JWKS_URL",
        "redirect_uri": "ZENTRAX_OIDC_REDIRECT_URI",
        "session_secret": "ZENTRAX_SESSION_SECRET",
    }
    values = {name: os.getenv(env, "").strip() for name, env in keys.items()}
    if any(not value for value in values.values()):
        raise HTTPException(status_code=503, detail="OIDC browser login is not configured")
    for name in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_url", "redirect_uri"):
        parsed = urlparse(values[name])
        if parsed.scheme != "https" or not parsed.netloc:
            raise HTTPException(status_code=503, detail="OIDC endpoints must use HTTPS")
    if len(values["session_secret"]) < 32:
        raise HTTPException(status_code=503, detail="Session signing secret must be at least 32 characters")
    mfa_setting = os.getenv("ZENTRAX_OIDC_REQUIRE_MFA", "true").lower()
    if mfa_setting not in {"true", "false"}:
        raise HTTPException(status_code=503, detail="OIDC MFA policy configuration is invalid")
    return values


def _serializer(secret: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret, salt="zentrax-oidc-state-v1")


def _secure_cookie() -> bool:
    value = os.getenv("ZENTRAX_COOKIE_SECURE", "true").lower()
    if value not in {"true", "false"}:
        raise HTTPException(status_code=503, detail="Cookie security configuration is invalid")
    if os.getenv("ZENTRAX_ENV", "development").lower() == "production" and value != "true":
        raise HTTPException(status_code=503, detail="Secure cookies are mandatory in production")
    return value == "true"


def _state_cookie(response, signed_state: str) -> None:
    response.set_cookie(
        STATE_COOKIE, signed_state, max_age=STATE_TTL_SECONDS, httponly=True,
        secure=_secure_cookie(), samesite="lax", path="/auth/oidc",
    )


@router.get("/oidc/login/{tenant_id}")
def oidc_login(tenant_id: str):
    cfg = _config()
    try:
        tenant = normalize_tenant_id(tenant_id)
    except PostgresConfigurationError:
        raise HTTPException(status_code=400, detail="Invalid tenant")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = __import__("base64").urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    state_payload = {"state": state, "nonce": nonce, "verifier": verifier, "tenant": tenant}
    signed_state = _serializer(cfg["session_secret"]).dumps(state_payload)
    query = urlencode({
        "client_id": cfg["client_id"],
        "response_type": "code",
        "redirect_uri": cfg["redirect_uri"],
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    response = RedirectResponse(cfg["authorization_endpoint"] + "?" + query, status_code=302)
    _state_cookie(response, signed_state)
    return response


@router.get("/oidc/callback")
async def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    cfg = _config()
    if error or not code or len(code) > 4096 or not state or len(state) > 512:
        raise HTTPException(status_code=400, detail="OIDC authorization response is invalid")
    signed_state = request.cookies.get(STATE_COOKIE, "")
    try:
        data = _serializer(cfg["session_secret"]).loads(signed_state, max_age=STATE_TTL_SECONDS)
    except (BadSignature, TypeError):
        raise HTTPException(status_code=400, detail="OIDC login state is missing or expired")
    if not isinstance(data, dict) or not hmac.compare_digest(str(data.get("state", "")), state):
        raise HTTPException(status_code=400, detail="OIDC login state did not match")
    try:
        tenant = normalize_tenant_id(data["tenant"])
        verifier = data["verifier"]
        nonce = data["nonce"]
    except (KeyError, TypeError, PostgresConfigurationError):
        raise HTTPException(status_code=400, detail="OIDC login state is invalid")

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0), follow_redirects=False) as client:
            token_response = await client.post(
                cfg["token_endpoint"],
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": cfg["redirect_uri"],
                    "client_id": cfg["client_id"],
                    "client_secret": cfg["client_secret"],
                    "code_verifier": verifier,
                },
                headers={"Accept": "application/json"},
            )
        if token_response.status_code != 200:
            raise OIDCAuthenticationError("OIDC token exchange was rejected")
        token_data = token_response.json()
        id_token = token_data.get("id_token") if isinstance(token_data, dict) else None
        if not isinstance(id_token, str) or not id_token:
            raise OIDCAuthenticationError("OIDC provider did not return an ID token")
        identity = verify_oidc_token(
            id_token,
            jwks_client=PyJWKClient(cfg["jwks_url"], timeout=5),
            issuer=cfg["issuer"],
            audience=cfg["client_id"],
            expected_nonce=nonce,
            require_mfa=os.getenv("ZENTRAX_OIDC_REQUIRE_MFA", "true").lower() == "true",
        )
        membership = resolve_membership(
            tenant_id=tenant, issuer=identity.issuer, subject=identity.subject,
        )
    except MembershipNotFoundError:
        raise HTTPException(status_code=403, detail="User is not a member of this tenant")
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="Tenant identity service is unavailable")
    except (httpx.HTTPError, ValueError, KeyError, OIDCAuthenticationError):
        raise HTTPException(status_code=401, detail="OIDC authentication failed")

    session_id = str(UUID(bytes=secrets.token_bytes(16), version=4))
    expires = datetime.now(timezone.utc) + timedelta(seconds=SESSION_TTL_SECONDS)
    try:
        with tenant_connection(tenant) as conn:
            conn.execute(
                """INSERT INTO user_sessions (id,tenant_id,user_id,expires_at)
                   VALUES (%s,%s,%s,%s)""",
                (session_id, tenant, membership["user_id"], expires),
            )
    except Exception:
        raise HTTPException(status_code=503, detail="Unable to establish browser session")

    session_claims = {
        "iss": SESSION_ISSUER, "aud": SESSION_AUDIENCE,
        "sub": str(membership["user_id"]), "tenant_id": tenant,
        "role": membership["role"], "email": membership["email"],
        "sid": session_id, "iat": datetime.now(timezone.utc),
        "exp": expires,
    }
    signed_session = jwt.encode(session_claims, cfg["session_secret"], algorithm="HS256")
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(STATE_COOKIE, path="/auth/oidc")
    response.set_cookie(
        SESSION_COOKIE, signed_session, max_age=SESSION_TTL_SECONDS, httponly=True,
        secure=_secure_cookie(), samesite="lax", path="/",
    )
    return response


def _active_session(request: Request) -> tuple[dict, dict]:
    cfg = _config()
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token or len(token) > 8192:
        raise HTTPException(status_code=401, detail="Browser session is required")
    try:
        claims = jwt.decode(
            token, cfg["session_secret"], algorithms=["HS256"],
            issuer=SESSION_ISSUER, audience=SESSION_AUDIENCE,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "sid", "tenant_id", "role"]},
            leeway=10,
        )
        tenant = normalize_tenant_id(claims["tenant_id"])
        session_id = str(UUID(claims["sid"]))
    except (jwt.PyJWTError, KeyError, TypeError, PostgresConfigurationError):
        raise HTTPException(status_code=401, detail="Browser session is invalid or expired")
    try:
        with tenant_connection(tenant) as conn:
            row = conn.execute(
                """SELECT s.id,s.user_id,s.expires_at,s.revoked_at,u.email,u.display_name,m.role
                   FROM user_sessions s
                   JOIN users u ON u.id=s.user_id
                   JOIN tenant_memberships m ON m.user_id=s.user_id AND m.tenant_id=s.tenant_id
                   WHERE s.id=%s AND s.tenant_id=%s""",
                (session_id, tenant),
            ).fetchone()
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="Browser session store is unavailable")
    if row is None or row["revoked_at"] is not None or row["expires_at"] <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Browser session has been revoked or expired")
    if str(row["user_id"]) != claims["sub"] or row["role"] != claims["role"]:
        raise HTTPException(status_code=401, detail="Browser session membership changed")
    return claims, dict(row)


@router.get("/me")
def session_me(request: Request):
    claims, row = _active_session(request)
    return {
        "user_id": claims["sub"], "tenant_id": claims["tenant_id"],
        "email": row["email"], "display_name": row["display_name"],
        "role": row["role"], "expires_at": row["expires_at"].isoformat(),
    }


@router.post("/logout")
def session_logout(request: Request):
    cfg = _config()
    origin = request.headers.get("origin")
    redirect = urlparse(cfg["redirect_uri"])
    expected_origin = f"{redirect.scheme}://{redirect.netloc}"
    if not origin or not hmac.compare_digest(origin.rstrip("/"), expected_origin):
        raise HTTPException(status_code=403, detail="Logout origin validation failed")
    token = request.cookies.get(SESSION_COOKIE, "")
    if token:
        try:
            claims = jwt.decode(
                token, cfg["session_secret"], algorithms=["HS256"],
                issuer=SESSION_ISSUER, audience=SESSION_AUDIENCE,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "sid", "tenant_id"]},
                leeway=10,
            )
            tenant = normalize_tenant_id(claims["tenant_id"])
            session_id = str(UUID(claims["sid"]))
            with tenant_connection(tenant) as conn:
                conn.execute(
                    """UPDATE user_sessions SET revoked_at=now()
                       WHERE id=%s AND tenant_id=%s AND revoked_at IS NULL""",
                    (session_id, tenant),
                )
        except (jwt.PyJWTError, KeyError, TypeError, PostgresConfigurationError):
            pass
        except psycopg.Error:
            # Remove the local browser cookie, but do not claim server-side
            # revocation succeeded while the session store is unavailable.
            response = JSONResponse(
                {"status": "logout_incomplete", "detail": "Session revocation could not be confirmed."},
                status_code=503,
            )
            response.delete_cookie(SESSION_COOKIE, path="/")
            response.delete_cookie(STATE_COOKIE, path="/auth/oidc")
            return response
    response = JSONResponse({"status": "logged_out"})
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(STATE_COOKIE, path="/auth/oidc")
    return response
