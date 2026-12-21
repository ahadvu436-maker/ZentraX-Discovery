"""OIDC authorization-code + PKCE login and opaque PostgreSQL sessions.

This module deliberately supports one operator-configured issuer and tenant.
Only pre-provisioned tenant memberships may sign in; callback never grants a
role or creates a membership. Configure HTTPS issuer/client/redirect values.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import secrets
import time
import urllib.parse
import httpx
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from backend.app.security.rbac import Permission, Role, authorize, AuthorizationError
from fastapi.responses import RedirectResponse

from backend.app.auth.oidc import OIDCValidationError, verify_oidc_id_token, enforce_mfa_claims
from backend.app.postgres_runtime import pooled_connection
from backend.app.postgres_audit_chain import append_audit_event

router = APIRouter(prefix="/auth/oidc", tags=["authentication"])
COOKIE_NAME = "__Host-zx_session"
STATE_COOKIE_NAME = "__Host-zx_oidc_state"
SESSION_SECONDS = 8 *  60 * 60
STATE_SECONDS = 5 * 60


def _config() -> dict[str, str]:
    keys = ("ZENTRAX_OIDC_ISSUER", "ZENTRAX_OIDC_CLIENT_ID",
            "ZENTRAX_OIDC_REDIRECT_URI", "ZENTRAX_OIDC_TENANT_ID")
    cfg = {key: os.getenv(key, "").strip() for key in keys}
    if any(not value for value in cfg.values()):
        raise HTTPException(503, "OIDC is not configured")
    try:
        UUID(cfg["ZENTRAX_OIDC_TENANT_ID"])
        issuer = urllib.parse.urlparse(cfg["ZENTRAX_OIDC_ISSUER"])
        redirect = urllib.parse.urlparse(cfg["ZENTRAX_OIDC_REDIRECT_URI"])
        if issuer.scheme != "https" or not issuer.netloc or redirect.scheme != "https" or not redirect.netloc:
            raise ValueError()
    except ValueError as exc:
        raise HTTPException(503, "OIDC issuer, tenant or redirect configuration is invalid") from exc
    return cfg


def _expected_browser_origin(cfg: dict[str, str]) -> str:
    redirect = urllib.parse.urlparse(cfg["ZENTRAX_OIDC_REDIRECT_URI"])
    return f"{redirect.scheme}://{redirect.netloc}"


def _require_same_origin(request: Request, cfg: dict[str, str]) -> None:
    origin = request.headers.get("origin")
    fetch_site = request.headers.get("sec-fetch-site", "").lower()
    if origin != _expected_browser_origin(cfg) or fetch_site == "cross-site":
        raise HTTPException(403, "Cross-origin browser request rejected")


def _https_json(url: str, *, data: bytes | None = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    """Fetch bounded OIDC JSON over HTTPS without following redirects."""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise HTTPException(502, "OIDC provider URL is invalid") from exc
    if (
        parsed.scheme != "https" or not parsed.netloc or not host
        or parsed.username or parsed.password or parsed.fragment
    ):
        raise HTTPException(502, "OIDC provider URL must be an absolute HTTPS URL")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise HTTPException(502, "OIDC provider URL must not target a private or reserved IP address")

    method = "POST" if data is not None else "GET"
    try:
        chunks: list[bytes] = []
        total = 0
        with httpx.stream(
            method, url, content=data, headers=headers or {},
            timeout=8.0, follow_redirects=False,
        ) as response:
            response.raise_for_status()
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total > 1_000_000:
                    raise ValueError("OIDC provider response is too large")
                chunks.append(chunk)
        result = json.loads(b"".join(chunks))
        if not isinstance(result, dict):
            raise ValueError("invalid JSON object")
        return result
    except (httpx.HTTPError, ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(502, "OIDC provider request failed") from exc


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _tenant_context(connection: Any, tenant_id: str) -> None:
    connection.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))


def _discovery(issuer: str) -> dict[str, Any]:
    metadata = _https_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if metadata.get("issuer") != issuer:
        raise HTTPException(502, "OIDC discovery issuer does not match configured issuer")
    return metadata


@router.get("/login")
def login() -> RedirectResponse:
    cfg = _config()
    metadata = _discovery(cfg["ZENTRAX_OIDC_ISSUER"])
    authorization_endpoint = metadata.get("authorization_endpoint")
    if not isinstance(authorization_endpoint, str) or not authorization_endpoint.startswith("https://"):
        raise HTTPException(502, "OIDC authorization endpoint is invalid")
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    browser_binding = secrets.token_urlsafe(32)
    challenge = _b64(hashlib.sha256(verifier.encode("ascii")).digest())
    tenant_id = str(UUID(cfg["ZENTRAX_OIDC_TENANT_ID"]))
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        connection.execute("DELETE FROM oidc_login_states WHERE tenant_id=%s AND expires_at <= now()", (tenant_id,))
        connection.execute("DELETE FROM auth_sessions WHERE tenant_id=%s AND expires_at <= now()", (tenant_id,))
        connection.execute(
            """INSERT INTO oidc_login_states(
                   state_hash,tenant_id,nonce,code_verifier,browser_binding_hash,expires_at
               ) VALUES (%s,%s,%s,%s,%s,now() + (%s * interval '1 second'))""",
            (_hash(state), tenant_id, nonce, verifier, _hash(browser_binding), STATE_SECONDS),
        )
    query = urllib.parse.urlencode({
        "client_id": cfg["ZENTRAX_OIDC_CLIENT_ID"],
        "response_type": "code", "scope": "openid profile email",
        "redirect_uri": cfg["ZENTRAX_OIDC_REDIRECT_URI"],
        "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
        "max_age": "0",
    })
    redirect = RedirectResponse(authorization_endpoint + "?" + query, status_code=302)
    redirect.set_cookie(
        STATE_COOKIE_NAME, browser_binding, max_age=STATE_SECONDS, httponly=True,
        secure=True, samesite="lax", path="/",
    )
    return redirect


@router.get("/callback")
def callback(code: str, state: str, request: Request) -> Response:
    if not code or len(code) > 4096 or not state or len(state) > 512:
        raise HTTPException(400, "Invalid OIDC callback")
    cfg = _config()
    browser_binding = request.cookies.get(STATE_COOKIE_NAME)
    if not browser_binding:
        raise HTTPException(400, "OIDC browser transaction cookie is missing")
    tenant_id = str(UUID(cfg["ZENTRAX_OIDC_TENANT_ID"]))
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        row = connection.execute(
            """DELETE FROM oidc_login_states
               WHERE state_hash=%s AND tenant_id=%s
                 AND browser_binding_hash=%s AND expires_at > now()
               RETURNING nonce, code_verifier""",
            (_hash(state), tenant_id, _hash(browser_binding)),
        ).fetchone()
    if not row:
        raise HTTPException(400, "OIDC state is invalid, expired or already used")
    metadata = _discovery(cfg["ZENTRAX_OIDC_ISSUER"])
    token_endpoint, jwks_uri = metadata.get("token_endpoint"), metadata.get("jwks_uri")
    if not all(isinstance(x, str) and x.startswith("https://") for x in (token_endpoint, jwks_uri)):
        raise HTTPException(502, "OIDC provider metadata is invalid")
    form = urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": cfg["ZENTRAX_OIDC_REDIRECT_URI"],
        "client_id": cfg["ZENTRAX_OIDC_CLIENT_ID"],
        "code_verifier": row[1],
    }).encode("ascii")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    client_secret = os.getenv("ZENTRAX_OIDC_CLIENT_SECRET")
    if client_secret:
        basic = base64.b64encode((cfg["ZENTRAX_OIDC_CLIENT_ID"] + ":" + client_secret).encode()).decode()
        headers["Authorization"] = "Basic " + basic
    tokens = _https_json(token_endpoint, data=form, headers=headers)
    id_token = tokens.get("id_token")
    if not isinstance(id_token, str):
        raise HTTPException(401, "OIDC provider did not return an ID token")
    jwks = _https_json(jwks_uri)
    try:
        claims = verify_oidc_id_token(
            id_token, jwks=jwks, issuer=cfg["ZENTRAX_OIDC_ISSUER"],
            audience=cfg["ZENTRAX_OIDC_CLIENT_ID"], nonce=row[0],
        )
    except OIDCValidationError as exc:
        raise HTTPException(401, "OIDC ID token validation failed") from exc
    # No browser session is issued unless the trusted IdP attests an MFA method.
    try:
        enforce_mfa_claims(claims, required=os.getenv("ZENTRAX_OIDC_REQUIRE_MFA", "true").strip().lower() not in {"0", "false", "no"})
    except OIDCValidationError as exc:
        raise HTTPException(403, "The identity provider did not attest the required MFA") from exc
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise HTTPException(401, "OIDC subject is invalid")
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        membership = connection.execute(
            """SELECT u.id, m.role FROM users u
               JOIN tenant_memberships m ON m.user_id=u.id
               WHERE m.tenant_id=%s AND m.is_active=TRUE AND u.identity_provider=%s AND u.identity_subject=%s""",
            (tenant_id, cfg["ZENTRAX_OIDC_ISSUER"], subject),
        ).fetchone()
        if not membership:
            raise HTTPException(403, "User has no pre-provisioned membership in this tenant")
        existing_session = request.cookies.get(COOKIE_NAME)
        if existing_session:
            connection.execute(
                "DELETE FROM auth_sessions WHERE token_hash=%s AND tenant_id=%s",
                (_hash(existing_session), tenant_id),
            )
        raw_session = secrets.token_urlsafe(48)
        cursor = connection.execute(
            """INSERT INTO auth_sessions(token_hash,tenant_id,user_id,expires_at)
               VALUES (%s,%s,%s,now() + (%s * interval '1 second'))""",
            (_hash(raw_session), tenant_id, membership[0], SESSION_SECONDS),
        )
        append_audit_event(
            cursor, tenant_id=tenant_id, actor_user_id=str(membership[0]),
            action="auth.oidc_login_succeeded", resource_type="auth_session",
            resource_id=_hash(raw_session), authorization_reference=None,
            event_data={"identity_provider": cfg["ZENTRAX_OIDC_ISSUER"]},
        )
    redirect = RedirectResponse("/", status_code=303)
    redirect.delete_cookie(STATE_COOKIE_NAME, path="/", secure=True, httponly=True, samesite="lax")
    redirect.set_cookie(
        COOKIE_NAME, raw_session, max_age=SESSION_SECONDS, httponly=True,
        secure=True, samesite="lax", path="/",
    )
    return redirect


@router.get("/session")
def session_info(request: Request) -> dict[str, Any]:
    raw = request.cookies.get(COOKIE_NAME)
    if not raw:
        raise HTTPException(401, "Not authenticated")
    cfg = _config()
    tenant_id = str(UUID(cfg["ZENTRAX_OIDC_TENANT_ID"]))
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        row = connection.execute(
            """SELECT u.id::text, m.role, s.expires_at
               FROM auth_sessions s JOIN users u ON u.id=s.user_id
               JOIN tenant_memberships m ON m.user_id=u.id AND m.tenant_id=s.tenant_id
               WHERE s.token_hash=%s AND s.tenant_id=%s AND s.expires_at > now() AND m.is_active=TRUE AND m.is_active=TRUE""",
            (_hash(raw), tenant_id),
        ).fetchone()
    if not row:
        raise HTTPException(401, "Session expired or revoked")
    return {"user_id": row[0], "tenant_id": tenant_id, "role": row[1], "expires_at": row[2].isoformat()}


@router.post("/logout")
def logout(request: Request) -> Response:
    cfg = _config()
    _require_same_origin(request, cfg)
    raw = request.cookies.get(COOKIE_NAME)
    if raw:
        tenant_id = str(UUID(cfg["ZENTRAX_OIDC_TENANT_ID"]))
        with pooled_connection() as connection:
            _tenant_context(connection, tenant_id)
            cursor = connection.execute(
                "DELETE FROM auth_sessions WHERE token_hash=%s AND tenant_id=%s RETURNING user_id",
                (_hash(raw), tenant_id),
            )
            deleted = cursor.fetchone()
            if deleted:
                append_audit_event(
                    cursor, tenant_id=tenant_id, actor_user_id=str(deleted[0]),
                    action="auth.oidc_logout", resource_type="auth_session",
                    resource_id=_hash(raw), authorization_reference=None, event_data={},
                )
    response = Response(status_code=204)
    response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="lax")
    response.delete_cookie(STATE_COOKIE_NAME, path="/", secure=True, httponly=True, samesite="lax")
    return response


def resolve_session(request: Request) -> dict[str, str] | None:
    """Return tenant/user/role for an authenticated browser session, else None."""
    raw = request.cookies.get(COOKIE_NAME)
    if not raw:
        return None
    cfg = _config()
    tenant_id = str(UUID(cfg["ZENTRAX_OIDC_TENANT_ID"]))
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        row = connection.execute(
            """SELECT u.id::text, m.role FROM auth_sessions s
               JOIN users u ON u.id=s.user_id
               JOIN tenant_memberships m ON m.user_id=u.id AND m.tenant_id=s.tenant_id
               WHERE s.token_hash=%s AND s.tenant_id=%s AND s.expires_at > now()""",
            (_hash(raw), tenant_id),
        ).fetchone()
    if not row:
        return None
    return {"user_id": row[0], "tenant_id": tenant_id, "role": row[1]}


class MembershipRoleUpdate(BaseModel):
    role: Role


class MembershipStatusUpdate(BaseModel):
    is_active: bool


def _validate_member_deactivation(actor_role: str, target_role: str, is_active: bool,
                                  active_owner_count: int) -> None:
    if actor_role not in {Role.OWNER.value, Role.ADMIN.value}:
        raise HTTPException(403, "Only an owner or admin may manage member status")
    if target_role == Role.OWNER.value and actor_role != Role.OWNER.value:
        raise HTTPException(403, "Only an owner may manage another owner's status")
    if not is_active and target_role == Role.OWNER.value and active_owner_count <= 1:
        raise HTTPException(409, "The tenant must retain at least one active owner")


def _require_session_identity(request: Request, permission: Permission) -> tuple[str, dict[str, str]]:
    identity = resolve_session(request)
    if not identity:
        raise HTTPException(401, "An authenticated OIDC session is required")
    try:
        authorize(identity["role"], permission)
    except AuthorizationError as exc:
        raise HTTPException(403, "Insufficient membership-management permission") from exc
    return identity["tenant_id"], identity


@router.get("/members")
def list_tenant_members(request: Request) -> dict[str, Any]:
    tenant_id, _ = _require_session_identity(request, Permission.MEMBER_MANAGE)
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        rows = connection.execute(
            """SELECT m.user_id::text, m.role, m.is_active
               FROM tenant_memberships m
               WHERE m.tenant_id=%s ORDER BY m.user_id""", (tenant_id,)
        ).fetchall()
    return {"members": [
        {"user_id": row[0], "role": row[1], "is_active": row[2]}
        for row in rows
    ]}


@router.put("/members/{user_id}/role")
def _validate_role_change(actor_role: str, current_role: str | None, new_role: str) -> None:
    """Allow only owners/admins to manage roles; reserve owner privileges for owners."""
    if actor_role not in {Role.OWNER.value, Role.ADMIN.value}:
        raise HTTPException(403, "Only an owner or admin may manage member roles")
    if new_role == Role.OWNER.value and actor_role != Role.OWNER.value:
        raise HTTPException(403, "Only an owner may assign the owner role")
    if current_role == Role.OWNER.value and actor_role != Role.OWNER.value:
        raise HTTPException(403, "Only an owner may change an owner's role")


def update_member_role(user_id: str, payload: MembershipRoleUpdate, request: Request) -> dict[str, str]:
    cfg = _config()
    _require_same_origin(request, cfg)
    tenant_id, actor = _require_session_identity(request, Permission.MEMBER_MANAGE)
    try:
        target_user_id = str(UUID(user_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(422, "User ID must be a UUID") from exc
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        exists = connection.execute("SELECT 1 FROM users WHERE id=%s", (target_user_id,)).fetchone()
        if not exists:
            raise HTTPException(404, "User does not exist")
        current = connection.execute(
            "SELECT role FROM tenant_memberships WHERE tenant_id=%s AND user_id=%s",
            (tenant_id, target_user_id),
        ).fetchone()
        _validate_role_change(actor["role"], current[0] if current else None, payload.role.value)
        if current and current[0] == Role.OWNER.value and payload.role != Role.OWNER:
            owners = connection.execute(
                "SELECT count(*) FROM tenant_memberships WHERE tenant_id=%s AND role='owner'",
                (tenant_id,),
            ).fetchone()[0]
            if owners <= 1:
                raise HTTPException(409, "The tenant must retain at least one owner")
        cursor = connection.execute(
            "SELECT set_tenant_membership_role(%s, %s, %s)",
            (tenant_id, target_user_id, payload.role.value),
        )
        append_audit_event(
            cursor, tenant_id=tenant_id, actor_user_id=actor["user_id"],
            action="identity.membership_role_updated",
            resource_type="tenant_membership", resource_id=target_user_id,
            authorization_reference=None,
            event_data={
                "previous_role": current[0] if current else None,
                "new_role": payload.role.value,
            },
        )
    return {"tenant_id": tenant_id, "user_id": target_user_id, "role": payload.role.value}



@router.put("/members/{user_id}/status")
def update_member_status(user_id: str, payload: MembershipStatusUpdate,
                         request: Request) -> dict[str, Any]:
    cfg = _config()
    _require_same_origin(request, cfg)
    tenant_id, actor = _require_session_identity(request, Permission.MEMBER_MANAGE)
    try:
        target_user_id = str(UUID(user_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(422, "User ID must be a UUID") from exc
    with pooled_connection() as connection:
        _tenant_context(connection, tenant_id)
        current = connection.execute(
            "SELECT role, is_active FROM tenant_memberships WHERE tenant_id=%s AND user_id=%s",
            (tenant_id, target_user_id),
        ).fetchone()
        if not current:
            raise HTTPException(404, "Tenant membership does not exist")
        active_owners = connection.execute(
            "SELECT count(*) FROM tenant_memberships WHERE tenant_id=%s AND role='owner' AND is_active=TRUE",
            (tenant_id,),
        ).fetchone()[0]
        _validate_member_deactivation(actor["role"], current[0], payload.is_active, active_owners)
        cursor = connection.execute(
            "SELECT set_tenant_membership_active(%s, %s, %s)",
            (tenant_id, target_user_id, payload.is_active),
        )
        if not payload.is_active:
            connection.execute(
                "DELETE FROM auth_sessions WHERE tenant_id=%s AND user_id=%s",
                (tenant_id, target_user_id),
            )
        append_audit_event(
            cursor, tenant_id=tenant_id, actor_user_id=actor["user_id"],
            action="identity.membership_activated" if payload.is_active else "identity.membership_deactivated",
            resource_type="tenant_membership", resource_id=target_user_id,
            authorization_reference=None,
            event_data={"previous_active": current[1], "is_active": payload.is_active},
        )
    return {"tenant_id": tenant_id, "user_id": target_user_id, "is_active": payload.is_active}
