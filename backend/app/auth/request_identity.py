"""Resolve authenticated request identity for product API routes.

Browser sessions are checked against the live session and membership rows on
every request. Service API keys remain supported as an explicit machine-client
authentication path.
"""
from __future__ import annotations

import json
import os

from fastapi import Header, HTTPException, Request

from backend.app.auth.browser_oidc import SESSION_COOKIE, _active_session
from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from backend.app.persistence.postgres import PostgresConfigurationError, normalize_tenant_id


def resolve_request_identity(request: Request, api_key: str | None) -> dict[str, str]:
    """Return tenant, current role and auth mechanism; never downgrade bad cookies."""
    if SESSION_COOKIE in request.cookies:
        claims, membership = _active_session(request)
        try:
            tenant_id = normalize_tenant_id(claims["tenant_id"])
        except (KeyError, TypeError, PostgresConfigurationError):
            raise HTTPException(status_code=401, detail="Browser session identity is invalid")
        return {
            "tenant_id": tenant_id,
            "role": str(membership["role"]),
            "auth_type": "browser_session",
            "user_id": str(membership["user_id"]),
        }

    try:
        tenant_id = resolve_tenant(api_key)
        if os.getenv("ZENTRAX_DATABASE_URL", "").strip():
            tenant_id = normalize_tenant_id(tenant_id)
    except (TenantAuthenticationError, PostgresConfigurationError):
        raise HTTPException(status_code=401, detail="A valid tenant API key or browser session is required")

    raw_roles = __import__("os").getenv("ZENTRAX_TENANT_ROLES", "{}")
    try:
        role_map = json.loads(raw_roles)
    except json.JSONDecodeError:
        raise HTTPException(status_code=503, detail="Role configuration is invalid")
    if not isinstance(role_map, dict):
        raise HTTPException(status_code=503, detail="Role configuration is invalid")
    role = role_map.get(tenant_id, "viewer")
    if not isinstance(role, str):
        raise HTTPException(status_code=503, detail="Role configuration is invalid")
    return {"tenant_id": tenant_id, "role": role, "auth_type": "service_api_key"}


def get_request_identity(
    request: Request, x_api_key: str | None = Header(default=None),
) -> dict[str, str]:
    """FastAPI-cached dependency shared by tenant and permission checks."""
    return resolve_request_identity(request, x_api_key)

def validate_browser_csrf_origin(request: Request) -> None:
    """Require the configured application Origin for cookie-authenticated writes."""
    from urllib.parse import urlparse

    if request.method.upper() not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    if not request.url.path.startswith("/api/") or SESSION_COOKIE not in request.cookies:
        return

    configured_redirect = os.getenv("ZENTRAX_OIDC_REDIRECT_URI", "").strip()
    expected = urlparse(configured_redirect)
    origin = request.headers.get("origin", "").strip()
    supplied = urlparse(origin)

    if (
        expected.scheme != "https"
        or not expected.netloc
        or supplied.scheme != "https"
        or not supplied.netloc
        or supplied.path
        or supplied.params
        or supplied.query
        or supplied.fragment
        or not origin
        or origin != f"{expected.scheme}://{expected.netloc}"
    ):
        raise HTTPException(status_code=403, detail="Browser request Origin validation failed")

