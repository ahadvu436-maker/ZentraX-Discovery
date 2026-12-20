"""OIDC authorization-code + PKCE transaction primitives.

This module creates short-lived protocol values and validates the authorization
response. Callers must persist state, nonce, code_verifier and the selected
issuer/client/redirect binding in a server-side session or equivalent protected
store; never put the verifier in a browser URL, log it, or trust browser-supplied
transaction metadata. This is not a complete OIDC client or login/session flow.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


class OIDCFlowError(ValueError):
    """Raised when an OIDC authorization transaction is unsafe or invalid."""


@dataclass(frozen=True)
class OIDCAuthTransaction:
    authorization_url: str
    state: str
    nonce: str
    code_verifier: str
    redirect_uri: str


def _https_url(value: str, label: str, *, allow_loopback_http: bool = False) -> None:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise OIDCFlowError(f"{label} is invalid")
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        # Accessing port also validates malformed port syntax.
        _ = parsed.port
    except ValueError as exc:
        raise OIDCFlowError(f"{label} is invalid") from exc
    loopback = host in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (
        allow_loopback_http and parsed.scheme == "http" and loopback
    ):
        raise OIDCFlowError(f"{label} must use HTTPS")
    if not parsed.netloc or not host or parsed.username or parsed.password:
        raise OIDCFlowError(f"{label} must be an absolute URL without credentials")
    if parsed.fragment:
        raise OIDCFlowError(f"{label} must not contain a fragment")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def build_oidc_authorization_request(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    scopes: tuple[str, ...] | list[str] = ("openid", "profile", "email"),
    allow_insecure_loopback_redirect: bool = False,
) -> OIDCAuthTransaction:
    """Create an authorization URL and fresh state/nonce/S256 PKCE secrets."""
    _https_url(authorization_endpoint, "Authorization endpoint")
    if not isinstance(allow_insecure_loopback_redirect, bool):
        raise OIDCFlowError("Loopback HTTP development flag must be boolean")
    _https_url(
        redirect_uri, "Redirect URI",
        allow_loopback_http=allow_insecure_loopback_redirect,
    )
    if not isinstance(client_id, str) or not client_id or len(client_id) > 512:
        raise OIDCFlowError("OIDC client ID is invalid")
    if not isinstance(scopes, (tuple, list)) or not scopes or any(
        not isinstance(scope, str) or not scope or any(ch.isspace() for ch in scope)
        for scope in scopes
    ):
        raise OIDCFlowError("OIDC scopes must be non-empty scope tokens")
    if "openid" not in scopes or len(set(scopes)) != len(scopes):
        raise OIDCFlowError("OIDC scopes must include openid and contain no duplicates")

    endpoint = urlsplit(authorization_endpoint)
    existing = parse_qsl(endpoint.query, keep_blank_values=True, strict_parsing=False)
    reserved = {"client_id", "redirect_uri", "response_type", "scope", "state",
                "nonce", "code_challenge", "code_challenge_method"}
    if any(key in reserved for key, _ in existing):
        raise OIDCFlowError("Authorization endpoint contains reserved OAuth parameters")

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    params = existing + [
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", " ".join(scopes)),
        ("state", state),
        ("nonce", nonce),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]
    authorization_url = urlunsplit((
        endpoint.scheme, endpoint.netloc, endpoint.path,
        urlencode(params), "",
    ))
    return OIDCAuthTransaction(
        authorization_url=authorization_url,
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        redirect_uri=redirect_uri,
    )


def validate_oidc_authorization_callback(
    callback_url: str,
    *,
    expected_state: str,
    expected_redirect_uri: str,
    expected_issuer: str | None = None,
) -> str:
    """Validate state and return one authorization code; does not exchange it.

    The caller must also bind the callback to the exact registered redirect URI,
    issuer, client and browser session saved with the transaction. In a
    multi-issuer deployment, use distinct redirect URIs or require and validate
    the authorization-response 'iss' parameter to prevent issuer mix-up.
    """
    if not isinstance(callback_url, str) or len(callback_url) > 8192:
        raise OIDCFlowError("OIDC callback URL is invalid")
    validate_oidc_callback_redirect(
        callback_url, expected_redirect_uri=expected_redirect_uri
    )
    if not isinstance(expected_state, str) or not expected_state:
        raise OIDCFlowError("Expected OIDC state is missing")
    try:
        parsed = urlsplit(callback_url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
    except ValueError as exc:
        raise OIDCFlowError("OIDC callback query is malformed") from exc
    if parsed.fragment:
        raise OIDCFlowError("OIDC callback must not contain a fragment")

    values: dict[str, str] = {}
    for key, value in pairs:
        if key in {"state", "code", "error", "iss"}:
            if key in values:
                raise OIDCFlowError("OIDC callback contains duplicate security parameters")
            values[key] = value

    actual_state = values.get("state")
    if not isinstance(actual_state, str) or not hmac.compare_digest(
        actual_state, expected_state
    ):
        raise OIDCFlowError("OIDC callback state validation failed")
    if expected_issuer is not None and values.get("iss") != expected_issuer:
        raise OIDCFlowError("OIDC authorization response issuer mismatch")
    if values.get("error"):
        raise OIDCFlowError("OIDC provider returned an authorization error")
    code = values.get("code")
    if not isinstance(code, str) or not code or len(code) > 4096:
        raise OIDCFlowError("OIDC authorization code is missing or invalid")
    return code



def validate_oidc_callback_redirect(
    callback_url: str,
    *,
    expected_redirect_uri: str,
) -> None:
    """Require the callback to arrive at the exact registered HTTPS endpoint.

    Query parameters are intentionally excluded because the authorization
    response carries code/state there. Scheme, authority and path must match.
    Call this before parsing callback parameters. Loopback HTTP is not accepted
    here; it is only a local-development option when building the request.
    """
    _https_url(expected_redirect_uri, "Expected redirect URI")
    _https_url(callback_url, "OIDC callback URL")
    actual = urlsplit(callback_url)
    expected = urlsplit(expected_redirect_uri)
    if (actual.scheme.lower(), actual.netloc.lower(), actual.path) != (
        expected.scheme.lower(), expected.netloc.lower(), expected.path
    ):
        raise OIDCFlowError("OIDC callback redirect URI mismatch")
