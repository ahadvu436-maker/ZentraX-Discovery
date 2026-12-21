"""Offline-verifiable OIDC ID-token validation using a pre-fetched JWKS.

JWKS retrieval, authorization-code exchange, state/PKCE handling, and browser
session issuance belong in a separately configured OIDC client. This module
only validates a compact RS256 ID token against caller-supplied trusted keys.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class OIDCValidationError(ValueError):
    """Raised when an OIDC ID token cannot be safely validated."""


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or any(c not in
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in value):
        raise OIDCValidationError("Malformed base64url value")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise OIDCValidationError("Malformed base64url value") from exc


def _json_object(raw: bytes) -> dict[str, Any]:
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise OIDCValidationError("Duplicate JSON member in token")
            value[key] = item
        return value

    try:
        value = json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    except OIDCValidationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OIDCValidationError("Malformed token JSON") from exc
    if not isinstance(value, dict):
        raise OIDCValidationError("Token sections must be JSON objects")
    return value


def _integer_claim(claims: dict[str, Any], name: str, *, required: bool = True) -> int | None:
    value = claims.get(name)
    if value is None and not required:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise OIDCValidationError(f"Invalid {name} claim")
    return value


def verify_oidc_id_token(
    token: str,
    *,
    jwks: dict[str, Any],
    issuer: str,
    audience: str,
    nonce: str | None = None,
    now: int | None = None,
    leeway_seconds: int = 60,
) -> dict[str, Any]:
    """Verify an RS256 OIDC ID token and return validated claims.

    The caller must obtain JWKS only from the issuer's trusted HTTPS
    discovery document and must implement state/PKCE and code exchange.
    """
    if not isinstance(token, str) or len(token) > 16384:
        raise OIDCValidationError("ID token is missing or too large")
    if not issuer or not audience or not isinstance(jwks, dict):
        raise OIDCValidationError("Trusted issuer, audience and JWKS are required")
    if isinstance(leeway_seconds, bool) or not isinstance(leeway_seconds, int) or not 0 <= leeway_seconds <= 300:
        raise OIDCValidationError("Invalid clock leeway")
    parts = token.split(".")
    if len(parts) != 3:
        raise OIDCValidationError("ID token must be a compact JWT")
    header = _json_object(_b64url_decode(parts[0]))
    claims = _json_object(_b64url_decode(parts[1]))
    signature = _b64url_decode(parts[2])

    if header.get("alg") != "RS256" or header.get("crit") or header.get("b64") is False:
        raise OIDCValidationError("Unsupported or unsafe JWT header")
    kid = header.get("kid")
    keys = jwks.get("keys")
    if not isinstance(kid, str) or not isinstance(keys, list):
        raise OIDCValidationError("Trusted JWKS key identifier is missing")
    matches = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
    if len(matches) != 1:
        raise OIDCValidationError("ID token signing key is unknown or ambiguous")
    key = matches[0]
    if key.get("kty") != "RSA" or key.get("use", "sig") != "sig" or key.get("alg", "RS256") != "RS256":
        raise OIDCValidationError("JWKS key is not an RS256 signing key")
    try:
        n = int.from_bytes(_b64url_decode(key["n"]), "big")
        e = int.from_bytes(_b64url_decode(key["e"]), "big")
        public_key = rsa.RSAPublicNumbers(e, n).public_key()
        if public_key.key_size < 2048:
            raise OIDCValidationError("RSA signing key is too small")
        public_key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"),
                          padding.PKCS1v15(), hashes.SHA256())
    except OIDCValidationError:
        raise
    except Exception as exc:
        raise OIDCValidationError("ID token signature verification failed") from exc

    if claims.get("iss") != issuer:
        raise OIDCValidationError("ID token issuer mismatch")
    aud = claims.get("aud")
    if isinstance(aud, str):
        audiences = [aud]
    elif isinstance(aud, list) and aud and all(isinstance(item, str) for item in aud):
        audiences = aud
    else:
        raise OIDCValidationError("Invalid audience claim")
    if audience not in audiences:
        raise OIDCValidationError("ID token audience mismatch")
    if len(audiences) > 1 and claims.get("azp") != audience:
        raise OIDCValidationError("Authorized party mismatch")
    if "azp" in claims and claims["azp"] != audience:
        raise OIDCValidationError("Authorized party mismatch")

    current = int(time.time()) if now is None else now
    exp = _integer_claim(claims, "exp")
    iat = _integer_claim(claims, "iat")
    nbf = _integer_claim(claims, "nbf", required=False)
    if exp <= current - leeway_seconds or iat > current + leeway_seconds:
        raise OIDCValidationError("ID token is expired or issued in the future")
    if nbf is not None and nbf > current + leeway_seconds:
        raise OIDCValidationError("ID token is not yet valid")
    if exp <= iat:
        raise OIDCValidationError("ID token lifetime is invalid")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise OIDCValidationError("ID token subject is missing")
    if nonce is not None:
        actual_nonce = claims.get("nonce")
        if not isinstance(actual_nonce, str) or not hmac.compare_digest(actual_nonce, nonce):
            raise OIDCValidationError("OIDC nonce mismatch")
    return claims

def enforce_mfa_claims(
    claims: dict[str, Any],
    *,
    required: bool = True,
    now: int | None = None,
    max_age_seconds: int = 300,
    future_leeway_seconds: int = 60,
) -> None:
    """Require explicit, recent IdP-attested MFA evidence before session issuance.

    Generic method labels such as otp, hwk, fido2 or webauthn are not proof
    that two independent factors were used. Only the issuer's signed "mfa"
    assertion is accepted; the issuer's policy must be independently checked.
    """
    if not required:
        return
    if not isinstance(claims, dict):
        raise OIDCValidationError("MFA evidence is missing")
    if (isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int)
            or not 1 <= max_age_seconds <= 3600):
        raise OIDCValidationError("Invalid MFA maximum age policy")
    if (isinstance(future_leeway_seconds, bool)
            or not isinstance(future_leeway_seconds, int)
            or not 0 <= future_leeway_seconds <= 300):
        raise OIDCValidationError("Invalid MFA clock tolerance")
    amr = claims.get("amr")
    if not isinstance(amr, list) or not all(isinstance(item, str) for item in amr):
        raise OIDCValidationError("MFA evidence is missing or malformed")
    if "mfa" not in {item.lower() for item in amr}:
        raise OIDCValidationError("An explicit IdP-attested MFA assertion is required")
    auth_time = claims.get("auth_time")
    if isinstance(auth_time, bool) or not isinstance(auth_time, int) or auth_time <= 0:
        raise OIDCValidationError("MFA authentication time is missing or invalid")
    current = int(time.time()) if now is None else now
    if auth_time > current + future_leeway_seconds:
        raise OIDCValidationError("MFA authentication time is in the future")
    if current - auth_time > max_age_seconds:
        raise OIDCValidationError("MFA authentication is too old")
