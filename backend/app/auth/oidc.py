"""OIDC JWT validation with explicit issuer, audience and MFA claim checks.

The application supplies a configured JWKS client. Do not accept issuer/JWKS
URLs from request parameters, and do not log bearer tokens or decoded claims.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any
import jwt
import hmac

MFA_AMR_VALUES = frozenset({"mfa", "otp", "hwk", "swk", "webauthn", "sms", "totp"})

class OIDCAuthenticationError(ValueError):
    pass

@dataclass(frozen=True)
class OIDCIdentity:
    issuer: str
    subject: str
    email: str
    email_verified: bool
    claims: dict[str, Any]

def verify_oidc_token(
    token: str, *, jwks_client, issuer: str, audience: str,
    require_mfa: bool = True,
    expected_nonce: str | None = None,
) -> OIDCIdentity:
    if not isinstance(token,str) or not token or len(token)>16384:
        raise OIDCAuthenticationError("bearer token is missing or invalid")
    if not issuer.startswith("https://") or not audience:
        raise OIDCAuthenticationError("OIDC issuer and audience must be configured")
    try:
        signing_key = jwks_client.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token, signing_key, algorithms=["RS256","ES256"],
            issuer=issuer, audience=audience,
            options={"require":["exp","iat","iss","aud","sub"]},
            leeway=30,
        )
    except Exception as exc:
        raise OIDCAuthenticationError("OIDC token validation failed") from exc
    token_audience = claims.get("aud")
    if isinstance(token_audience, list) and len(token_audience) > 1:
        if claims.get("azp") != audience:
            raise OIDCAuthenticationError("OIDC authorized party claim is invalid")
    if expected_nonce is not None:
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
            raise OIDCAuthenticationError("OIDC nonce validation failed")
    subject = claims.get("sub")
    email = claims.get("email")
    email_verified = claims.get("email_verified") is True
    if not isinstance(subject,str) or not subject or len(subject)>255:
        raise OIDCAuthenticationError("OIDC subject is invalid")
    if not isinstance(email,str) or "@" not in email or not email_verified:
        raise OIDCAuthenticationError("verified email claim is required")
    if require_mfa:
        amr = claims.get("amr", [])
        normalized = {item.lower() for item in amr if isinstance(item, str)} if isinstance(amr, list) else set()
        factor_classes = set()
        if normalized.intersection({"pwd", "pin", "passphrase"}):
            factor_classes.add("knowledge")
        if normalized.intersection({"otp", "sms", "hwk", "swk", "webauthn"}):
            factor_classes.add("possession")
        if normalized.intersection({"face", "fpt", "iris", "retina"}):
            factor_classes.add("biometric")
        # Accept an explicit provider MFA marker or at least two distinct factors.
        # Do not treat a lone OTP or an arbitrary non-empty ACR as MFA proof.
        mfa_acr = claims.get("zentrax_mfa_verified") is True
        if not (("mfa" in normalized) or len(factor_classes) >= 2 or mfa_acr):
            raise OIDCAuthenticationError("MFA-authenticated session is required")
    return OIDCIdentity(
        issuer=claims["iss"], subject=subject, email=email,
        email_verified=email_verified, claims=claims,
    )
