import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from backend.app.auth.oidc import OIDCValidationError, verify_oidc_id_token


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def make_fixture(*, claims=None, alg="RS256"):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    jwks = {"keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key",
        "n": b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }]}
    payload = {
        "iss": "https://issuer.example", "aud": "zentrax-client",
        "sub": "user-123", "iat": 1000, "exp": 1600, "nonce": "nonce-123",
    }
    payload.update(claims or {})
    header = {"alg": alg, "kid": "test-key", "typ": "JWT"}
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    signature = private.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{b64(signature)}", jwks


def verify(token, jwks, **kwargs):
    return verify_oidc_id_token(
        token, jwks=jwks, issuer="https://issuer.example",
        audience="zentrax-client", now=1200, nonce="nonce-123", **kwargs,
    )


def test_valid_rs256_id_token_returns_verified_claims():
    token, jwks = make_fixture()
    claims = verify(token, jwks)
    assert claims["sub"] == "user-123"


@pytest.mark.parametrize("claims", [
    {"iss": "https://attacker.example"},
    {"aud": "other-client"},
    {"exp": 1100},
    {"iat": 1300},
    {"nbf": 1300},
    {"nonce": "wrong"},
    {"sub": ""},
    {"exp": 900, "iat": 1000},
])
def test_rejects_invalid_oidc_claims(claims):
    token, jwks = make_fixture(claims=claims)
    with pytest.raises(OIDCValidationError):
        verify(token, jwks)


def test_rejects_wrong_signature():
    token, jwks = make_fixture()
    other_token, _ = make_fixture()
    with pytest.raises(OIDCValidationError):
        verify(other_token, jwks)


def test_rejects_algorithm_confusion_and_unknown_key():
    token, jwks = make_fixture(alg="none")
    with pytest.raises(OIDCValidationError):
        verify(token, jwks)
    token, jwks = make_fixture()
    jwks["keys"][0]["kid"] = "rotated-key"
    with pytest.raises(OIDCValidationError):
        verify(token, jwks)


def test_rejects_multiple_audiences_without_matching_authorized_party():
    token, jwks = make_fixture(claims={"aud": ["zentrax-client", "another-client"]})
    with pytest.raises(OIDCValidationError):
        verify(token, jwks)


def test_rejects_malformed_and_oversized_tokens():
    with pytest.raises(OIDCValidationError):
        verify("not-a-jwt", {"keys": []})
    with pytest.raises(OIDCValidationError):
        verify("x" * 16385, {"keys": []})


def test_rejects_duplicate_json_members_in_signed_token():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    jwks = {"keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key",
        "n": b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }]}
    header = b64(json.dumps({"alg": "RS256", "kid": "test-key"}).encode())
    # Duplicate aud members can be interpreted differently by JWT consumers.
    payload = b64(
        b'{"iss":"https://issuer.example","aud":"zentrax-client",'
        b'"aud":"attacker-client","sub":"user-123","iat":1000,'
        b'"exp":1600,"nonce":"nonce-123"}'
    )
    signing_input = f"{header}.{payload}"
    signature = private.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    token = f"{signing_input}.{b64(signature)}"
    with pytest.raises(OIDCValidationError, match="Duplicate JSON member"):
        verify(token, jwks)
