import jwt
import pytest
from backend.app.auth.oidc import OIDCAuthenticationError, verify_oidc_token

class FakeSigningKey:
    key="test-signing-key"
class FakeJwks:
    def get_signing_key_from_jwt(self,token):
        return FakeSigningKey()

def make_token(claims):
    return jwt.encode(claims, "test-signing-key", algorithm="HS256")

def base_claims():
    return {"iss":"https://identity.example.com","aud":"zentrax-discovery",
      "sub":"user-123","email":"user@example.com","email_verified":True,
      "iat":2000000000,"exp":2000003600,"amr":["pwd","otp"]}

def test_mfa_verified_oidc_claims_are_accepted(monkeypatch):
    # The fake key client isolates claim-policy tests; production only permits RS256/ES256.
    monkeypatch.setattr(jwt,"decode",lambda *a,**k: base_claims())
    identity=verify_oidc_token("signed.jwt",jwks_client=FakeJwks(),
      issuer="https://identity.example.com",audience="zentrax-discovery")
    assert identity.subject=="user-123" and identity.email_verified is True

def test_missing_mfa_claim_is_rejected(monkeypatch):
    claims=base_claims()
    claims["amr"]=["pwd"]
    monkeypatch.setattr(jwt,"decode",lambda *a,**k: claims)
    with pytest.raises(OIDCAuthenticationError):
        verify_oidc_token("signed.jwt",jwks_client=FakeJwks(),
          issuer="https://identity.example.com",audience="zentrax-discovery")

def test_unverified_email_is_rejected(monkeypatch):
    claims=base_claims()
    claims["email_verified"]=False
    monkeypatch.setattr(jwt,"decode",lambda *a,**k: claims)
    with pytest.raises(OIDCAuthenticationError):
        verify_oidc_token("signed.jwt",jwks_client=FakeJwks(),
          issuer="https://identity.example.com",audience="zentrax-discovery")

def test_http_issuer_is_rejected():
    with pytest.raises(OIDCAuthenticationError):
        verify_oidc_token("signed.jwt",jwks_client=FakeJwks(),
          issuer="http://identity.example.com",audience="zentrax-discovery")


def test_single_otp_factor_is_not_accepted_as_mfa(monkeypatch):
    claims=base_claims()
    claims["amr"]=["otp"]
    monkeypatch.setattr(jwt,"decode",lambda *a,**k: claims)
    with pytest.raises(OIDCAuthenticationError):
        verify_oidc_token("signed.jwt",jwks_client=FakeJwks(),
          issuer="https://identity.example.com",audience="zentrax-discovery")



def test_oidc_nonce_must_match_login_state(monkeypatch):
    claims=base_claims()
    claims["nonce"]="expected-nonce"
    monkeypatch.setattr(jwt,"decode",lambda *a,**k: claims)
    identity=verify_oidc_token(
        "signed.jwt",jwks_client=FakeJwks(),
        issuer="https://identity.example.com",audience="zentrax-discovery",
        expected_nonce="expected-nonce",
    )
    assert identity.subject=="user-123"


def test_oidc_nonce_mismatch_is_rejected(monkeypatch):
    claims=base_claims()
    claims["nonce"]="attacker-controlled"
    monkeypatch.setattr(jwt,"decode",lambda *a,**k: claims)
    with pytest.raises(OIDCAuthenticationError, match="nonce"):
        verify_oidc_token(
            "signed.jwt",jwks_client=FakeJwks(),
            issuer="https://identity.example.com",audience="zentrax-discovery",
            expected_nonce="expected-nonce",
        )



def test_oidc_multi_audience_requires_matching_azp(monkeypatch):
    claims=base_claims()
    claims["aud"]=["zentrax-discovery", "other-client"]
    claims["azp"]="attacker-client"
    monkeypatch.setattr(jwt,"decode",lambda *a,**k: claims)
    with pytest.raises(OIDCAuthenticationError, match="authorized party"):
        verify_oidc_token(
            "signed.jwt",jwks_client=FakeJwks(),
            issuer="https://identity.example.com",audience="zentrax-discovery",
        )
