import pytest

from backend.app.auth.oidc import OIDCValidationError, enforce_mfa_claims


def test_accepts_idp_attested_mfa_with_authentication_time():
    enforce_mfa_claims({"amr": ["pwd", "mfa"], "auth_time": 1})


@pytest.mark.parametrize("claims", [
    {},
    {"amr": ["pwd"], "auth_time": 1},
    {"amr": "mfa", "auth_time": 1},
    {"amr": ["mfa"], "auth_time": "1"},
    {"amr": ["otp"], "auth_time": 0},
])
def test_rejects_missing_or_invalid_mfa_evidence(claims):
    with pytest.raises(OIDCValidationError):
        enforce_mfa_claims(claims)


def test_mfa_can_only_be_disabled_by_explicit_policy_choice():
    enforce_mfa_claims({}, required=False)
