import pytest

from backend.app.auth.oidc import OIDCValidationError, enforce_mfa_claims


def test_accepts_explicit_idp_attested_mfa_with_recent_authentication_time():
    enforce_mfa_claims({"amr": ["pwd", "mfa"], "auth_time": 990}, now=1000)


@pytest.mark.parametrize("claims", [
    {},
    {"amr": ["pwd"], "auth_time": 1000},
    {"amr": "mfa", "auth_time": 1000},
    {"amr": ["mfa"], "auth_time": "1000"},
    {"amr": ["mfa"], "auth_time": 0},
    {"amr": ["otp"], "auth_time": 1000},
    {"amr": ["hwk"], "auth_time": 1000},
    {"amr": ["fido2"], "auth_time": 1000},
    {"amr": ["webauthn"], "auth_time": 1000},
])
def test_rejects_missing_malformed_or_single_method_mfa_evidence(claims):
    with pytest.raises(OIDCValidationError):
        enforce_mfa_claims(claims, now=1000)


@pytest.mark.parametrize("auth_time", [699, 1061])
def test_rejects_stale_or_future_mfa_authentication(auth_time):
    with pytest.raises(OIDCValidationError):
        enforce_mfa_claims({"amr": ["mfa"], "auth_time": auth_time}, now=1000)


def test_mfa_can_only_be_disabled_by_explicit_policy_choice():
    enforce_mfa_claims({}, required=False)
