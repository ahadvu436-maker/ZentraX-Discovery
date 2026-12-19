import pytest
from industry_profiles.profiles import get_profile, list_profiles


def test_all_profiles_keep_mandatory_security_controls():
    profiles = list_profiles()
    assert len(profiles) == 7
    for profile in profiles:
        resolved = get_profile(profile["id"])
        assert {"tenant_isolation", "least_privilege", "explicit_authorization", "audit_logging"}.issubset(set(resolved["mandatory_controls"]))


def test_unknown_profile_fails_closed():
    with pytest.raises(ValueError):
        get_profile("unknown")
