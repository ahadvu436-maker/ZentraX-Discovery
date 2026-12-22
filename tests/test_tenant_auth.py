import hmac
import json

import pytest

from backend.app.auth.tenant_context import (
    TenantAuthenticationError,
    resolve_tenant,
)

PEPPER = b"test-only-pepper-material-at-least-32-bytes"


def key_hash(value: str, pepper: bytes = PEPPER) -> str:
    digest = hmac.new(pepper, value.encode("utf-8"), digestmod="sha256").hexdigest()
    return f"hmac-sha256:v1:{digest}"


def test_resolves_each_api_key_to_its_own_tenant():
    mapping = json.dumps({
        key_hash("tenant-a-secret"): "tenant-a",
        key_hash("tenant-b-secret"): "tenant-b",
    })

    assert resolve_tenant("tenant-a-secret", mapping, PEPPER) == "tenant-a"
    assert resolve_tenant("tenant-b-secret", mapping, PEPPER) == "tenant-b"


@pytest.mark.parametrize("api_key", [None, "", "wrong-secret"])
def test_rejects_missing_or_unknown_api_key(api_key):
    mapping = json.dumps({key_hash("known-secret"): "tenant-a"})
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant(api_key, mapping, PEPPER)


@pytest.mark.parametrize("mapping", ["", "not-json", "[]", "{}"])
def test_fails_closed_when_tenant_mapping_is_missing_or_invalid(mapping):
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping, PEPPER)


def test_rejects_blank_tenant_identifier():
    mapping = json.dumps({key_hash("known-secret"): " "})
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping, PEPPER)


@pytest.mark.parametrize(
    "mapping",
    [
        json.dumps({"not-a-valid-digest": "tenant-a"}),
        json.dumps({key_hash("known-secret"): " tenant-a"}),
        json.dumps({key_hash("known-secret"): "tenant a"}),
        json.dumps({key_hash("known-secret"): "x" * 129}),
        json.dumps({
            key_hash("known-secret"): "tenant-a",
            "legacy-sha256:" + "a" * 64: "tenant-b",
        }),
        json.dumps({
            ("a" * 64): "tenant-a",
        }),
    ],
)
def test_rejects_malformed_or_legacy_authentication_configuration(mapping):
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping, PEPPER)


def test_rejects_duplicate_json_mapping_members():
    digest = key_hash("known-secret")
    mapping = (
        '{"' + digest + '":"tenant-a",'
        '"' + digest + '":"tenant-b"}'
    )
    with pytest.raises(TenantAuthenticationError, match="duplicate keys"):
        resolve_tenant("known-secret", mapping, PEPPER)


def test_rejects_case_insensitive_duplicate_key_hashes():
    digest = key_hash("known-secret")
    mapping = json.dumps({
        digest: "tenant-a",
        digest.upper(): "tenant-b",
    })
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping, PEPPER)


@pytest.mark.parametrize("tenant_id", ["tenant-a", "Tenant_2", "org.example:prod"])
def test_accepts_supported_tenant_identifier_formats(tenant_id):
    mapping = json.dumps({key_hash("known-secret"): tenant_id})
    assert resolve_tenant("known-secret", mapping, PEPPER) == tenant_id


@pytest.mark.parametrize("pepper", [None, "", "short", b"x" * 31])
def test_rejects_missing_or_short_pepper(pepper):
    mapping = json.dumps({key_hash("known-secret"): "tenant-a"})
    with pytest.raises(TenantAuthenticationError, match="pepper"):
        resolve_tenant("known-secret", mapping, pepper)


def test_rejects_digest_created_with_a_different_pepper():
    mapping = json.dumps({key_hash("known-secret", b"a" * 32): "tenant-a"})
    with pytest.raises(TenantAuthenticationError, match="Invalid API key"):
        resolve_tenant("known-secret", mapping, b"b" * 32)


def test_reads_pepper_from_environment(monkeypatch):
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", PEPPER.decode("utf-8"))
    monkeypatch.setenv(
        "ZENTRAX_TENANT_API_KEY_HASHES",
        json.dumps({key_hash("known-secret"): "tenant-a"}),
    )
    assert resolve_tenant("known-secret") == "tenant-a"
