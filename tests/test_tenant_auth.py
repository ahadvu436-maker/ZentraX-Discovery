import hashlib
import json

import pytest

from backend.app.auth.tenant_context import (
    TenantAuthenticationError,
    resolve_tenant,
)


def key_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def test_resolves_each_api_key_to_its_own_tenant():
    mapping = json.dumps({
        key_hash("tenant-a-secret"): "tenant-a",
        key_hash("tenant-b-secret"): "tenant-b",
    })

    assert resolve_tenant("tenant-a-secret", mapping) == "tenant-a"
    assert resolve_tenant("tenant-b-secret", mapping) == "tenant-b"


@pytest.mark.parametrize("api_key", [None, "", "wrong-secret"])
def test_rejects_missing_or_unknown_api_key(api_key):
    mapping = json.dumps({key_hash("known-secret"): "tenant-a"})
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant(api_key, mapping)


@pytest.mark.parametrize("mapping", ["", "not-json", "[]", "{}"])
def test_fails_closed_when_tenant_mapping_is_missing_or_invalid(mapping):
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping)


def test_rejects_blank_tenant_identifier():
    mapping = json.dumps({key_hash("known-secret"): " "})
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping)



@pytest.mark.parametrize(
    "mapping",
    [
        json.dumps({"not-a-sha256-hash": "tenant-a"}),
        json.dumps({key_hash("known-secret"): " tenant-a"}),
        json.dumps({key_hash("known-secret"): "tenant a"}),
        json.dumps({key_hash("known-secret"): "x" * 129}),
        json.dumps({
            key_hash("known-secret"): "tenant-a",
            "invalid-extra-entry": "tenant-b",
        }),
    ],
)
def test_rejects_malformed_authentication_configuration(mapping):
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping)



def test_rejects_duplicate_json_mapping_members():
    digest = key_hash("known-secret")
    mapping = (
        '{"' + digest + '":"tenant-a",'
        '"' + digest + '":"tenant-b"}'
    )
    with pytest.raises(TenantAuthenticationError, match="duplicate keys"):
        resolve_tenant("known-secret", mapping)


def test_rejects_case_insensitive_duplicate_key_hashes():
    digest = key_hash("known-secret")
    mapping = json.dumps({
        digest: "tenant-a",
        digest.upper(): "tenant-b",
    })
    with pytest.raises(TenantAuthenticationError):
        resolve_tenant("known-secret", mapping)


@pytest.mark.parametrize("tenant_id", ["tenant-a", "Tenant_2", "org.example:prod"])
def test_accepts_supported_tenant_identifier_formats(tenant_id):
    mapping = json.dumps({key_hash("known-secret"): tenant_id})
    assert resolve_tenant("known-secret", mapping) == tenant_id
