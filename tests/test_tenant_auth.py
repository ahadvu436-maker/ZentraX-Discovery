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
