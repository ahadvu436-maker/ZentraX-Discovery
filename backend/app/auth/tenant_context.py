"""Resolve API credentials to tenant IDs without storing plaintext API keys."""
from __future__ import annotations

import hashlib
import hmac
import json
import os


class TenantAuthenticationError(Exception):
    """Raised when a request cannot be mapped to an authorized tenant."""


def _digest(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def resolve_tenant(api_key: str | None, mapping_json: str | None = None) -> str:
    """Return the tenant bound to an API key hash; fail closed on all errors.

    ZENTRAX_TENANT_API_KEY_HASHES must be a JSON object mapping SHA-256
    hex digests of API keys to tenant IDs. Plaintext keys are never accepted
    in the mapping and should never be logged or committed.
    """
    if not isinstance(api_key, str) or not api_key:
        raise TenantAuthenticationError("Missing API key")

    raw_mapping = mapping_json if mapping_json is not None else os.getenv(
        "ZENTRAX_TENANT_API_KEY_HASHES", ""
    )
    if not raw_mapping:
        raise TenantAuthenticationError("Tenant authentication is not configured")

    try:
        mapping = json.loads(raw_mapping)
    except (TypeError, json.JSONDecodeError) as exc:
        raise TenantAuthenticationError("Tenant authentication configuration is invalid") from exc

    if not isinstance(mapping, dict) or not mapping:
        raise TenantAuthenticationError("Tenant authentication configuration is invalid")

    supplied_digest = _digest(api_key)
    matched_tenant: str | None = None
    for expected_digest, tenant_id in mapping.items():
        if (
            isinstance(expected_digest, str)
            and len(expected_digest) == 64
            and isinstance(tenant_id, str)
            and tenant_id.strip()
            and hmac.compare_digest(supplied_digest, expected_digest.lower())
        ):
            matched_tenant = tenant_id
    if matched_tenant is None:
        raise TenantAuthenticationError("Invalid API key")
    return matched_tenant
