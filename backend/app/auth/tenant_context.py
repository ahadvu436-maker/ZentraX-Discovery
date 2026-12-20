"""Resolve API credentials to tenant IDs without storing plaintext API keys."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re


class TenantAuthenticationError(Exception):
    """Raised when a request cannot be mapped to an authorized tenant."""


_TENANT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA256_HEX = re.compile(r"^[0-9a-fA-F]{64}$")


def _digest(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _load_mapping(raw_mapping: str) -> dict[str, str]:
    def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        mapping: dict[str, object] = {}
        for key, value in pairs:
            if key in mapping:
                raise TenantAuthenticationError(
                    "Tenant authentication configuration contains duplicate keys"
                )
            mapping[key] = value
        return mapping

    try:
        mapping = json.loads(raw_mapping, object_pairs_hook=reject_duplicate_keys)
    except TenantAuthenticationError:
        raise
    except (TypeError, json.JSONDecodeError) as exc:
        raise TenantAuthenticationError("Tenant authentication configuration is invalid") from exc

    if not isinstance(mapping, dict) or not mapping:
        raise TenantAuthenticationError("Tenant authentication configuration is invalid")

    validated: dict[str, str] = {}
    seen_digests: set[str] = set()
    for digest, tenant_id in mapping.items():
        if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest):
            raise TenantAuthenticationError("Tenant authentication configuration is invalid")
        if not isinstance(tenant_id, str) or not _TENANT_ID.fullmatch(tenant_id):
            raise TenantAuthenticationError("Tenant authentication configuration is invalid")

        normalized_digest = digest.lower()
        if normalized_digest in seen_digests:
            raise TenantAuthenticationError("Tenant authentication configuration is ambiguous")
        seen_digests.add(normalized_digest)
        validated[normalized_digest] = tenant_id

    return validated


def resolve_tenant(api_key: str | None, mapping_json: str | None = None) -> str:
    """Return the tenant bound to an API key hash; fail closed on all errors.

    ZENTRAX_TENANT_API_KEY_HASHES must be a JSON object mapping SHA-256
    hex digests of high-entropy API keys to validated tenant IDs. Plaintext
    keys are never accepted in the mapping and should never be logged or committed.
    """
    if not isinstance(api_key, str) or not api_key:
        raise TenantAuthenticationError("Missing API key")

    raw_mapping = mapping_json if mapping_json is not None else os.getenv(
        "ZENTRAX_TENANT_API_KEY_HASHES", ""
    )
    if not raw_mapping:
        raise TenantAuthenticationError("Tenant authentication is not configured")

    mapping = _load_mapping(raw_mapping)
    supplied_digest = _digest(api_key)
    matched_tenant: str | None = None
    for expected_digest, tenant_id in mapping.items():
        if hmac.compare_digest(supplied_digest, expected_digest):
            matched_tenant = tenant_id

    if matched_tenant is None:
        raise TenantAuthenticationError("Invalid API key")
    return matched_tenant
