"""Resolve API credentials to tenant IDs without storing plaintext API keys."""
from __future__ import annotations

import hmac
import json
import os
import re

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC as CryptoHMAC


class TenantAuthenticationError(Exception):
    """Raised when a request cannot be mapped to an authorized tenant."""


_TENANT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HMAC_SHA256_V1 = re.compile(r"^hmac-sha256:v1:([0-9a-fA-F]{64})$")
_MIN_PEPPER_BYTES = 32
_MIN_API_KEY_BYTES = 32


def _digest(token: str, pepper: bytes) -> str:
    """Return a versioned keyed digest for a high-entropy API credential."""
    # API tokens are CSPRNG-generated 256-bit credentials, not human-memorable passwords.
    # A separate server-held pepper prevents offline verification from a stolen digest mapping.
    mac = CryptoHMAC(pepper, hashes.SHA256())
    mac.update(token.encode("utf-8"))
    value = mac.finalize().hex()
    return f"hmac-sha256:v1:{value}"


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
    for encoded_digest, tenant_id in mapping.items():
        if not isinstance(encoded_digest, str) or not _HMAC_SHA256_V1.fullmatch(encoded_digest):
            raise TenantAuthenticationError(
                "Tenant authentication configuration must use versioned HMAC-SHA256 digests"
            )
        if not isinstance(tenant_id, str) or not _TENANT_ID.fullmatch(tenant_id):
            raise TenantAuthenticationError("Tenant authentication configuration is invalid")

        normalized_digest = encoded_digest.lower()
        if normalized_digest in seen_digests:
            raise TenantAuthenticationError("Tenant authentication configuration is ambiguous")
        seen_digests.add(normalized_digest)
        validated[normalized_digest] = tenant_id

    return validated


def resolve_tenant(
    token: str | None,
    mapping_json: str | None = None,
    pepper: str | bytes | None = None,
) -> str:
    """Resolve a tenant using a versioned HMAC digest and a server-held pepper.

    ZENTRAX_TENANT_API_KEY_HASHES maps hmac-sha256:v1:<hex> digests to tenant
    IDs. ZENTRAX_TENANT_API_KEY_PEPPER must be a randomly generated secret of
    at least 32 bytes, stored outside source control in a managed secret store.
    Legacy unkeyed SHA-256 mappings are rejected; reissue credentials and
    regenerate the mapping during migration. API keys must be at least 32 bytes\n    and generated with cryptographically secure randomness. Plaintext keys are never stored.
    """
    if not isinstance(token, str) or not token:
        raise TenantAuthenticationError("Missing API key")
    if len(token.encode("utf-8")) < _MIN_API_KEY_BYTES:
        raise TenantAuthenticationError(
            "API key must contain at least 32 bytes; use a cryptographically secure random generator"
        )

    raw_mapping = mapping_json if mapping_json is not None else os.getenv(
        "ZENTRAX_TENANT_API_KEY_HASHES", ""
    )
    if not raw_mapping:
        raise TenantAuthenticationError("Tenant authentication is not configured")

    configured_pepper = pepper if pepper is not None else os.getenv(
        "ZENTRAX_TENANT_API_KEY_PEPPER", ""
    )
    if isinstance(configured_pepper, str):
        pepper_bytes = configured_pepper.encode("utf-8")
    elif isinstance(configured_pepper, bytes):
        pepper_bytes = configured_pepper
    else:
        raise TenantAuthenticationError("Tenant API-key pepper is not configured")

    if len(pepper_bytes) < _MIN_PEPPER_BYTES:
        raise TenantAuthenticationError("Tenant API-key pepper must contain at least 32 bytes")

    mapping = _load_mapping(raw_mapping)
    supplied_digest = _digest(token, pepper_bytes)
    matched_tenant: str | None = None
    for expected_digest, tenant_id in mapping.items():
        if hmac.compare_digest(supplied_digest, expected_digest):
            matched_tenant = tenant_id

    if matched_tenant is None:
        raise TenantAuthenticationError("Invalid API key")
    return matched_tenant
