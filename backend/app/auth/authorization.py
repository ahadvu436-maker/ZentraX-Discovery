"""Fail-closed validation for customer-approved cloud discovery scopes.

The registry lookup and approval-document verification belong to a trusted
admin/onboarding workflow. This module validates the resulting record before
it can authorize a scan; a user-supplied reference string alone is insufficient.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable


class AuthorizationDenied(Exception):
    """Raised when a scan is not covered by a current approved authorization."""


def _normalized_scope(values: Iterable[str]) -> frozenset[str]:
    if isinstance(values, (str, bytes)):
        raise AuthorizationDenied("Scope must be a collection of exact resource identifiers")
    normalized: set[str] = set()
    try:
        for value in values:
            if (
                not isinstance(value, str)
                or not value
                or value != value.strip()
                or any(char in value for char in "*?[]")
            ):
                raise AuthorizationDenied("Scope must contain exact resource identifiers; wildcards are unsupported")
            normalized.add(value)
    except TypeError as exc:
        raise AuthorizationDenied("Scope must be a collection of exact resource identifiers") from exc
    if not normalized:
        raise AuthorizationDenied("An explicit non-empty scope is required")
    return frozenset(normalized)


def verify_authorization_record(
    record: dict[str, Any] | None,
    *,
    tenant_id: str,
    reference: str,
    provider: str,
    requested_scope: Iterable[str],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate tenant, reference, provider, exact scope containment and validity.

    Wildcards and implicit scope expansion are deliberately unsupported. The
    approved record must be loaded from the tenant-scoped registry, not built
    from request fields. Callers must separately verify the source approval.
    """
    if not isinstance(record, dict):
        raise AuthorizationDenied("No registered authorization record was found")
    if not all(isinstance(v, str) and v.strip() for v in (tenant_id, reference, provider)):
        raise AuthorizationDenied("Tenant, reference and provider are required")
    if record.get("tenant_id") != tenant_id or record.get("reference") != reference:
        raise AuthorizationDenied("Authorization record does not match this tenant and reference")
    if record.get("provider") != provider:
        raise AuthorizationDenied("Authorization does not cover this cloud provider")
    if record.get("status") != "approved" or record.get("revoked_at") is not None:
        raise AuthorizationDenied("Authorization is not currently approved")
    approver = record.get("approved_by")
    if not isinstance(approver, str) or not approver.strip():
        raise AuthorizationDenied("Authorization approver evidence is missing")

    approved_scope = _normalized_scope(record.get("scope", []))
    requested = _normalized_scope(requested_scope)
    if not requested.issubset(approved_scope):
        raise AuthorizationDenied("Requested scan scope exceeds the approved scope")

    current = now or datetime.now(timezone.utc)
    valid_from = record.get("valid_from")
    valid_until = record.get("valid_until")
    if not isinstance(valid_from, datetime) or not isinstance(valid_until, datetime):
        raise AuthorizationDenied("Authorization validity timestamps are missing")
    if valid_from.tzinfo is None or valid_until.tzinfo is None or current.tzinfo is None:
        raise AuthorizationDenied("Authorization timestamps must include a timezone")
    if not (valid_from <= current < valid_until):
        raise AuthorizationDenied("Authorization is not within its approved validity window")

    return {
        "tenant_id": tenant_id,
        "reference": reference,
        "provider": provider,
        "scope": sorted(requested),
        "approved_by": approver,
        "valid_until": valid_until.isoformat(),
    }
