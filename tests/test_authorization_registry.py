from datetime import datetime, timedelta, timezone

import pytest

from backend.app.auth.authorization import AuthorizationDenied, verify_authorization_record


NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def approved_record(**overrides):
    record = {
        "tenant_id": "tenant-a",
        "reference": "CHANGE-100",
        "provider": "aws",
        "scope": ["123456789012", "us-east-1"],
        "status": "approved",
        "approved_by": "customer-security-owner",
        "valid_from": NOW - timedelta(hours=1),
        "valid_until": NOW + timedelta(hours=1),
        "revoked_at": None,
    }
    record.update(overrides)
    return record


def test_authorization_accepts_only_requested_subset_of_registered_scope():
    result = verify_authorization_record(
        approved_record(), tenant_id="tenant-a", reference="CHANGE-100",
        provider="aws", requested_scope=["123456789012"], now=NOW,
    )
    assert result["scope"] == ["123456789012"]


@pytest.mark.parametrize("kwargs", [
    {"tenant_id": "tenant-b"},
    {"reference": "CHANGE-OTHER"},
    {"provider": "gcp"},
    {"requested_scope": ["123456789012", "us-west-2"]},
])
def test_authorization_rejects_mismatch_or_scope_expansion(kwargs):
    args = {
        "tenant_id": "tenant-a", "reference": "CHANGE-100",
        "provider": "aws", "requested_scope": ["123456789012"], "now": NOW,
    }
    args.update(kwargs)
    with pytest.raises(AuthorizationDenied):
        verify_authorization_record(approved_record(), **args)


@pytest.mark.parametrize("record", [
    None,
    approved_record(status="revoked", revoked_at=NOW),
    approved_record(status="expired"),
    approved_record(valid_until=NOW),
    approved_record(valid_from=NOW + timedelta(minutes=1)),
    approved_record(approved_by=""),
])
def test_authorization_fails_closed_for_invalid_or_expired_records(record):
    with pytest.raises(AuthorizationDenied):
        verify_authorization_record(
            record, tenant_id="tenant-a", reference="CHANGE-100",
            provider="aws", requested_scope=["123456789012"], now=NOW,
        )


@pytest.mark.parametrize("wildcard", ["*", "123*", "us-?-1", "[123]"])
def test_authorization_rejects_wildcard_scope(wildcard):
    with pytest.raises(AuthorizationDenied):
        verify_authorization_record(
            approved_record(scope=[wildcard]), tenant_id="tenant-a",
            reference="CHANGE-100", provider="aws",
            requested_scope=[wildcard], now=NOW,
        )


def test_authorization_rejects_naive_timestamps():
    with pytest.raises(AuthorizationDenied):
        verify_authorization_record(
            approved_record(valid_from=datetime(2026, 12, 19)),
            tenant_id="tenant-a", reference="CHANGE-100", provider="aws",
            requested_scope=["123456789012"], now=NOW,
        )
