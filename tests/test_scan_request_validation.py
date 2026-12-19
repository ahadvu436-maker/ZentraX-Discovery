import pytest
from pydantic import ValidationError

from backend.app.main import ScanRequest


def test_accepts_explicit_non_duplicate_scan_scope():
    request = ScanRequest(
        authorization_reference="customer-ticket-123",
        scope=["account-001", "production-cluster"],
    )

    assert request.scope == ["account-001", "production-cluster"]


@pytest.mark.parametrize("reference", ["   ", " ticket-123", "ticket-123 "])
def test_rejects_blank_or_padded_authorization_reference(reference):
    with pytest.raises(ValidationError):
        ScanRequest(authorization_reference=reference, scope=["account-001"])


@pytest.mark.parametrize("scope", [
    [""],
    ["   "],
    [" account-001"],
    ["account-001 "],
    ["account-001", "account-001"],
])
def test_rejects_blank_padded_or_duplicate_scope_entries(scope):
    with pytest.raises(ValidationError):
        ScanRequest(
            authorization_reference="customer-ticket-123",
            scope=scope,
        )


def test_rejects_scope_larger_than_configured_limit():
    with pytest.raises(ValidationError):
        ScanRequest(
            authorization_reference="customer-ticket-123",
            scope=[f"account-{index:03d}" for index in range(31)],
        )
