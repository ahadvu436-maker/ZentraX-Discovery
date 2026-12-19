from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.auth import authorization_store
from backend.app.auth.authorization import AuthorizationDenied


class FakeConnection:
    def __init__(self, row):
        self.row = row
        self.query = None

    def execute(self, query, params):
        self.query = (query, params)
        return self

    def fetchone(self):
        return self.row


def test_store_reads_by_tenant_and_reference_then_validates(monkeypatch):
    now = datetime.now(timezone.utc)
    row = {
        "tenant_id": "tenant-a", "reference": "AUTH-9", "provider": "gcp",
        "scope": ["project-1"], "status": "approved", "approved_by": "security-owner",
        "valid_from": now - timedelta(minutes=1),
        "valid_until": now + timedelta(minutes=10), "revoked_at": None,
    }
    conn = FakeConnection(row)
    captured = {}

    @contextmanager
    def fake_tenant_connection(tenant_id):
        captured["tenant_id"] = tenant_id
        yield conn

    monkeypatch.setattr(authorization_store, "tenant_connection", fake_tenant_connection)
    result = authorization_store.verify_registered_authorization(
        tenant_id="tenant-a", reference="AUTH-9", provider="gcp",
        requested_scope=["project-1"],
    )
    assert result["reference"] == "AUTH-9"
    assert captured["tenant_id"] == "tenant-a"
    assert conn.query[1] == ("tenant-a", "AUTH-9")


def test_store_denies_missing_registry_entry(monkeypatch):
    @contextmanager
    def fake_tenant_connection(_tenant_id):
        yield FakeConnection(None)

    monkeypatch.setattr(authorization_store, "tenant_connection", fake_tenant_connection)
    with pytest.raises(AuthorizationDenied):
        authorization_store.verify_registered_authorization(
            tenant_id="tenant-a", reference="USER-SUPPLIED-ONLY", provider="aws",
            requested_scope=["123456789012"],
        )
