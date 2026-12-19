from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from backend.app.auth import authorization_admin as admin


TENANT = str(uuid4())
TOKEN = "t" * 48


class FakeCursor:
    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []
    def fetchone(self):
        return self.row
    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self):
        self.calls = []
    def execute(self, query, params=None):
        self.calls.append((query, params))
        if query.lstrip().startswith("UPDATE authorization_records"):
            return FakeCursor({"reference": params[1]})
        if query.lstrip().startswith("SELECT reference"):
            return FakeCursor(rows=[])
        return FakeCursor()


def payload(**overrides):
    start = datetime.now(timezone.utc)
    data = {
        "reference": "CHANGE-2026-001",
        "provider": "aws",
        "scope": ["123456789012", "us-east-1"],
        "approved_by": "customer-security-owner",
        "recorded_by": "zentrax-onboarding-operator",
        "valid_from": start.isoformat(),
        "valid_until": (start + timedelta(days=2)).isoformat(),
        "approval_channel": "signed-contract",
        "source_record_id": "DOC-7788",
        "document_sha256": "a" * 64,
    }
    data.update(overrides)
    return admin.AuthorizationRegistration(**data)


def setup_admin(monkeypatch):
    monkeypatch.setenv("ZENTRAX_AUTHORIZATION_ADMIN_TOKEN", TOKEN)
    monkeypatch.setattr(admin, "resolve_tenant", lambda key: TENANT)
    monkeypatch.setattr(admin, "normalize_tenant_id", lambda value: value)


def test_admin_access_requires_separate_high_entropy_token(monkeypatch):
    setup_admin(monkeypatch)
    with pytest.raises(HTTPException) as denied:
        admin._admin_tenant("tenant-api-key", "wrong")
    assert denied.value.status_code == 403
    monkeypatch.setenv("ZENTRAX_AUTHORIZATION_ADMIN_TOKEN", "short")
    with pytest.raises(HTTPException) as unavailable:
        admin._admin_tenant("tenant-api-key", TOKEN)
    assert unavailable.value.status_code == 503


@pytest.mark.parametrize("changes", [
    {"scope": ["*"]},
    {"scope": ["123456789012", "123456789012"]},
    {"document_sha256": "not-a-hash"},
    {"valid_from": "2026-12-19T10:00:00"},
    {"valid_until": "2026-12-18T10:00:00+00:00"},
    {"approved_by": "  "},
])
def test_registration_rejects_invalid_or_ambiguous_approval_evidence(changes):
    with pytest.raises(ValidationError):
        payload(**changes)


def test_registration_persists_exact_scope_and_document_provenance(monkeypatch):
    setup_admin(monkeypatch)
    conn = FakeConnection()
    @contextmanager
    def fake_connection(tenant_id):
        assert tenant_id == TENANT
        yield conn
    monkeypatch.setattr(admin, "tenant_connection", fake_connection)
    from backend.app.persistence import postgres_store
    monkeypatch.setattr(postgres_store, "_insert_audit", lambda *args, **kwargs: None)

    result = admin.register_authorization(payload(), "tenant-api-key", TOKEN)

    assert result["status"] == "approved"
    assert result["scope"] == ["123456789012", "us-east-1"]
    insert = conn.calls[0]
    assert "INSERT INTO authorization_records" in insert[0]
    assert '"document_sha256": "' + "a" * 64 + '"' in insert[1][7]
    assert insert[1][8] == "zentrax-onboarding-operator"


def test_revocation_is_tenant_scoped_and_updates_only_active_record(monkeypatch):
    setup_admin(monkeypatch)
    conn = FakeConnection()
    @contextmanager
    def fake_connection(tenant_id):
        assert tenant_id == TENANT
        yield conn
    monkeypatch.setattr(admin, "tenant_connection", fake_connection)
    from backend.app.persistence import postgres_store
    monkeypatch.setattr(postgres_store, "_insert_audit", lambda *args, **kwargs: None)

    result = admin.revoke_authorization("CHANGE-2026-001", "tenant-api-key", TOKEN)

    assert result == {"reference": "CHANGE-2026-001", "status": "revoked"}
    query, params = conn.calls[0]
    assert "tenant_id=%s AND reference=%s AND status='approved'" in query
    assert params == (TENANT, "CHANGE-2026-001")
