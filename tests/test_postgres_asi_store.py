from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from backend.app.postgres_asi_store import PostgresASIStore


TENANT = "12345678-1234-5678-1234-567812345678"


class Cursor:
    def __init__(self, row=None):
        self.row = row
        self.statements = []
        self.rowcount = 0

    def execute(self, statement, params=None):
        self.statements.append((statement, params))

    def fetchone(self):
        return self.row

    def fetchall(self):
        return []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class Connection:
    def __init__(self, cursor):
        self.cursor_value = cursor

    def cursor(self):
        return self.cursor_value

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_memory_write_sets_tenant_context_and_audits():
    now = datetime.now(timezone.utc)
    cursor = Cursor(("assistant_context", {"team": "platform"}, None, now))
    store = PostgresASIStore(connect_factory=lambda dsn: Connection(cursor))
    with patch("backend.app.postgres_asi_store.append_audit_event") as audit:
        result = store.put_memory(
            tenant_id=TENANT, key="assistant_context", value={"team": "platform"}
        )
    assert result["value"] == {"team": "platform"}
    assert cursor.statements[0][0].startswith("SELECT set_config('app.tenant_id'")
    assert cursor.statements[0][1] == (TENANT,)
    audit.assert_called_once()


def test_expired_memory_cleanup_is_audited():
    now = datetime.now(timezone.utc)
    cursor = Cursor(("assistant_context", {"team": "platform"}, None, now))
    cursor.rowcount = 2
    store = PostgresASIStore(connect_factory=lambda dsn: Connection(cursor))
    with patch("backend.app.postgres_asi_store.append_audit_event") as audit:
        store.put_memory(tenant_id=TENANT, key="assistant_context", value={"team": "platform"})
    assert any("expires_at <= now()" in statement for statement, _ in cursor.statements)
    assert any(call.kwargs.get("action") == "asi.memory_expired_purge" for call in audit.call_args_list)


def test_memory_value_and_ttl_are_bounded():
    store = PostgresASIStore(connect_factory=lambda dsn: Connection(Cursor()))
    with pytest.raises(ValueError):
        store.put_memory(tenant_id=TENANT, key="x", value={"large": "x" * 60000})
    with pytest.raises(ValueError):
        store.put_memory(tenant_id=TENANT, key="x", value={}, ttl_seconds=10)


def test_memory_requires_uuid_tenant():
    store = PostgresASIStore(connect_factory=lambda dsn: Connection(Cursor()))
    with pytest.raises(ValueError):
        store.get_memory(tenant_id="tenant-not-uuid", key="assistant_context")


def test_knowledge_document_rejects_empty_and_oversized_content():
    store = PostgresASIStore(connect_factory=lambda dsn: Connection(Cursor()))
    with pytest.raises(ValueError):
        store.add_document(tenant_id=TENANT, source="policy", content=" ")
    with pytest.raises(ValueError):
        store.add_document(tenant_id=TENANT, source="policy", content="x" * 50001)
