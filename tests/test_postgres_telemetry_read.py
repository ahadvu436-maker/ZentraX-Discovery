import hashlib
import json
from datetime import datetime, timezone

import pytest

from backend.app.postgres_telemetry_store import PostgresTelemetryStore, TelemetryStoreError


TENANT = "12345678-1234-5678-1234-567812345678"


class Cursor:
    def __init__(self, rows):
        self.rows = rows
        self.statements = []
    def execute(self, sql, params=None):
        self.statements.append((sql, params))
    def fetchall(self):
        return self.rows
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False


class Connection:
    def __init__(self, cursor):
        self._cursor = cursor
    def cursor(self):
        return self._cursor
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False


def payload(**overrides):
    value = {
        "event_id": "evt-1",
        "source": "cloud_control_plane",
        "event_type": "public_ingress_opened",
        "observed_at": "2026-12-23T10:00:00+00:00",
        "evidence_ref": "cloudtrail:evt-1",
        "scope_id": "123456789012",
        "authorization_reference": "grant-1",
        "authorized_scope": True,
    }
    value.update(overrides)
    return value


def row(value, digest_override=None):
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    digest = digest_override or hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    return (
        value["event_id"], value["source"], value["event_type"],
        datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
        value["evidence_ref"], value["scope_id"], value["authorization_reference"],
        value, digest,
    )


def test_list_recent_events_sets_tenant_context_and_returns_verified_payload():
    cursor = Cursor([row(payload())])
    store = PostgresTelemetryStore(connect_factory=lambda _: Connection(cursor))
    result = store.list_recent_events(tenant_id=TENANT, lookback_hours=12, limit=50, scope_id="123456789012")
    assert len(result) == 1
    assert result[0]["event_id"] == "evt-1"
    assert result[0]["payload_sha256"] == row(payload())[-1]
    assert cursor.statements[0][0].startswith("SELECT set_config('app.tenant_id'")
    sql, params = cursor.statements[1]
    assert "tenant_id=%s" in sql and "scope_id=%s" in sql and "LIMIT %s" in sql
    assert params == (TENANT, 12, "123456789012", 50)


def test_list_recent_events_fails_closed_on_payload_digest_mismatch():
    cursor = Cursor([row(payload(), digest_override="0" * 64)])
    store = PostgresTelemetryStore(connect_factory=lambda _: Connection(cursor))
    with pytest.raises(TelemetryStoreError, match="integrity check failed"):
        store.list_recent_events(tenant_id=TENANT)


def test_list_recent_events_fails_closed_when_columns_disagree_with_payload():
    cursor = Cursor([row(payload(event_type="different_event"))])
    record = list(cursor.rows[0])
    record[2] = "public_ingress_opened"
    cursor.rows = [tuple(record)]
    store = PostgresTelemetryStore(connect_factory=lambda _: Connection(cursor))
    with pytest.raises(TelemetryStoreError, match="columns do not match"):
        store.list_recent_events(tenant_id=TENANT)


@pytest.mark.parametrize("kwargs", [
    {"lookback_hours": 0},
    {"lookback_hours": 721},
    {"limit": 0},
    {"limit": 5001},
    {"scope_id": " "},
])
def test_list_recent_events_rejects_invalid_bounds(kwargs):
    store = PostgresTelemetryStore(connect_factory=lambda _: Connection(Cursor([])))
    with pytest.raises(ValueError):
        store.list_recent_events(tenant_id=TENANT, **kwargs)
