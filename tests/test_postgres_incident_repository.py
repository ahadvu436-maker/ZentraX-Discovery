from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

import pytest

from backend.app.postgres_incident_repository import PostgresIncidentRepository


TENANT = "12345678-1234-5678-1234-567812345678"


class Cursor:
    def __init__(self):
        self.statements = []
        self.row = None
    def execute(self, sql, params=None):
        self.statements.append((sql, params))
        if "INSERT INTO asi_incident_cases" in sql:
            self.row = (
                uuid4(), "open",
                datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
            )
    def fetchone(self):
        return self.row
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


def report():
    timeline = [
        {
            "signal_id": "cloud_control_plane:evt-1",
            "observed_at": "2026-12-23T10:00:00+00:00",
            "category": "public_ingress_opened",
            "severity": "high",
            "source": "cloud_control_plane",
            "summary": "Public ingress opened",
            "confidence": "medium",
            "evidence_refs": ["cloudtrail:evt-1"],
        }
    ]
    return {
        "status": "analysis_only",
        "incidents": [{
            "incident_id": "hypothesis-1",
            "scope_id": "123456789012",
            "status": "correlation_hypothesis_requires_investigation",
            "severity": "high",
            "signal_count": 1,
            "signal_ids": ["cloud_control_plane:evt-1"],
            "evidence_refs": ["cloudtrail:evt-1"],
            "timeline": timeline,
        }],
    }


def test_persist_correlation_is_tenant_scoped_and_audited():
    cursor = Cursor()
    repository = PostgresIncidentRepository(connect_factory=lambda _: Connection(cursor))
    with patch("backend.app.postgres_incident_repository.append_audit_event") as audit:
        result = repository.persist_correlation(tenant_id=TENANT, report=report())
    assert len(result) == 1
    assert result[0]["status"] == "open"
    assert cursor.statements[0][0].startswith("SELECT set_config('app.tenant_id'")
    sql = next(sql for sql, _ in cursor.statements if "INSERT INTO asi_incident_cases" in sql)
    assert "ON CONFLICT (tenant_id, fingerprint)" in sql
    assert "GREATEST(asi_incident_cases.last_seen_at" in sql
    audit.assert_called_once()
    assert audit.call_args.kwargs["action"] == "asi.incident_correlated"


def test_same_scope_and_signal_set_has_stable_fingerprint():
    first = report()["incidents"][0]
    second = report()["incidents"][0]
    assert PostgresIncidentRepository._fingerprint(first["scope_id"], first["signal_ids"]) == (
        PostgresIncidentRepository._fingerprint(second["scope_id"], second["signal_ids"])
    )


@pytest.mark.parametrize("mutate", [
    lambda value: value.update(status="failed"),
    lambda value: value["incidents"][0].update(severity="urgent"),
    lambda value: value["incidents"][0].update(signal_ids=[]),
    lambda value: value["incidents"][0]["timeline"][0].update(observed_at="2026-12-23T10:00:00"),
    lambda value: value["incidents"][0]["timeline"][0].update(signal_id="mismatch"),
])
def test_persist_rejects_invalid_or_untrusted_incident_report(mutate):
    value = report()
    mutate(value)
    repository = PostgresIncidentRepository(connect_factory=lambda _: Connection(Cursor()))
    with pytest.raises(ValueError):
        repository.persist_correlation(tenant_id=TENANT, report=value)



class LifecycleCursor:
    def __init__(self, current="open"):
        self.current = current
        self.row = None
        self.updated_id = uuid4()
        self.statements = []
    def execute(self, sql, params=None):
        self.statements.append((sql, params))
        if "SELECT status FROM asi_incident_cases" in sql:
            self.row = (self.current,)
        elif "UPDATE asi_incident_cases" in sql:
            self.row = (
                self.updated_id, "a" * 64, "123456789012", "high", params[0], 1,
                datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 23, 10, 5, tzinfo=timezone.utc),
                datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 23, 10, 5, tzinfo=timezone.utc),
            )
    def fetchone(self):
        return self.row
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False


def test_case_status_transition_is_locked_and_audited():
    cursor = LifecycleCursor(current="open")
    repository = PostgresIncidentRepository(connect_factory=lambda _: Connection(cursor))
    with patch("backend.app.postgres_incident_repository.append_audit_event") as audit:
        result = repository.update_case_status(
            tenant_id=TENANT, case_id=str(uuid4()), status="investigating",
        )
    assert result["status"] == "investigating"
    assert "FOR UPDATE" in next(sql for sql, _ in cursor.statements if "SELECT status FROM" in sql)
    audit.assert_called_once()
    assert audit.call_args.kwargs["event_data"] == {
        "previous_status": "open", "new_status": "investigating"
    }


def test_case_status_transition_rejects_invalid_state_change():
    cursor = LifecycleCursor(current="resolved")
    repository = PostgresIncidentRepository(connect_factory=lambda _: Connection(cursor))
    with pytest.raises(ValueError, match="transition from resolved"):
        repository.update_case_status(
            tenant_id=TENANT, case_id=str(uuid4()), status="false_positive",
        )


def test_case_status_update_is_tenant_scoped_not_found():
    class MissingCursor(LifecycleCursor):
        def execute(self, sql, params=None):
            self.statements.append((sql, params))
            if "SELECT status FROM asi_incident_cases" in sql:
                self.row = None
    cursor = MissingCursor()
    repository = PostgresIncidentRepository(connect_factory=lambda _: Connection(cursor))
    with pytest.raises(LookupError, match="not found"):
        repository.update_case_status(
            tenant_id=TENANT, case_id=str(uuid4()), status="investigating",
        )
