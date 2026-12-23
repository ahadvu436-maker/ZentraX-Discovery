from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

import pytest

from asi_core.governance.response_preview import build_response_preview
from backend.app.postgres_response_approval_repository import PostgresResponseApprovalRepository


TENANT = "12345678-1234-5678-1234-567812345678"
REQUESTER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
APPROVER = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


def preview():
    return build_response_preview(
        tenant_id=TENANT,
        incident_id="incident-1",
        requested_by=REQUESTER,
        actions=[{
            "action": "isolate_compute",
            "target_id": "i-123",
            "reason": "Contain a suspected compromised instance.",
        }],
        evidence_refs=["finding-1"],
    )


class Cursor:
    def __init__(self, mode="create", status="pending", expired=False):
        self.mode = mode
        self.status = status
        self.expired = expired
        self.row = None
        self.statements = []
        self.approval_id = uuid4()
    def execute(self, sql, params=None):
        self.statements.append((sql, params))
        if "INSERT INTO asi_response_approvals" in sql:
            if self.mode == "create":
                self.row = (
                    self.approval_id, "pending",
                    datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
                    datetime(2026, 12, 23, 10, 15, tzinfo=timezone.utc),
                )
            else:
                self.row = None
        elif "SELECT id, status, created_at, expires_at" in sql:
            self.row = (
                self.approval_id, "pending",
                datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 23, 10, 15, tzinfo=timezone.utc),
            )
        elif "SELECT incident_id, action_digest, requested_by" in sql:
            self.row = ("incident-1", "a" * 64, REQUESTER, self.status,
                        datetime(2026, 12, 23, 10, 15, tzinfo=timezone.utc), self.expired)
        elif "UPDATE asi_response_approvals" in sql and "RETURNING status" in sql:
            self.row = ("approved", datetime(2026, 12, 23, 10, 5, tzinfo=timezone.utc))
        else:
            self.row = None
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
        self._cursor = cursor
    def cursor(self):
        return self._cursor
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False


def test_create_request_is_tenant_scoped_idempotent_and_audited():
    cursor = Cursor()
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(cursor))
    with patch("backend.app.postgres_response_approval_repository.append_audit_event") as audit:
        result = repo.create_request(
            tenant_id=TENANT, incident_id="incident-1",
            preview=preview(), requested_by=REQUESTER,
        )
    assert result["status"] == "pending"
    assert result["execution_enabled"] is False
    assert result["production_mutations_enabled"] is False
    assert cursor.statements[0][0].startswith("SELECT set_config('app.tenant_id'")
    insert_sql = next(sql for sql, _ in cursor.statements if "INSERT INTO asi_response_approvals" in sql)
    assert "ON CONFLICT (tenant_id, action_digest, requested_by)" in insert_sql
    audit.assert_called_once()
    assert audit.call_args.kwargs["actor_user_id"] == REQUESTER


def test_duplicate_pending_request_returns_existing_without_duplicate_audit():
    cursor = Cursor(mode="duplicate")
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(cursor))
    with patch("backend.app.postgres_response_approval_repository.append_audit_event") as audit:
        result = repo.create_request(
            tenant_id=TENANT, incident_id="incident-1",
            preview=preview(), requested_by=REQUESTER,
        )
    assert result["created"] is False
    audit.assert_not_called()


def test_approver_cannot_approve_own_request():
    cursor = Cursor()
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(cursor))
    with pytest.raises(PermissionError, match="cannot approve"):
        repo.decide(
            tenant_id=TENANT, approval_id=str(uuid4()),
            decision="approved", actor_user_id=REQUESTER,
        )


def test_independent_approver_decision_is_audited_and_never_executes():
    cursor = Cursor()
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(cursor))
    with patch("backend.app.postgres_response_approval_repository.append_audit_event") as audit:
        result = repo.decide(
            tenant_id=TENANT, approval_id=str(uuid4()),
            decision="approved", actor_user_id=APPROVER,
        )
    assert result["status"] == "approved"
    assert result["execution_enabled"] is False
    assert result["production_mutations_enabled"] is False
    audit.assert_called_once()
    assert audit.call_args.kwargs["actor_user_id"] == APPROVER


def test_expired_request_is_marked_expired_without_approval():
    cursor = Cursor(expired=True)
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(cursor))
    with patch("backend.app.postgres_response_approval_repository.append_audit_event") as audit:
        result = repo.decide(
            tenant_id=TENANT, approval_id=str(uuid4()),
            decision="approved", actor_user_id=APPROVER,
        )
    assert result["status"] == "expired"
    assert result["execution_enabled"] is False
    audit.assert_called_once()
    assert audit.call_args.kwargs["action"] == "asi.response_approval_expired"


def test_repository_rejects_invalid_preview_and_actor():
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(Cursor()))
    with pytest.raises(ValueError, match="authenticated actor"):
        repo.create_request(
            tenant_id=TENANT, incident_id="incident-1",
            preview=preview(), requested_by="not-a-user-uuid",
        )
    with pytest.raises(ValueError, match="non-executable response preview"):
        repo.create_request(
            tenant_id=TENANT, incident_id="incident-1",
            preview={"status": "completed"}, requested_by=REQUESTER,
        )


def test_list_requests_is_tenant_scoped_and_filters_pending_queue():
    class ListCursor(Cursor):
        def execute(self, sql, params=None):
            self.statements.append((sql, params))
        def fetchall(self):
            return [(
                uuid4(), "incident-1", "a" * 64, REQUESTER, None, "pending",
                preview(), datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 23, 10, 15, tzinfo=timezone.utc), None,
            )]
    cursor = ListCursor()
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(cursor))
    result = repo.list_requests(tenant_id=TENANT, status="pending", limit=25)
    assert len(result) == 1
    assert result[0]["status"] == "pending"
    assert result[0]["execution_enabled"] is False
    assert cursor.statements[0][0].startswith("SELECT set_config('app.tenant_id'")
    assert "status=%s" in cursor.statements[1][0]
    assert cursor.statements[1][1] == (TENANT, "pending", 25)


def test_repository_rejects_preview_bound_to_another_tenant():
    value = preview()
    value["tenant_id"] = "22222222-2222-4222-8222-222222222222"
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(Cursor()))
    with pytest.raises(ValueError, match="matching non-executable"):
        repo.create_request(
            tenant_id=TENANT, incident_id="incident-1",
            preview=value, requested_by=REQUESTER,
        )


@pytest.mark.parametrize("tamper", [
    lambda value: value.update(action_digest="0" * 64),
    lambda value: value["steps"][0].update(target_id="attacker-selected-target"),
    lambda value: value["steps"][0].update(execution_enabled=True),
    lambda value: value.update(evidence_refs=["finding-1", "finding-1"]),
])
def test_repository_rejects_tampered_preview_digest_or_steps(tamper):
    value = preview()
    tamper(value)
    repo = PostgresResponseApprovalRepository(connect_factory=lambda _: Connection(Cursor()))
    with pytest.raises(ValueError, match="digest or step content"):
        repo.create_request(
            tenant_id=TENANT, incident_id="incident-1",
            preview=value, requested_by=REQUESTER,
        )
