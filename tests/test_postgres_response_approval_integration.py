"""Real PostgreSQL integration tests for exact-preview response approvals."""
import os
from uuid import UUID

import psycopg
import pytest

from backend.app.postgres_response_approval_repository import PostgresResponseApprovalRepository
from backend.app.postgres_audit_chain import PostgresAuditChainRepository
from asi_core.governance.response_preview import build_response_preview


TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"
REQUESTER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
APPROVER = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

pytestmark = pytest.mark.skipif(
    not os.getenv("ZENTRAX_POSTGRES_DSN") or not os.getenv("POSTGRES_ADMIN_DSN"),
    reason="PostgreSQL integration DSNs are not configured",
)


def _seed_users():
    with psycopg.connect(os.environ["POSTGRES_ADMIN_DSN"]) as connection:
        connection.execute(
            """INSERT INTO users (id, email, display_name)
               VALUES (%s, %s, %s), (%s, %s, %s)
               ON CONFLICT (id) DO NOTHING""",
            (
                REQUESTER, "asi-requester-ci@example.invalid", "ASI Requester CI",
                APPROVER, "asi-approver-ci@example.invalid", "ASI Approver CI",
            ),
        )


def _preview(incident_id="ci-approval-incident", target_id="ci-instance-1"):
    return build_response_preview(
        tenant_id=TENANT_A,
        incident_id=incident_id,
        requested_by=REQUESTER,
        actions=[{
            "action": "isolate_compute",
            "target_id": target_id,
            "reason": "CI fixture only.",
        }],
        evidence_refs=["ci:evidence:1"],
    )


def test_response_approval_requires_independent_tenant_bound_decision_and_audit():
    _seed_users()
    repository = PostgresResponseApprovalRepository()
    created = repository.create_request(
        tenant_id=TENANT_A,
        incident_id="ci-approval-incident",
        preview=_preview(),
        requested_by=REQUESTER,
        expires_in_seconds=3600,
    )
    approval_id = created["approval_id"]
    assert created["status"] == "pending"
    repeated = repository.create_request(
        tenant_id=TENANT_A,
        incident_id="ci-approval-incident",
        preview=_preview(),
        requested_by=REQUESTER,
        expires_in_seconds=3600,
    )
    assert repeated["approval_id"] == approval_id
    assert repeated["created"] is False

    with pytest.raises(LookupError):
        repository.decide(
            tenant_id=TENANT_B,
            approval_id=approval_id,
            decision="approved",
            actor_user_id=APPROVER,
        )
    with pytest.raises(PermissionError):
        repository.decide(
            tenant_id=TENANT_A,
            approval_id=approval_id,
            decision="approved",
            actor_user_id=REQUESTER,
        )

    decision = repository.decide(
        tenant_id=TENANT_A,
        approval_id=approval_id,
        decision="approved",
        actor_user_id=APPROVER,
    )
    assert decision["status"] == "approved"
    assert decision["execution_enabled"] is False
    assert decision["production_mutations_enabled"] is False

    audit = PostgresAuditChainRepository().verify(tenant_id=TENANT_A)
    assert audit["valid"] is True
    assert audit["checked_events"] >= 2


def test_response_approval_table_forces_row_level_security():
    with psycopg.connect(os.environ["ZENTRAX_POSTGRES_DSN"]) as connection:
        row = connection.execute(
            """SELECT relrowsecurity, relforcerowsecurity
               FROM pg_class WHERE relname='asi_response_approvals'"""
        ).fetchone()
    assert row == (True, True)


def test_expired_response_approval_cannot_be_approved():
    _seed_users()
    repository = PostgresResponseApprovalRepository()
    preview = _preview(
        incident_id="ci-expired-approval-incident",
        target_id="ci-instance-expired",
    )
    created = repository.create_request(
        tenant_id=TENANT_A,
        incident_id="ci-expired-approval-incident",
        preview=preview,
        requested_by=REQUESTER,
        expires_in_seconds=60,
    )
    with psycopg.connect(os.environ["POSTGRES_ADMIN_DSN"]) as connection:
        connection.execute(
            """UPDATE asi_response_approvals
               SET created_at=now() - interval '2 minutes',
                   expires_at=now() - interval '1 second'
               WHERE id=%s AND tenant_id=%s""",
            (created["approval_id"], TENANT_A),
        )
    result = repository.decide(
        tenant_id=TENANT_A,
        approval_id=created["approval_id"],
        decision="approved",
        actor_user_id=APPROVER,
    )
    assert result["status"] == "expired"
    assert result["execution_enabled"] is False
    assert result["production_mutations_enabled"] is False


def test_expired_pending_request_is_closed_before_same_digest_is_re_requested():
    _seed_users()
    repository = PostgresResponseApprovalRepository()
    preview = _preview(
        incident_id="ci-re-request-incident",
        target_id="ci-re-request-target",
    )
    first = repository.create_request(
        tenant_id=TENANT_A,
        incident_id="ci-re-request-incident",
        preview=preview,
        requested_by=REQUESTER,
        expires_in_seconds=60,
    )
    with psycopg.connect(os.environ["POSTGRES_ADMIN_DSN"]) as connection:
        connection.execute(
            """UPDATE asi_response_approvals
               SET created_at=now() - interval '2 minutes',
                   expires_at=now() - interval '1 second'
               WHERE id=%s AND tenant_id=%s""",
            (first["approval_id"], TENANT_A),
        )
    second = repository.create_request(
        tenant_id=TENANT_A,
        incident_id="ci-re-request-incident",
        preview=preview,
        requested_by=REQUESTER,
        expires_in_seconds=3600,
    )
    assert second["created"] is True
    assert second["approval_id"] != first["approval_id"]
    expired = repository.list_requests(tenant_id=TENANT_A, status="expired", limit=100)
    assert any(item["approval_id"] == first["approval_id"] for item in expired)
