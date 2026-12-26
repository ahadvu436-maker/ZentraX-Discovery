"""Real PostgreSQL integration tests for the sandbox execution ledger."""
import os
from uuid import uuid4

import psycopg
import pytest

from asi_core.governance.response_preview import build_response_preview
from backend.app.postgres_response_approval_repository import PostgresResponseApprovalRepository
from backend.app.postgres_sandbox_execution_repository import PostgresSandboxExecutionRepository

TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"
REQUESTER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
APPROVER = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

pytestmark = pytest.mark.skipif(
    not os.getenv("ZENTRAX_POSTGRES_DSN") or not os.getenv("POSTGRES_ADMIN_DSN"),
    reason="PostgreSQL integration DSNs are not configured",
)


def _approved_execution():
    suffix = uuid4().hex
    incident_id = f"sandbox-ledger-{suffix}"
    preview = build_response_preview(
        tenant_id=TENANT_A,
        incident_id=incident_id,
        requested_by=REQUESTER,
        actions=[{
            "action": "isolate_compute",
            "target_id": f"ci-target-{suffix}",
            "reason": "Isolated PostgreSQL integration fixture.",
        }],
        evidence_refs=[f"ci:evidence:{suffix}"],
    )
    with psycopg.connect(os.environ["POSTGRES_ADMIN_DSN"]) as connection:
        connection.execute(
            """INSERT INTO users (id, email, display_name)
               VALUES (%s, %s, %s), (%s, %s, %s)
               ON CONFLICT (id) DO NOTHING""",
            (
                REQUESTER, "sandbox-requester-ci@example.invalid", "Sandbox Requester",
                APPROVER, "sandbox-approver-ci@example.invalid", "Sandbox Approver",
            ),
        )
    approvals = PostgresResponseApprovalRepository()
    request = approvals.create_request(
        tenant_id=TENANT_A,
        incident_id=incident_id,
        preview=preview,
        requested_by=REQUESTER,
        expires_in_seconds=3600,
    )
    decision = approvals.decide(
        tenant_id=TENANT_A,
        approval_id=request["approval_id"],
        decision="approved",
        actor_user_id=APPROVER,
    )
    assert decision["status"] == "approved"
    return incident_id, request["approval_id"], preview["action_digest"]


def test_execution_reserve_claim_finish_and_idempotency_are_durable_and_tenant_scoped():
    incident_id, approval_id, digest = _approved_execution()
    repository = PostgresSandboxExecutionRepository()
    arguments = {
        "tenant_id": TENANT_A,
        "approval_id": approval_id,
        "incident_id": incident_id,
        "action_digest": digest,
        "idempotency_key": f"key-{uuid4().hex}",
        "environment_id": "isolated-ci-sandbox",
        "authorization_reference": f"grant-{uuid4().hex}",
        "requested_by": REQUESTER,
        "approved_by": APPROVER,
    }
    reserved = repository.reserve(**arguments)
    assert reserved["created"] is True
    assert reserved["status"] == "queued"
    assert reserved["execution_enabled"] is False
    assert reserved["production_mutations_enabled"] is False

    repeated = repository.reserve(**arguments)
    assert repeated["created"] is False
    assert repeated["execution_id"] == reserved["execution_id"]

    assert repository.claim(
        tenant_id=TENANT_B,
        execution_id=reserved["execution_id"],
        worker_id="ffffffff-ffff-4fff-8fff-ffffffffffff",
    ) is None

    claimed = repository.claim(
        tenant_id=TENANT_A,
        execution_id=reserved["execution_id"],
        worker_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        lease_seconds=30,
    )
    assert claimed is not None
    assert claimed["status"] == "running"

    finished = repository.finish(
        tenant_id=TENANT_A,
        execution_id=reserved["execution_id"],
        worker_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        status="succeeded",
        result={"verified": True, "environment": "isolated-ci-sandbox"},
    )
    assert finished["status"] == "succeeded"
    assert finished["result"]["verified"] is True


def test_idempotency_key_cannot_be_reused_for_different_execution_inputs():
    incident_id, approval_id, digest = _approved_execution()
    repository = PostgresSandboxExecutionRepository()
    key = f"key-{uuid4().hex}"
    arguments = {
        "tenant_id": TENANT_A,
        "approval_id": approval_id,
        "incident_id": incident_id,
        "action_digest": digest,
        "idempotency_key": key,
        "environment_id": "isolated-ci-sandbox",
        "authorization_reference": f"grant-{uuid4().hex}",
        "requested_by": REQUESTER,
        "approved_by": APPROVER,
    }
    first = repository.reserve(**arguments)
    assert first["created"] is True

    changed_digest = {**arguments, "action_digest": "f" * 64}
    with pytest.raises(ValueError, match="different execution inputs"):
        repository.reserve(**changed_digest)

    changed_environment = {**arguments, "environment_id": "different-sandbox"}
    with pytest.raises(ValueError, match="different execution inputs"):
        repository.reserve(**changed_environment)

    changed_grant = {**arguments, "authorization_reference": f"other-{uuid4().hex}"}
    with pytest.raises(ValueError, match="different execution inputs"):
        repository.reserve(**changed_grant)


def test_live_worker_can_renew_lease_but_another_worker_cannot():
    incident_id, approval_id, digest = _approved_execution()
    repository = PostgresSandboxExecutionRepository()
    reserved = repository.reserve(
        tenant_id=TENANT_A,
        approval_id=approval_id,
        incident_id=incident_id,
        action_digest=digest,
        idempotency_key=f"key-{uuid4().hex}",
        environment_id="isolated-ci-sandbox",
        authorization_reference=f"grant-{uuid4().hex}",
        requested_by=REQUESTER,
        approved_by=APPROVER,
    )
    worker_id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    claimed = repository.claim(
        tenant_id=TENANT_A,
        execution_id=reserved["execution_id"],
        worker_id=worker_id,
        lease_seconds=10,
    )
    assert claimed is not None
    renewed = repository.renew_lease(
        tenant_id=TENANT_A,
        execution_id=reserved["execution_id"],
        worker_id=worker_id,
        lease_seconds=60,
    )
    assert renewed["lease_expires_at"] > claimed["lease_expires_at"]
    with pytest.raises(PermissionError, match="live worker lease"):
        repository.renew_lease(
            tenant_id=TENANT_A,
            execution_id=reserved["execution_id"],
            worker_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
            lease_seconds=60,
        )


def test_expired_worker_lease_requires_reconciliation_and_is_not_replayed():
    incident_id, approval_id, digest = _approved_execution()
    repository = PostgresSandboxExecutionRepository()
    reserved = repository.reserve(
        tenant_id=TENANT_A,
        approval_id=approval_id,
        incident_id=incident_id,
        action_digest=digest,
        idempotency_key=f"key-{uuid4().hex}",
        environment_id="isolated-ci-sandbox",
        authorization_reference=f"grant-{uuid4().hex}",
        requested_by=REQUESTER,
        approved_by=APPROVER,
    )
    claimed = repository.claim(
        tenant_id=TENANT_A,
        execution_id=reserved["execution_id"],
        worker_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        lease_seconds=10,
    )
    assert claimed is not None

    with psycopg.connect(os.environ["POSTGRES_ADMIN_DSN"]) as connection:
        connection.execute(
            """UPDATE asi_sandbox_executions
               SET lease_expires_at=now() - interval '1 second'
               WHERE id=%s AND tenant_id=%s""",
            (reserved["execution_id"], TENANT_A),
        )

    assert repository.claim(
        tenant_id=TENANT_A,
        execution_id=reserved["execution_id"],
        worker_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        lease_seconds=30,
    ) is None

    with psycopg.connect(os.environ["ZENTRAX_POSTGRES_DSN"]) as connection:
        connection.execute("SELECT set_config('app.tenant_id', %s, true)", (TENANT_A,))
        row = connection.execute(
            "SELECT status, error_code FROM asi_sandbox_executions WHERE id=%s",
            (reserved["execution_id"],),
        ).fetchone()
    assert row == ("needs_reconciliation", "worker_lease_expired")


def test_execution_ledger_forces_row_level_security():
    with psycopg.connect(os.environ["ZENTRAX_POSTGRES_DSN"]) as connection:
        row = connection.execute(
            """SELECT relrowsecurity, relforcerowsecurity
               FROM pg_class WHERE relname='asi_sandbox_executions'"""
        ).fetchone()
    assert row == (True, True)
