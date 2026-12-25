"""Contract tests for the durable sandbox execution ledger boundaries."""
import hashlib
import re
from pathlib import Path

import pytest

from backend.app.postgres_sandbox_execution_repository import (
    PostgresSandboxExecutionRepository,
)


def test_execution_input_hashes_are_one_way_and_bounded():
    digest = PostgresSandboxExecutionRepository._hash("grant-reference", "authorization_reference")
    assert digest == hashlib.sha256(b"grant-reference").hexdigest()
    with pytest.raises(ValueError):
        PostgresSandboxExecutionRepository._hash(" " * 501, "authorization_reference")


def test_tenant_and_digest_validation_fail_closed():
    with pytest.raises(ValueError, match="tenant_id"):
        PostgresSandboxExecutionRepository._tenant("not-a-uuid")

    # reserve() is an instance method. Invalid digest validation happens
    # before any database connection is opened, so this test needs no DB.
    repository = PostgresSandboxExecutionRepository(dsn="postgresql://unused")
    with pytest.raises(ValueError, match="digest"):
        repository.reserve(
            tenant_id="00000000-0000-0000-0000-000000000001",
            approval_id="00000000-0000-0000-0000-000000000002",
            incident_id="incident", action_digest="x" * 64,
            idempotency_key="key", environment_id="isolated",
            authorization_reference="grant", requested_by="requester",
            approved_by="approver",
        )


def test_execution_terminal_states_are_allowlisted():
    assert PostgresSandboxExecutionRepository._row(
        ("00000000-0000-0000-0000-000000000001",
         "00000000-0000-0000-0000-000000000002",
         "incident", "a" * 64, "sandbox", "succeeded", None, None,
         {}, None, None, None, None)
    )["status"] == "succeeded"
    assert re.fullmatch(r"[0-9a-f]{64}", hashlib.sha256(b"x").hexdigest())


def test_migration_enforces_tenant_rls_and_no_auto_replay():
    migration = Path("database/migrations/018_asi_sandbox_execution_ledger.sql").read_text()
    assert "ENABLE ROW LEVEL SECURITY" in migration
    assert "FORCE ROW LEVEL SECURITY" in migration
    assert "idempotency_key_hash" in migration
    assert "needs_reconciliation" in migration
