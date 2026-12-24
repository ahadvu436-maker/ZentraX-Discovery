from datetime import datetime, timedelta, timezone

import pytest

from asi_core.governance.response_preview import build_response_preview
from asi_core.governance.sandbox_executor import (
    SandboxExecutionError,
    SandboxResponseExecutor,
)


TENANT = "tenant-a"
REQUESTER = "requester-1"
APPROVER = "approver-2"


class FakeSandbox:
    is_sandbox = True
    environment_id = "isolated-ci-sandbox"

    def __init__(self, *, verify=True):
        self.calls = []
        self.verify_result = verify

    def snapshot(self, *, action, target_id):
        self.calls.append(("snapshot", action, target_id))
        return {"before": target_id}

    def apply(self, *, action, target_id, idempotency_key):
        self.calls.append(("apply", action, target_id, idempotency_key))
        return {"applied": target_id}

    def verify(self, *, action, target_id, applied):
        self.calls.append(("verify", action, target_id))
        return self.verify_result

    def rollback(self, *, action, target_id, snapshot):
        self.calls.append(("rollback", action, target_id))
        return True


def _payload():
    preview = build_response_preview(
        tenant_id=TENANT,
        incident_id="incident-1",
        requested_by=REQUESTER,
        actions=[{
            "action": "isolate_compute",
            "target_id": "sandbox-vm-1",
            "reason": "Exercise an approved containment drill.",
        }],
        evidence_refs=["evidence-1"],
    )
    approval = {
        "tenant_id": TENANT,
        "incident_id": "incident-1",
        "action_digest": preview["action_digest"],
        "requested_by": REQUESTER,
        "decided_by": APPROVER,
        "status": "approved",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
        "preview": preview,
    }
    return preview, approval


def _executor(adapter=None, grant=True):
    adapter = adapter or FakeSandbox()
    return SandboxResponseExecutor(
        adapter=adapter,
        grant_validator=lambda tenant, environment, reference: (
            grant and tenant == TENANT and environment == adapter.environment_id
            and reference == "grant-123"
        ),
    ), adapter


def _execute(executor, preview, approval, **overrides):
    args = {
        "tenant_id": TENANT,
        "approval": approval,
        "preview": preview,
        "requester_id": REQUESTER,
        "approver_id": APPROVER,
        "authorization_reference": "grant-123",
        "idempotency_key": "idem-123",
    }
    args.update(overrides)
    return executor.execute(**args)


def test_sandbox_execution_requires_exact_approval_and_fresh_grant():
    preview, approval = _payload()
    executor, adapter = _executor()
    record = _execute(executor, preview, approval)
    assert record.status == "succeeded"
    assert record.environment_id == "isolated-ci-sandbox"
    assert [call[0] for call in adapter.calls] == ["snapshot", "apply", "verify"]


def test_production_or_unmarked_adapter_is_rejected():
    class ProductionLike:
        is_sandbox = False
        environment_id = "production"

    with pytest.raises(SandboxExecutionError):
        SandboxResponseExecutor(adapter=ProductionLike(), grant_validator=lambda *_: True)
    with pytest.raises(SandboxExecutionError):
        SandboxResponseExecutor(adapter=FakeSandbox(), grant_validator=lambda *_: True, production_enabled=True)


def test_missing_fresh_grant_is_fail_closed():
    preview, approval = _payload()
    executor, _ = _executor(grant=False)
    with pytest.raises(SandboxExecutionError, match="fresh sandbox authorization"):
        _execute(executor, preview, approval)


def test_self_approval_is_rejected():
    preview, approval = _payload()
    executor, _ = _executor()
    with pytest.raises(SandboxExecutionError, match="cannot approve"):
        _execute(executor, preview, approval, approver_id=REQUESTER)


def test_stale_or_tampered_approval_and_preview_are_rejected():
    preview, approval = _payload()
    executor, _ = _executor()
    altered = dict(preview)
    altered["steps"] = [dict(preview["steps"][0], target_id="other-target")]
    with pytest.raises(SandboxExecutionError, match="digest"):
        _execute(executor, altered, approval)


def test_expired_approval_is_rejected():
    preview, approval = _payload()
    approval["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    executor, _ = _executor()
    with pytest.raises(SandboxExecutionError, match="expired"):
        _execute(executor, preview, approval)


def test_idempotency_returns_prior_record_and_rejects_key_reuse():
    preview, approval = _payload()
    executor, adapter = _executor()
    first = _execute(executor, preview, approval)
    second = _execute(executor, preview, approval)
    assert first == second
    assert len([call for call in adapter.calls if call[0] == "apply"]) == 1
    other_preview = build_response_preview(
        tenant_id=TENANT, incident_id="incident-2", requested_by=REQUESTER,
        actions=[{"action": "isolate_compute", "target_id": "sandbox-vm-2", "reason": "Different drill."}],
        evidence_refs=["evidence-2"],
    )
    other_approval = dict(
        approval,
        incident_id=other_preview["incident_id"],
        action_digest=other_preview["action_digest"],
        preview=other_preview,
    )
    with pytest.raises(SandboxExecutionError, match="different action digest"):
        _execute(executor, other_preview, other_approval)


def test_failed_post_action_verification_triggers_rollback():
    preview, approval = _payload()
    executor, adapter = _executor(FakeSandbox(verify=False))
    with pytest.raises(SandboxExecutionError, match="rollback status: rolled_back"):
        _execute(executor, preview, approval)
    assert ("rollback", "isolate_compute", "sandbox-vm-1") in adapter.calls
