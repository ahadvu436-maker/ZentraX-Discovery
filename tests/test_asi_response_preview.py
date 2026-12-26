import pytest

from asi_core.governance.response_preview import (
    ResponsePreviewError,
    build_response_preview,
)


def _preview(**overrides):
    values = {
        "tenant_id": "tenant-a",
        "incident_id": "inc-123",
        "requested_by": "user-7",
        "actions": [
            {
                "action": "isolate_compute",
                "target_id": "i-0123456789",
                "reason": "Contain a suspected compromised workload.",
            },
            {
                "action": "collect_evidence",
                "target_id": "cloudtrail:account-a",
                "reason": "Preserve authorized read-only evidence.",
            },
        ],
        "evidence_refs": ["finding-1"],
    }
    values.update(overrides)
    return build_response_preview(**values)


def test_state_changing_steps_are_preview_only_and_require_approval():
    result = _preview()
    assert result["status"] == "preview_only"
    assert result["execution_enabled"] is False
    assert result["production_mutations_enabled"] is False
    assert result["steps"][0]["requires_human_approval"] is True
    assert result["steps"][0]["execution_enabled"] is False
    assert result["steps"][1]["read_only"] is True
    assert result["steps"][1]["requires_human_approval"] is False


def test_digest_is_bound_to_exact_tenant_target_and_action():
    first = _preview()
    second = _preview(actions=[{
        "action": "isolate_compute",
        "target_id": "i-different",
        "reason": "Contain a suspected compromised workload.",
    }])
    assert first["action_digest"] != second["action_digest"]


def test_unknown_or_unsafe_action_is_rejected():
    with pytest.raises(ResponsePreviewError):
        _preview(actions=[{
            "action": "run_shell",
            "target_id": "prod",
            "reason": "Investigate",
        }])


def test_missing_exact_target_is_rejected():
    with pytest.raises(ResponsePreviewError):
        _preview(actions=[{
            "action": "isolate_compute",
            "target_id": " ",
            "reason": "Contain suspected compromise.",
        }])


def test_duplicate_action_target_pair_is_rejected():
    with pytest.raises(ResponsePreviewError):
        _preview(actions=[
            {"action": "isolate_compute", "target_id": "host-a", "reason": "reason one"},
            {"action": "isolate_compute", "target_id": "host-a", "reason": "reason two"},
        ])


def test_tenant_binding_changes_digest():
    assert _preview()["action_digest"] != _preview(tenant_id="tenant-b")["action_digest"]


def test_every_response_action_has_bounded_governance_and_recovery_metadata():
    actions = [
        "collect_evidence", "isolate_compute", "revoke_session",
        "rotate_credential", "failover_service", "restore_backup",
    ]
    for action in actions:
        result = build_response_preview(
            tenant_id="tenant-a",
            incident_id="incident-metadata",
            requested_by="user-7",
            actions=[{
                "action": action,
                "target_id": "exact-target-1",
                "reason": "Evidence-backed defensive action proposal.",
            }],
            evidence_refs=["finding-1"],
        )
        step = result["steps"][0]
        assert step["preconditions"]
        assert step["blast_radius"]
        assert step["rollback_plan"]
        assert step["post_action_verification"]
        assert step["execution_enabled"] is False
