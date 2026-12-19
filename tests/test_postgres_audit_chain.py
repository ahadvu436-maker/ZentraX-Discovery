from datetime import datetime, timezone
from uuid import UUID

from backend.app.postgres_audit_chain import _event_hash, verify_audit_rows


TENANT = "11111111-1111-4111-8111-111111111111"


def _row(event_id=1, *, action="cloud_discovery.job_queued", previous_hash=None):
    created = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
    payload = {
        "tenant_id": TENANT,
        "actor_user_id": None,
        "action": action,
        "resource_type": "cloud_discovery_job",
        "resource_id": "job-123",
        "authorization_reference": "customer-ticket-456",
        "event_data": {"provider": "aws", "scope": {"regions": ["us-east-1"]}},
        "previous_hash": previous_hash,
        "created_at": created.isoformat(),
    }
    return (
        event_id, UUID(TENANT), None, action, "cloud_discovery_job", "job-123",
        "customer-ticket-456", payload["event_data"], previous_hash,
        _event_hash(payload), created,
    )


def test_audit_chain_accepts_valid_event():
    result = verify_audit_rows([_row()], TENANT)
    assert result["valid"] is True
    assert result["checked_events"] == 1


def test_audit_chain_detects_changed_event_content():
    row = list(_row())
    row[3] = "cloud_discovery.job_failed"
    result = verify_audit_rows([tuple(row)], TENANT)
    assert result["valid"] is False
    assert result["first_invalid_event_id"] == 1


def test_audit_chain_detects_broken_predecessor_link():
    first = _row()
    second = _row(2, action="cloud_discovery.job_started", previous_hash="not-the-first-hash")
    result = verify_audit_rows([first, second], TENANT)
    assert result["valid"] is False
    assert result["first_invalid_event_id"] == 2
