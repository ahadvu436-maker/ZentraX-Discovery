import pytest

from asi_core.detection import DetectionEngine


def event(event_id="evt-1", event_type="public_ingress_opened", source="cloud_control_plane", **overrides):
    value = {
        "event_id": event_id,
        "event_type": event_type,
        "source": source,
        "observed_at": "2026-12-23T12:00:00+00:00",
        "evidence_ref": "cloudtrail:event/123",
        "scope_id": "account:123456789012",
        "authorization_reference": "grant-123",
        "authorized_scope": True,
    }
    value.update(overrides)
    return value


def test_detects_authorized_public_ingress_change_with_evidence():
    report = DetectionEngine().analyze({"events": [event()]})
    assert report.status == "analysis_only"
    assert report.events_reviewed == 1
    assert report.events_matched == 1
    finding = report.findings[0]
    assert finding.code == "CLOUD_PUBLIC_INGRESS_OPENED"
    assert finding.severity == "high"
    assert finding.evidence_refs == ("cloudtrail:event/123",)
    assert finding.confidence == "medium"
    assert "not proof" in finding.description


def test_detects_backup_tampering_and_audit_logging_disable():
    events = [
        event("evt-backup", "backup_delete_protection_disabled", "backup_service"),
        event("evt-audit", "audit_logging_disabled", "cloud_control_plane"),
    ]
    report = DetectionEngine().analyze({"events": events})
    assert {f.code for f in report.findings} == {
        "BACKUP_DELETE_PROTECTION_DISABLED",
        "CLOUD_AUDIT_LOGGING_DISABLED",
    }
    assert all(f.severity == "critical" for f in report.findings)


def test_unknown_event_is_not_misclassified():
    report = DetectionEngine().analyze({"events": [event(event_type="unknown_event")]})
    assert report.events_reviewed == 1
    assert report.events_matched == 0
    assert report.findings == ()


def test_rejects_event_without_authorized_scope():
    with pytest.raises(ValueError, match="authorized scope"):
        DetectionEngine().analyze({"events": [event(authorized_scope=False)]})


def test_rejects_event_without_timezone_aware_timestamp():
    with pytest.raises(ValueError, match="timezone"):
        DetectionEngine().analyze({"events": [event(observed_at="2026-12-23T12:00:00")]})


def test_rejects_duplicate_event_ids():
    with pytest.raises(ValueError, match="duplicate event_id"):
        DetectionEngine().analyze({"events": [event(), event()]})


def test_rejects_source_type_mismatch():
    with pytest.raises(ValueError, match="source does not match"):
        DetectionEngine().analyze({"events": [event(source="endpoint_security")]})


def test_rejects_missing_evidence_reference():
    with pytest.raises(ValueError, match="evidence_ref"):
        DetectionEngine().analyze({"events": [event(evidence_ref=" ")]})


def test_rejects_oversized_event_list():
    with pytest.raises(ValueError, match="at most"):
        DetectionEngine().analyze({"events": [event()] * 5001})


def test_report_explicitly_performs_no_response_actions():
    report = DetectionEngine().analyze({"events": [event()]})
    assert any("No network requests" in item for item in report.limitations)
    assert report.as_dict()["status"] == "analysis_only"
