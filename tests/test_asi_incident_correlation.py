import pytest

from asi_core.analytics.incident_correlation import IncidentCorrelationEngine


def signal(signal_id, scope="account:123", at="2026-12-23T10:00:00+00:00", **overrides):
    value = {
        "signal_id": signal_id,
        "scope_id": scope,
        "category": "cloud_security_change",
        "severity": "high",
        "observed_at": at,
        "evidence_refs": [f"evidence:{signal_id}"],
        "source": "cloud_control_plane",
        "summary": "A security-relevant configuration change was reported.",
        "confidence": "medium",
    }
    value.update(overrides)
    return value


def test_correlates_same_scope_signals_in_time_window_with_timeline():
    result = IncidentCorrelationEngine().correlate([
        signal("evt-1"),
        signal("evt-2", at="2026-12-23T10:20:00+00:00", category="backup_control_change", severity="critical"),
    ], window_seconds=3600)
    assert result["status"] == "analysis_only"
    assert result["signals_reviewed"] == 2
    assert len(result["incidents"]) == 1
    incident = result["incidents"][0]
    assert incident["severity"] == "critical"
    assert incident["signal_ids"] == ["evt-1", "evt-2"]
    assert incident["evidence_refs"] == ["evidence:evt-1", "evidence:evt-2"]
    assert len(incident["timeline"]) == 2
    assert incident["status"] == "correlation_hypothesis_requires_investigation"


def test_does_not_correlate_different_scopes():
    result = IncidentCorrelationEngine().correlate([
        signal("evt-1", scope="account:one"),
        signal("evt-2", scope="account:two"),
    ])
    assert len(result["incidents"]) == 2


def test_splits_same_scope_outside_time_window():
    result = IncidentCorrelationEngine().correlate([
        signal("evt-1"),
        signal("evt-2", at="2026-12-23T13:00:00+00:00"),
    ], window_seconds=60)
    assert len(result["incidents"]) == 2


def test_does_not_claim_causality_or_confirmed_compromise():
    result = IncidentCorrelationEngine().correlate([signal("evt-1")])
    incident = result["incidents"][0]
    assert incident["status"] == "correlation_hypothesis_requires_investigation"
    assert "does not establish causality" in incident["explanation"]
    assert any("do not prove causality" in item for item in result["limitations"])


def test_rejects_duplicate_ids_missing_evidence_and_naive_timestamps():
    with pytest.raises(ValueError, match="unique"):
        IncidentCorrelationEngine().correlate([signal("same"), signal("same")])
    with pytest.raises(ValueError, match="evidence_refs"):
        IncidentCorrelationEngine().correlate([signal("evt", evidence_refs=[])])
    with pytest.raises(ValueError, match="timezone"):
        IncidentCorrelationEngine().correlate([signal("evt", at="2026-12-23T10:00:00")])


def test_rejects_invalid_limits_and_severity():
    with pytest.raises(ValueError, match="window_seconds"):
        IncidentCorrelationEngine().correlate([], window_seconds=0)
    with pytest.raises(ValueError, match="severity"):
        IncidentCorrelationEngine().correlate([signal("evt", severity="urgent")])


def test_empty_input_is_a_valid_empty_report():
    result = IncidentCorrelationEngine().correlate([])
    assert result["signals_reviewed"] == 0
    assert result["incidents"] == []
