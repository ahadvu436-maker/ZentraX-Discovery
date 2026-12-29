from types import SimpleNamespace
from unittest.mock import patch

from backend.app.asi_api import correlate_recent_incidents


def _record():
    payload = {
        "event_id": "evt-1",
        "source": "cloud_control_plane",
        "event_type": "public_ingress_opened",
        "observed_at": "2026-12-23T10:00:00+00:00",
        "evidence_ref": "cloudtrail:evt-1",
        "scope_id": "123456789012",
        "authorization_reference": "grant-1",
        "authorized_scope": True,
    }
    return {
        "event_id": "evt-1",
        "source": "cloud_control_plane",
        "event_type": "public_ingress_opened",
        "observed_at": "2026-12-23T10:00:00+00:00",
        "evidence_ref": "cloudtrail:evt-1",
        "scope_id": "123456789012",
        "payload": payload,
    }


def test_incident_correlation_uses_persisted_tenant_telemetry(monkeypatch):
    monkeypatch.setenv("ZENTRAX_POSTGRES_DSN", "postgresql://test")
    request = SimpleNamespace(state=SimpleNamespace(asi_role="viewer", asi_user_id="viewer-1"))
    with patch("backend.app.asi_api._enforce_rate_limit") as limiter, patch(
        "backend.app.postgres_telemetry_store.PostgresTelemetryStore.list_recent_events",
        return_value=[_record()],
    ) as read_events, patch(
        "backend.app.postgres_incident_repository.PostgresIncidentRepository.persist_correlation",
        return_value=[{"case_id": "case-1", "status": "open", "severity": "high"}],
    ) as persist_cases:
        result = correlate_recent_incidents(
            request,
            lookback_hours=24,
            limit=100,
            scope_id=None,
            tenant_id="12345678-1234-5678-1234-567812345678",
        )
    assert result["status"] == "analysis_only"
    assert result["telemetry_records_reviewed"] == 1
    assert result["detection_findings"][0]["code"] == "CLOUD_PUBLIC_INGRESS_OPENED"
    assert result["incidents"][0]["severity"] == "high"
    assert result["incidents"][0]["status"] == "correlation_hypothesis_requires_investigation"
    assert result["persisted_cases"][0]["case_id"] == "case-1"
    read_events.assert_called_once()
    persist_cases.assert_called_once()
    limiter.assert_called_once_with(
        "12345678-1234-5678-1234-567812345678",
        "incident-correlation",
        limit=10,
    )


def test_incident_correlation_rejects_missing_postgres_runtime(monkeypatch):
    monkeypatch.delenv("ZENTRAX_POSTGRES_DSN", raising=False)
    request = SimpleNamespace(state=SimpleNamespace(asi_role="viewer", asi_user_id="viewer-1"))
    from fastapi import HTTPException
    with patch("backend.app.asi_api._enforce_rate_limit"):
        try:
            correlate_recent_incidents(
                request, lookback_hours=24, limit=100, scope_id=None,
                tenant_id="12345678-1234-5678-1234-567812345678",
            )
        except HTTPException as exc:
            assert exc.status_code == 503
        else:
            raise AssertionError("expected PostgreSQL runtime requirement")
