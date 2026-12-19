from datetime import datetime, timezone
import threading

import pytest

from backend.app.auth.authorization import AuthorizationDenied
from backend.app.jobs import worker


def test_worker_validates_provider_scope_payloads():
    spec = worker._validate_payload({
        "provider": "aws",
        "authorization_reference": "CHANGE-123",
        "account_id": "123456789012",
        "regions": ["us-east-1"],
        "subscription_ids": [],
        "project_ids": [],
    })
    assert spec["scope"] == ["123456789012", "us-east-1"]
    assert spec["args"] == {"account_id": "123456789012", "regions": ("us-east-1",)}


@pytest.mark.parametrize("payload", [
    None,
    {"provider": "aws", "authorization_reference": "AUTH", "account_id": "123", "regions": ["us-east-1"]},
    {"provider": "aws", "authorization_reference": "AUTH", "account_id": "123456789012", "regions": ["us-east-1", "us-east-1"]},
    {"provider": "azure", "authorization_reference": "AUTH", "subscription_ids": ["sub"], "project_ids": ["project"]},
    {"provider": "gcp", "authorization_reference": "AUTH", "project_ids": ["*"]},
])
def test_worker_rejects_invalid_or_ambiguous_payloads(payload):
    with pytest.raises(ValueError):
        worker._validate_payload(payload)


def make_job(payload):
    return {
        "id": "11111111-1111-4111-8111-111111111111",
        "tenant_id": "22222222-2222-4222-8222-222222222222",
        "job_type": "cloud_scan",
        "payload": payload,
        "created_at": datetime.now(timezone.utc),
        "_worker_id": "worker-test",
    }


def test_worker_revalidates_authorization_and_persists_completed_scan(monkeypatch):
    job = make_job({
        "provider": "gcp", "authorization_reference": "AUTH-123",
        "project_ids": ["project-one"], "regions": [], "subscription_ids": [],
        "account_id": None,
    })
    monkeypatch.setattr(worker.postgres_store, "get_scan", lambda *a: None)
    seen = {}
    def run_discovery(**kwargs):
        seen["discovery"] = kwargs
        return {
            "status": "completed", "asset_count": 1, "assets": [],
            "dependencies": {"edges": []}, "risk_analysis": {"finding_count": 0},
        }
    monkeypatch.setattr(worker, "run_unified_discovery", run_discovery)
    monkeypatch.setattr(worker.postgres_store, "create_cloud_scan",
                        lambda **kwargs: seen.setdefault("persist", kwargs))
    finished = []
    monkeypatch.setattr(worker.postgres_queue, "finish",
                        lambda **kwargs: finished.append(kwargs))
    worker._execute_job(job, lost_lease=threading.Event())
    assert seen["discovery"]["tenant_id"] == job["tenant_id"]
    assert seen["discovery"]["authorization_reference"] == "AUTH-123"
    assert seen["persist"]["scan_id"] == job["id"]
    assert finished[-1]["success"] is True


def test_worker_marks_authorization_denial_non_retryable(monkeypatch):
    job = make_job({
        "provider": "gcp", "authorization_reference": "AUTH-123",
        "project_ids": ["project-one"], "regions": [], "subscription_ids": [],
        "account_id": None,
    })
    monkeypatch.setattr(worker.postgres_store, "get_scan", lambda *a: None)
    monkeypatch.setattr(worker, "run_unified_discovery",
                        lambda **kwargs: (_ for _ in ()).throw(AuthorizationDenied("denied")))
    finished = []
    monkeypatch.setattr(worker.postgres_queue, "finish",
                        lambda **kwargs: finished.append(kwargs))
    worker._execute_job(job, lost_lease=threading.Event())
    assert finished[-1]["success"] is False
    assert finished[-1]["retryable"] is False
    assert finished[-1]["error"] == "AuthorizationDenied"
