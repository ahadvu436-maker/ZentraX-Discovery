import pytest
from fastapi import HTTPException

from backend.app import main
from backend.app.jobs import postgres_queue

TENANT = "11111111-1111-4111-8111-111111111111"


def test_cloud_scan_job_api_enqueues_only_explicit_scope(monkeypatch):
    monkeypatch.setattr(main, "use_postgres", lambda: True)
    captured = {}
    monkeypatch.setattr(postgres_queue, "enqueue", lambda **kwargs: captured.update(kwargs) or "22222222-2222-4222-8222-222222222222")
    payload = main.CloudScanRequest(
        authorization_reference="CHANGE-123", provider="aws",
        account_id="123456789012", regions=["us-east-1"],
    )
    result = main.enqueue_authorized_cloud_scan(payload, tenant_id=TENANT, _=None)
    assert result["status"] == "queued"
    assert captured["tenant_id"] == TENANT
    assert captured["job_type"] == "cloud_scan"
    assert captured["payload"]["account_id"] == "123456789012"
    assert captured["payload"]["regions"] == ["us-east-1"]


def test_cloud_scan_job_api_rejects_demo_sqlite_mode(monkeypatch):
    monkeypatch.setattr(main, "use_postgres", lambda: False)
    payload = main.CloudScanRequest(
        authorization_reference="CHANGE-123", provider="gcp",
        project_ids=["project-one"],
    )
    with pytest.raises(HTTPException) as error:
        main.enqueue_authorized_cloud_scan(payload, tenant_id=TENANT, _=None)
    assert error.value.status_code == 503


def test_job_status_is_tenant_scoped_and_hides_non_scan_jobs(monkeypatch):
    monkeypatch.setattr(main, "use_postgres", lambda: True)
    monkeypatch.setattr(postgres_queue, "get_job", lambda **kwargs: {
        "id": kwargs["job_id"], "tenant_id": TENANT, "job_type": "cloud_scan",
        "status": "queued", "attempts": 0, "max_attempts": 3,
    })
    result = main.get_cloud_scan_job(
        "22222222-2222-4222-8222-222222222222", tenant_id=TENANT, _=None,
    )
    assert result["status"] == "queued"

    monkeypatch.setattr(postgres_queue, "get_job", lambda **kwargs: {
        "id": kwargs["job_id"], "tenant_id": TENANT, "job_type": "other",
        "status": "queued",
    })
    with pytest.raises(HTTPException) as error:
        main.get_cloud_scan_job(
            "22222222-2222-4222-8222-222222222222", tenant_id=TENANT, _=None,
        )
    assert error.value.status_code == 404


@pytest.mark.parametrize("endpoint", [
    main.enqueue_authorized_cloud_scan,
    main.create_authorized_cloud_scan,
])
def test_cloud_scan_api_rejects_wildcard_scope_before_execution(monkeypatch, endpoint):
    monkeypatch.setattr(main, "use_postgres", lambda: True)
    payload = main.CloudScanRequest(
        authorization_reference="CHANGE-123", provider="gcp",
        project_ids=["project-*"],
    )
    with pytest.raises(HTTPException) as error:
        endpoint(payload, tenant_id=TENANT, _=None)
    assert error.value.status_code == 422
    assert "wildcards" in error.value.detail
