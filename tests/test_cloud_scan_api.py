import uuid

from fastapi.testclient import TestClient

from backend.app import main
from backend.app.auth.authorization import AuthorizationDenied


TENANT_ID = str(uuid.uuid4())


def _client(monkeypatch):
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", __import__("json").dumps({TENANT_ID: "owner"}))
    main.app.dependency_overrides[main.tenant] = lambda: TENANT_ID
    return TestClient(main.app)


def _result():
    return {
        "status": "completed",
        "asset_count": 1,
        "assets": [],
        "dependencies": {"edges": [], "limitations": []},
        "risk_analysis": {"finding_count": 0, "findings": []},
        "collection_errors": [],
        "provider_limitations": [],
    }


def test_cloud_scan_api_is_disabled_in_demo_mode(monkeypatch):
    monkeypatch.setattr(main, "use_postgres", lambda: False)
    client = _client(monkeypatch)
    try:
        response = client.post(
            "/api/v1/cloud-scans",
            json={
                "authorization_reference": "AUTH-001",
                "provider": "aws",
                "account_id": "123456789012",
                "regions": ["us-east-1"],
            },
        )
        assert response.status_code == 503
        assert "require PostgreSQL mode" in response.json()["detail"]
    finally:
        main.app.dependency_overrides.clear()


def test_cloud_scan_api_invokes_orchestrator_and_persists_result(monkeypatch):
    from backend.app import mvp_orchestrator

    monkeypatch.setattr(main, "use_postgres", lambda: True)
    calls = {}
    monkeypatch.setattr(mvp_orchestrator, "run_unified_discovery", lambda **kwargs: calls.setdefault("orchestrator", kwargs) or _result())
    # setdefault returns the kwargs dict, so use an explicit deterministic result.
    def fake_orchestrator(**kwargs):
        calls["orchestrator"] = kwargs
        return _result()
    monkeypatch.setattr(mvp_orchestrator, "run_unified_discovery", fake_orchestrator)
    monkeypatch.setattr(main.postgres_store, "create_cloud_scan", lambda **kwargs: calls.setdefault("persist", kwargs))
    client = _client(monkeypatch)
    try:
        response = client.post(
            "/api/v1/cloud-scans",
            json={
                "authorization_reference": "AUTH-001",
                "provider": "aws",
                "account_id": "123456789012",
                "regions": ["us-east-1"],
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert body["provider"] == "aws"
        assert body["read_only"] is True
        assert body["assets_discovered"] == 1
        assert calls["orchestrator"]["tenant_id"] == TENANT_ID
        assert calls["orchestrator"]["authorization_reference"] == "AUTH-001"
        assert calls["orchestrator"]["account_id"] == "123456789012"
        assert calls["orchestrator"]["regions"] == ("us-east-1",)
        assert calls["persist"]["provider"] == "aws"
        assert calls["persist"]["scope"] == ["123456789012", "us-east-1"]
    finally:
        main.app.dependency_overrides.clear()


def test_cloud_scan_api_denies_unregistered_authorization_before_persist(monkeypatch):
    from backend.app import mvp_orchestrator

    monkeypatch.setattr(main, "use_postgres", lambda: True)
    persisted = []
    def deny(**kwargs):
        raise AuthorizationDenied("not approved")
    monkeypatch.setattr(mvp_orchestrator, "run_unified_discovery", deny)
    monkeypatch.setattr(main.postgres_store, "create_cloud_scan", lambda **kwargs: persisted.append(kwargs))
    client = _client(monkeypatch)
    try:
        response = client.post(
            "/api/v1/cloud-scans",
            json={
                "authorization_reference": "AUTH-001",
                "provider": "gcp",
                "project_ids": ["sample-project-1"],
            },
        )
        assert response.status_code == 403
        assert persisted == []
    finally:
        main.app.dependency_overrides.clear()


def test_cloud_scan_api_rejects_mixed_provider_scopes(monkeypatch):
    monkeypatch.setattr(main, "use_postgres", lambda: True)
    client = _client(monkeypatch)
    try:
        response = client.post(
            "/api/v1/cloud-scans",
            json={
                "authorization_reference": "AUTH-001",
                "provider": "aws",
                "account_id": "123456789012",
                "regions": ["us-east-1"],
                "project_ids": ["sample-project-1"],
            },
        )
        assert response.status_code == 422
    finally:
        main.app.dependency_overrides.clear()
