import json
from fastapi.testclient import TestClient
from backend.app import main
from backend.app.auth.tenant_context import _digest

TEST_PEPPER = "test-suite-pepper-material-at-least-32-bytes"

def test_viewer_cannot_create_scan_but_can_read(monkeypatch, tmp_path):
    api_key = "viewer-test-api-key-0123456789abcdef"
    digest = _digest(api_key, TEST_PEPPER.encode())
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_HASHES", json.dumps({digest: "viewer-tenant"}))
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({"viewer-tenant": "viewer"}))
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "rbac.db")
    with TestClient(main.app) as client:
        headers = {"X-API-Key": api_key}
        assert client.get("/api/v1/scans", headers=headers).status_code == 200
        response = client.post("/api/v1/scans", headers=headers, json={
            "authorization_reference": "AUTH-001", "scope": ["demo-account"]
        })
        assert response.status_code == 403

def test_analyst_can_create_scan_but_cannot_read_audit(monkeypatch, tmp_path):
    api_key = "analyst-test-api-key-0123456789abcdef"
    digest = "hmac-sha256:v1:" + hmac.new(TEST_PEPPER.encode(), api_key.encode(), digestmod="sha256").hexdigest()
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_HASHES", json.dumps({digest: "analyst-tenant"}))
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({"analyst-tenant": "analyst"}))
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "analyst.db")
    with TestClient(main.app) as client:
        headers = {"X-API-Key": api_key}
        created = client.post("/api/v1/scans", headers=headers, json={
            "authorization_reference": "AUTH-002", "scope": ["demo-account"]
        })
        assert created.status_code == 200
        assert client.get("/api/v1/audit", headers=headers).status_code == 403
