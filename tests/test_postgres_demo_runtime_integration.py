"""PostgreSQL runtime persistence and tenant isolation for the FastAPI demo API."""
import hmac
import json
import os

import pytest
from fastapi.testclient import TestClient

DSN = os.getenv("ZENTRAX_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="PostgreSQL integration DSN is not configured")
TEST_PEPPER = "test-suite-pepper-material-at-least-32-bytes"


def test_api_uses_postgres_and_enforces_tenant_rls(monkeypatch):
    import psycopg

    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    key_a, key_b = "integration-test-tenant-a-secret", "integration-test-tenant-b-secret"
    hashes = {
        "hmac-sha256:v1:" + hmac.new(TEST_PEPPER.encode(), key_a.encode(), digestmod="sha256").hexdigest(): tenant_a,
        "hmac-sha256:v1:" + hmac.new(TEST_PEPPER.encode(), key_b.encode(), digestmod="sha256").hexdigest(): tenant_b,
    }
    monkeypatch.setenv("ZENTRAX_POSTGRES_DSN", DSN)
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_HASHES", json.dumps(hashes))
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({tenant_a: "owner", tenant_b: "owner"}))

    from backend.app.main import app

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/scans", headers={"X-API-Key": key_a},
            json={"authorization_reference": "approved-integration-test", "scope": ["test-account"], "provider": "demo"},
        )
        assert created.status_code == 200, created.text
        scan_id = created.json()["scan_id"]
        assert client.get(f"/api/v1/scans/{scan_id}", headers={"X-API-Key": key_a}).status_code == 200
        assert client.get(f"/api/v1/scans/{scan_id}", headers={"X-API-Key": key_b}).status_code == 404

    with psycopg.connect(DSN) as connection:
        assert connection.execute("SELECT count(*) FROM demo_scans").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM demo_assets").fetchone()[0] == 0
