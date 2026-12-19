import hashlib
import json

from fastapi.testclient import TestClient

from backend.app import main


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def test_tenants_cannot_access_each_others_scans_assets_findings_or_audit(
    monkeypatch, tmp_path
):
    tenant_a_key = "tenant-a-test-secret"
    tenant_b_key = "tenant-b-test-secret"
    mapping = {
        _hash(tenant_a_key): "tenant-a",
        _hash(tenant_b_key): "tenant-b",
    }
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_HASHES", json.dumps(mapping))
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "tenant-isolation.db")

    with TestClient(main.app) as client:
        response_a = client.post(
            "/api/v1/scans",
            headers={"X-API-Key": tenant_a_key},
            json={
                "authorization_reference": "TEST-AUTH-A",
                "scope": ["demo-account-a"],
            },
        )
        response_b = client.post(
            "/api/v1/scans",
            headers={"X-API-Key": tenant_b_key},
            json={
                "authorization_reference": "TEST-AUTH-B",
                "scope": ["demo-account-b"],
            },
        )

        assert response_a.status_code == 200
        assert response_b.status_code == 200
        scan_a = response_a.json()["scan_id"]
        scan_b = response_b.json()["scan_id"]

        # Each tenant sees only its own scan in collection listings.
        scans_a = client.get("/api/v1/scans", headers={"X-API-Key": tenant_a_key})
        scans_b = client.get("/api/v1/scans", headers={"X-API-Key": tenant_b_key})
        assert [item["scan_id"] for item in scans_a.json()] == [scan_a]
        assert [item["scan_id"] for item in scans_b.json()] == [scan_b]

        # A tenant cannot read another tenant's scan or its report.
        assert client.get(
            f"/api/v1/scans/{scan_a}", headers={"X-API-Key": tenant_b_key}
        ).status_code == 404
        assert client.get(
            f"/api/v1/scans/{scan_a}/report", headers={"X-API-Key": tenant_b_key}
        ).status_code == 404

        # Child resources are tenant-filtered and disclose no rows cross-tenant.
        for resource in ("assets", "dependencies", "findings"):
            result = client.get(
                f"/api/v1/scans/{scan_a}/{resource}",
                headers={"X-API-Key": tenant_b_key},
            )
            assert result.status_code == 200
            assert result.json() == []

        # Audit records are also isolated by tenant.
        audit_a = client.get("/api/v1/audit", headers={"X-API-Key": tenant_a_key})
        audit_b = client.get("/api/v1/audit", headers={"X-API-Key": tenant_b_key})
        assert all(item["resource_id"] == scan_a for item in audit_a.json())
        assert all(item["resource_id"] == scan_b for item in audit_b.json())


def test_api_rejects_requests_without_a_valid_tenant_key(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "ZENTRAX_TENANT_API_KEY_HASHES",
        json.dumps({_hash("known-secret"): "tenant-a"}),
    )
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "unauthorized.db")

    with TestClient(main.app) as client:
        response = client.get("/api/v1/scans")
        assert response.status_code == 401
