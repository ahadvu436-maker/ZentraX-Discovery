import json

from fastapi.testclient import TestClient

from backend.app import main
from backend.app.auth.tenant_context import _digest


TEST_PEPPER = "test-suite-pepper-material-at-least-32-bytes"


def _hash(value: str) -> str:
    return _digest(value, TEST_PEPPER.encode())


def test_two_tenants_are_isolated_across_all_scan_resources(monkeypatch, tmp_path):
    key_a = "tenant-a-test-secret-0123456789abcdef"
    key_b = "tenant-b-test-secret-0123456789abcdef"
    mapping = {_hash(key_a): "tenant-a", _hash(key_b): "tenant-b"}
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_HASHES", json.dumps(mapping))
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({"tenant-a": "owner", "tenant-b": "owner"}))
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "tenant-isolation.db")

    headers_a = {"X-API-Key": key_a}
    headers_b = {"X-API-Key": key_b}

    with TestClient(main.app) as client:
        created_a = client.post(
            "/api/v1/scans",
            headers=headers_a,
            json={"authorization_reference": "AUTH-A-001", "scope": ["demo-account-a"]},
        )
        created_b = client.post(
            "/api/v1/scans",
            headers=headers_b,
            json={"authorization_reference": "AUTH-B-001", "scope": ["demo-account-b"]},
        )
        assert created_a.status_code == 200
        assert created_b.status_code == 200
        scan_a = created_a.json()["scan_id"]
        scan_b = created_b.json()["scan_id"]
        assert scan_a != scan_b

        # Collection and individual scan reads are tenant-scoped.
        scans_a = client.get("/api/v1/scans", headers=headers_a)
        scans_b = client.get("/api/v1/scans", headers=headers_b)
        assert scans_a.status_code == scans_b.status_code == 200
        assert [item["scan_id"] for item in scans_a.json()] == [scan_a]
        assert [item["scan_id"] for item in scans_b.json()] == [scan_b]
        assert client.get(f"/api/v1/scans/{scan_b}", headers=headers_a).status_code == 404
        assert client.get(f"/api/v1/scans/{scan_a}", headers=headers_b).status_code == 404

        # Owners can read populated child resources; non-owners receive 404,
        # not an ambiguous empty response that could hide an authorization bug.
        for resource in ("assets", "dependencies", "findings"):
            own_a = client.get(f"/api/v1/scans/{scan_a}/{resource}", headers=headers_a)
            own_b = client.get(f"/api/v1/scans/{scan_b}/{resource}", headers=headers_b)
            foreign_a = client.get(f"/api/v1/scans/{scan_a}/{resource}", headers=headers_b)
            foreign_b = client.get(f"/api/v1/scans/{scan_b}/{resource}", headers=headers_a)
            assert own_a.status_code == own_b.status_code == 200
            assert own_a.json(), f"tenant A's {resource} should contain demo rows"
            assert own_b.json(), f"tenant B's {resource} should contain demo rows"
            assert foreign_a.status_code == foreign_b.status_code == 404
            assert "tenant-a" not in json.dumps(own_b.json())
            assert "tenant-b" not in json.dumps(own_a.json())

        # Reports must be inaccessible across tenant boundaries.
        assert client.get(f"/api/v1/scans/{scan_a}/report", headers=headers_b).status_code == 404
        assert client.get(f"/api/v1/scans/{scan_b}/report", headers=headers_a).status_code == 404
        assert client.get(f"/api/v1/scans/{scan_a}/report", headers=headers_a).status_code == 200
        assert client.get(f"/api/v1/scans/{scan_b}/report", headers=headers_b).status_code == 200

        # New evidence-backed analysis endpoints remain tenant-scoped.
        for suffix in ("analysis/dependencies", "analysis/backup", "analysis/risks"):
            own_analysis = client.get(f"/api/v1/scans/{scan_a}/{suffix}", headers=headers_a)
            foreign_analysis = client.get(f"/api/v1/scans/{scan_a}/{suffix}", headers=headers_b)
            assert own_analysis.status_code == 200
            assert foreign_analysis.status_code == 404
            assert "limitations" in own_analysis.json()

        own_csv = client.get(f"/api/v1/scans/{scan_a}/report.csv", headers=headers_a)
        foreign_csv = client.get(f"/api/v1/scans/{scan_a}/report.csv", headers=headers_b)
        assert own_csv.status_code == 200
        assert "record_type,id,name_or_title" in own_csv.text
        assert foreign_csv.status_code == 404

        own_pdf = client.get(f"/api/v1/scans/{scan_a}/report.pdf", headers=headers_a)
        foreign_pdf = client.get(f"/api/v1/scans/{scan_a}/report.pdf", headers=headers_b)
        assert own_pdf.status_code == 200
        assert own_pdf.content.startswith(b"%PDF")
        assert foreign_pdf.status_code == 404

        # Both audit streams must contain exactly their own scan creation event.
        audit_a = client.get("/api/v1/audit", headers=headers_a)
        audit_b = client.get("/api/v1/audit", headers=headers_b)
        assert audit_a.status_code == audit_b.status_code == 200
        assert len(audit_a.json()) == len(audit_b.json()) == 1
        assert [event["resource_id"] for event in audit_a.json()] == [scan_a]
        assert [event["resource_id"] for event in audit_b.json()] == [scan_b]


def test_api_rejects_requests_without_a_valid_tenant_key(monkeypatch, tmp_path):
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv(
        "ZENTRAX_TENANT_API_KEY_HASHES",
        json.dumps({_hash("known-secret-0123456789abcdefghi"): "tenant-a"}),
    )
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({"tenant-a": "owner"}))
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "unauthorized.db")

    with TestClient(main.app) as client:
        assert client.get("/api/v1/scans").status_code == 401
        assert client.get(
            "/api/v1/scans", headers={"X-API-Key": "wrong-secret-0123456789abcdefghi"}
        ).status_code == 401
