import hmac
import json

from fastapi.testclient import TestClient

from backend.app import main


TEST_PEPPER = "test-suite-pepper-material-at-least-32-bytes"


def test_scan_authorization_reference_and_scope_are_retained_in_audit(monkeypatch, tmp_path):
    api_key = "authorization-audit-test-key"
    key_hash = "hmac-sha256:v1:" + hmac.new(TEST_PEPPER.encode(), api_key.encode("utf-8"), digestmod="sha256").hexdigest()
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv(
        "ZENTRAX_TENANT_API_KEY_HASHES",
        json.dumps({key_hash: "audit-tenant"}),
    )
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({"audit-tenant": "owner"}))
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "authorization-audit.db")

    authorization_reference = "CUSTOMER-APPROVAL-2026-001"
    authorized_scope = ["aws-account-123456789012", "production"]

    with TestClient(main.app) as client:
        response = client.post(
            "/api/v1/scans",
            headers={"X-API-Key": api_key},
            json={
                "authorization_reference": authorization_reference,
                "scope": authorized_scope,
            },
        )

        assert response.status_code == 200
        scan_id = response.json()["scan_id"]

        audit_response = client.get(
            "/api/v1/audit",
            headers={"X-API-Key": api_key},
        )

    assert audit_response.status_code == 200
    matching_events = [
        event for event in audit_response.json()
        if event["action"] == "scan.created" and event["resource_id"] == scan_id
    ]
    assert len(matching_events) == 1
    assert matching_events[0]["details"] == {
        "authorization_reference": authorization_reference,
        "scope": authorized_scope,
        "provider": "demo",
    }
