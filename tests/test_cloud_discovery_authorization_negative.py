"""Negative HTTP authorization tests for every privileged cloud-discovery operation."""
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from backend.app import main


TENANT_ID = "11111111-1111-4111-8111-111111111111"
API_KEY = "viewer-cloud-negative-test-key"
HEADERS = {"X-API-Key": API_KEY}
TEST_PEPPER = "test-suite-pepper-material-at-least-32-bytes"
SCAN_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
JOB_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("POST", "/api/v1/cloud-discovery/grants", {
            "grant_id": "grant-negative", "authorization_reference": "AUTH-NEG-001",
            "provider": "aws", "credential_reference": "vault://tenant/aws",
            "approved_by": "security-admin", "expires_at": "2099-01-01T00:00:00Z",
            "account_id": "123456789012", "regions": ["us-east-1"],
        }),
        ("DELETE", "/api/v1/cloud-discovery/grants/grant-negative", None),
        ("POST", "/api/v1/cloud-discovery", {
            "grant_id": "grant-negative", "provider": "aws",
            "account_id": "123456789012", "regions": ["us-east-1"],
        }),
        ("POST", f"/api/v1/cloud-discovery/jobs/{JOB_ID}/cancel", None),
        ("GET", "/api/v1/cloud-discovery/audit/events", None),
        ("GET", "/api/v1/cloud-discovery/audit/verify", None),
        ("GET", "/api/v1/cloud-discovery/audit/anchors", None),
        ("GET", "/api/v1/cloud-discovery/audit/anchors/verify", None),
    ],
)
def test_viewer_is_denied_every_privileged_cloud_operation(
    monkeypatch, tmp_path, method, path, payload
):
    digest = "hmac-sha256:v1:" + hmac.new(TEST_PEPPER.encode(), API_KEY.encode(), digestmod="sha256").hexdigest()
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv("ZENTRAX_TENANT_API_KEY_HASHES", json.dumps({digest: TENANT_ID}))
    monkeypatch.setenv("ZENTRAX_TENANT_ROLES", json.dumps({TENANT_ID: "viewer"}))
    monkeypatch.delenv("ZENTRAX_POSTGRES_DSN", raising=False)
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "cloud-negative-auth.db")

    with TestClient(main.app) as client:
        response = client.request(method, path, headers=HEADERS, json=payload)
        assert response.status_code == 403, response.text


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("POST", "/api/v1/cloud-discovery/grants", {
            "grant_id": "grant-anonymous", "authorization_reference": "AUTH-ANON-001",
            "provider": "aws", "credential_reference": "vault://tenant/aws",
            "approved_by": "security-admin", "expires_at": "2099-01-01T00:00:00Z",
            "account_id": "123456789012", "regions": ["us-east-1"],
        }),
        ("POST", "/api/v1/cloud-discovery", {
            "grant_id": "grant-anonymous", "provider": "aws",
            "account_id": "123456789012", "regions": ["us-east-1"],
        }),
        ("GET", "/api/v1/cloud-discovery/audit/events", None),
    ],
)
def test_anonymous_caller_is_denied_cloud_operations(
    monkeypatch, tmp_path, method, path, payload
):
    monkeypatch.delenv("ZENTRAX_TENANT_API_KEY_HASHES", raising=False)
    monkeypatch.delenv("ZENTRAX_POSTGRES_DSN", raising=False)
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "cloud-anonymous-auth.db")

    with TestClient(main.app) as client:
        response = client.request(method, path, json=payload)
        assert response.status_code == 401, response.text
