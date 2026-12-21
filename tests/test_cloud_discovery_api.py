from backend.app.cloud_discovery_api import CloudAuthorizationGrantRequest, CloudDiscoveryRequest


def test_cloud_discovery_request_accepts_only_explicit_provider_scope():
    request = CloudDiscoveryRequest(
        grant_id="customer-approved-grant",
        provider="aws",
        account_id="123456789012",
        regions=["us-east-1"],
    )
    assert request.provider == "aws"
    assert request.regions == ["us-east-1"]


def test_cloud_discovery_request_rejects_duplicate_or_padded_scope():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        CloudDiscoveryRequest(
            grant_id="customer-approved-grant",
            provider="aws",
            account_id="123456789012",
            regions=["us-east-1", "us-east-1"],
        )
    with pytest.raises(ValidationError):
        CloudDiscoveryRequest(
            grant_id="customer-approved-grant",
            provider="aws",
            account_id="123456789012",
            regions=[" us-east-1"],
        )


def test_main_api_registers_async_cloud_discovery_job_routes():
    from backend.app.main import app

    paths = app.openapi()["paths"]
    assert paths["/api/v1/cloud-discovery"]["post"]["responses"]["202"]
    assert "get" in paths["/api/v1/cloud-discovery/jobs/{job_id}"]
    assert "get" in paths["/api/v1/cloud-discovery/audit/events"]
    assert "get" in paths["/api/v1/cloud-discovery/audit/verify"]
    assert "get" in paths["/api/v1/cloud-discovery/audit/anchors"]
    assert "get" in paths["/api/v1/cloud-discovery/audit/anchors/verify"]


def test_main_api_registers_persisted_cloud_analysis_and_report_routes():
    from backend.app.main import app

    paths = app.openapi()["paths"]
    assert "get" in paths["/api/v1/cloud-discovery/scans"]
    assert "get" in paths["/api/v1/cloud-discovery/scans/{scan_id}"]
    assert "get" in paths["/api/v1/cloud-discovery/scans/{scan_id}/analysis/dependencies"]
    assert "get" in paths["/api/v1/cloud-discovery/scans/{scan_id}/analysis/backup"]
    assert "get" in paths["/api/v1/cloud-discovery/scans/{scan_id}/analysis/risks"]
    assert "get" in paths["/api/v1/cloud-discovery/scans/{scan_id}/report"]
    assert "get" in paths["/api/v1/cloud-discovery/scans/{scan_id}/report.csv"]
    assert "get" in paths["/api/v1/cloud-discovery/scans/{scan_id}/report.pdf"]


def test_cloud_report_csv_cells_neutralize_spreadsheet_formulas():
    from backend.app.cloud_discovery_api import _csv_safe_cell

    assert _csv_safe_cell("=HYPERLINK(\"https://attacker.example\")").startswith("'=")
    assert _csv_safe_cell("  +SUM(A1:A2)").startswith("'")
    assert _csv_safe_cell("@cmd") == "'@cmd"
    assert _csv_safe_cell("ordinary-resource-id") == "ordinary-resource-id"


def test_cloud_grant_request_requires_timezone_aware_expiry_and_explicit_scope():
    from datetime import datetime, timedelta, timezone
    import pytest
    from pydantic import ValidationError

    grant = CloudAuthorizationGrantRequest(
        grant_id="grant-aws-001",
        authorization_reference="CUSTOMER-APPROVAL-001",
        provider="aws",
        credential_reference="vault://tenant/aws-readonly",
        approved_by="customer-admin",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        account_id="123456789012",
        regions=["us-east-1"],
    )
    assert grant.provider == "aws"
    assert grant.regions == ["us-east-1"]

    with pytest.raises(ValidationError):
        CloudAuthorizationGrantRequest(
            grant_id="grant-aws-002",
            authorization_reference="CUSTOMER-APPROVAL-002",
            provider="aws",
            credential_reference="vault://tenant/aws-readonly",
            approved_by="customer-admin",
            expires_at=datetime.now() + timedelta(hours=1),
            account_id="123456789012",
            regions=["us-east-1"],
        )


def test_main_api_registers_cloud_authorization_grant_lifecycle_routes():
    from backend.app.main import app

    paths = app.openapi()["paths"]
    assert paths["/api/v1/cloud-discovery/grants"]["post"]["responses"]["201"]
    assert "get" in paths["/api/v1/cloud-discovery/grants"]
    assert "delete" in paths["/api/v1/cloud-discovery/grants/{grant_id}"]


def test_cloud_scan_creation_uses_scan_create_permission_not_security_configuration():
    import pytest
    from fastapi import HTTPException
    from backend.app.cloud_discovery_api import _CURRENT_ROLE, _require_permission
    from backend.app.security.rbac import Permission

    token = _CURRENT_ROLE.set("analyst")
    try:
        _require_permission("11111111-1111-4111-8111-111111111111", Permission.SCAN_CREATE)
        with pytest.raises(HTTPException) as error:
            _require_permission(
                "11111111-1111-4111-8111-111111111111",
                Permission.SECURITY_CONFIGURE,
            )
        assert error.value.status_code == 403
    finally:
        _CURRENT_ROLE.reset(token)


def test_persisted_csv_and_pdf_exports_include_all_service_evidence(monkeypatch):
    from starlette.requests import Request
    from backend.app import cloud_discovery_api as api

    report = {
        "scan": {"status": "succeeded"},
        "summary": {"asset_count": 1, "dependency_count": 1, "finding_count": 1},
        "assets": [{
            "id": "asset-1", "resource_id": "i-1", "name": "web",
            "asset_type": "compute_instance", "provider": "aws",
            "region": "us-east-1", "evidence": {"state": "running"},
        }],
        "dependencies": [{
            "source_asset_id": "asset-1", "target_asset_id": "vpc-1",
            "relation": "network", "evidence": {"source": "vpc_id"},
        }],
        "findings": [{
            "id": "finding-1", "code": "PUBLIC_INGRESS_CIDR",
            "severity": "high", "message": "Public ingress rule",
            "evidence": {"cidr": "0.0.0.0/0"},
        }],
        "dependency_analysis": {"edges": [{"source": "i-1", "target": "vpc-1"}],
                                "unresolved_references": []},
        "backup_analysis": {"backup_asset_count": 1,
                            "restore_test_evidence": "not_provided",
                            "rpo_rto_assessment": "not_assessed"},
        "risk_analysis": {"finding_count": 1, "severity_counts": {"high": 1}},
        "collection_errors": [],
        "limitations": ["Fixture report only."],
    }
    monkeypatch.setattr(api, "_tenant_from_key", lambda *_args: "11111111-1111-4111-8111-111111111111")
    monkeypatch.setattr(api, "_require_permission", lambda *_args: None)
    monkeypatch.setattr(api, "_load_completed_cloud_report", lambda *_args: report)
    monkeypatch.setattr(api, "_append_cloud_audit_event", lambda *_args, **_kwargs: None)
    request = Request({
        "type": "http", "headers": [], "method": "GET",
        "path": "/api/v1/cloud-discovery/scans/scan-1/report.csv",
        "query_string": b"", "server": ("test", 443), "scheme": "https",
    })

    csv_response = api.export_persisted_cloud_report_csv("scan-1", request, None)
    csv_text = csv_response.body.decode("utf-8")
    assert "dependency" in csv_text
    assert "backup_analysis" in csv_text
    assert "risk_analysis" in csv_text

    pdf_response = api.export_persisted_cloud_report_pdf("scan-1", request, None)
    assert pdf_response.media_type == "application/pdf"
    assert pdf_response.body.startswith(b"%PDF")
