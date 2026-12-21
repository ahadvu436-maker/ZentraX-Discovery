from backend.app.cloud_discovery_api import CloudDiscoveryRequest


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
