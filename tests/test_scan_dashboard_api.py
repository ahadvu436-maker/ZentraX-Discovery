from fastapi import HTTPException

from backend.app import main


def test_dashboard_returns_tenant_scoped_scan_aggregates(monkeypatch):
    monkeypatch.setattr(main, "get_scan", lambda scan_id, tenant_id: {
        "scan_id": scan_id, "status": "succeeded", "scope": ["scope-a"]
    })
    monkeypatch.setattr(main, "get_assets", lambda scan_id, tenant_id: [
        {"id": "a", "type": "compute", "provider": "aws"},
        {"id": "b", "type": "compute", "provider": "aws"},
        {"id": "c", "type": "database", "provider": "aws"},
    ])
    monkeypatch.setattr(main, "get_dependencies", lambda *_: [
        {"source_asset_id": "a", "target_asset_id": "b"}
    ])
    monkeypatch.setattr(main, "get_findings", lambda *_: [
        {"severity": "high", "title": "Public exposure"},
        {"severity": "medium", "title": "Backup evidence gap"},
        {"severity": "high", "title": "Weak policy"},
    ])

    dashboard = main.get_scan_dashboard("scan-1", "tenant-1")

    assert dashboard["summary"]["asset_count"] == 3
    assert dashboard["summary"]["dependency_count"] == 1
    assert dashboard["summary"]["finding_count"] == 3
    assert dashboard["summary"]["severity_counts"]["high"] == 2
    assert dashboard["summary"]["severity_counts"]["medium"] == 1
    assert dashboard["summary"]["asset_type_counts"] == {"compute": 2, "database": 1}
    assert dashboard["summary"]["provider_counts"] == {"aws": 3}


def test_dashboard_hides_scan_not_owned_or_missing(monkeypatch):
    monkeypatch.setattr(main, "get_scan", lambda *_: None)

    try:
        main.get_scan_dashboard("missing-scan", "tenant-2")
    except HTTPException as exc:
        assert exc.status_code == 404
    else:
        raise AssertionError("Missing or cross-tenant scan must return 404")
