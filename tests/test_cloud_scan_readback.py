import json

from backend.app import main
from backend.app.persistence import postgres_store


def test_cloud_dependency_analysis_translates_database_ids_to_external_ids(monkeypatch):
    tenant_id = "tenant-1"
    scan_id = "scan-1"
    assets = [
        {"id": "db-asset-a", "name": "web", "type": "compute",
         "provider": "aws", "metadata": {"external_id": "i-web"}},
        {"id": "db-asset-b", "name": "db", "type": "database",
         "provider": "aws", "metadata": {"external_id": "db-main"}},
    ]
    edges = [{
        "source_asset_id": "db-asset-a",
        "target_asset_id": "db-asset-b",
        "relationship": "depends_on",
    }]
    monkeypatch.setattr(main, "require_scan_access", lambda *_: None)
    monkeypatch.setattr(main, "use_postgres", lambda: True)
    monkeypatch.setattr(postgres_store, "get_assets", lambda *_: assets)
    monkeypatch.setattr(postgres_store, "get_dependencies", lambda *_: edges)

    normalized_assets, normalized_edges = main._scan_analysis_assets(scan_id, tenant_id)

    assert [asset["id"] for asset in normalized_assets] == ["i-web", "db-main"]
    assert normalized_edges == [{
        "source_asset_id": "i-web",
        "target_asset_id": "db-main",
        "relationship": "depends_on",
    }]


def test_cloud_finding_persistence_keeps_description_and_recommendation(monkeypatch):
    from contextlib import contextmanager

    tenant_id = "11111111-1111-4111-8111-111111111111"

    class FakeConnection:
        def __init__(self):
            self.calls = []

        def execute(self, query, params=None):
            self.calls.append((query, params))
            return self

    connection = FakeConnection()

    @contextmanager
    def fake_tenant_connection(received_tenant):
        assert received_tenant == tenant_id
        yield connection

    monkeypatch.setattr(postgres_store, "tenant_connection", fake_tenant_connection)
    result = {
        "status": "completed",
        "assets": [{
            "resource_id": "i-123",
            "asset_type": "compute_instance",
            "name": "web-01",
            "metadata": {},
            "evidence": {},
        }],
        "dependencies": {"edges": []},
        "risk_analysis": {
            "findings": [{
                "asset_id": "i-123",
                "severity": "high",
                "code": "PUBLIC_ACCESS",
                "message": "Public access observed",
                "description": "The resource has an internet-facing rule.",
                "evidence": {"port": 443},
                "recommendation": "Review the approved network policy.",
            }],
            "limitations": ["Inventory evidence only"],
        },
        "collection_errors": [],
    }

    postgres_store.create_cloud_scan(
        tenant_id=tenant_id,
        scan_id="22222222-2222-4222-8222-222222222222",
        authorization_reference="AUTH-001",
        provider="aws",
        scope=["123456789012", "us-east-1"],
        result=result,
        created_at="2026-12-19T00:00:00+00:00",
    )

    finding_insert = next(
        params for query, params in connection.calls
        if "INSERT INTO findings" in query
    )
    evidence = json.loads(finding_insert[-1])
    assert evidence["description"] == "The resource has an internet-facing rule."
    assert evidence["recommendation"] == "Review the approved network policy."
    assert evidence["evidence"] == {"port": 443}
