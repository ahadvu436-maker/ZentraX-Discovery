from contextlib import contextmanager

from backend.app.persistence import postgres_store


class FakeConnection:
    def __init__(self):
        self.calls = []

    def execute(self, query, params=None):
        self.calls.append((query, params))
        return self


def test_cloud_scan_store_uses_scan_scoped_asset_ids_and_persists_evidence(monkeypatch):
    tenant_id = "11111111-1111-4111-8111-111111111111"
    connection = FakeConnection()

    @contextmanager
    def fake_tenant_connection(received_tenant):
        assert received_tenant == tenant_id
        yield connection

    monkeypatch.setattr(postgres_store, "tenant_connection", fake_tenant_connection)
    result = {
        "status": "completed",
        "assets": [
            {
                "resource_id": "i-1234567890abcdef0",
                "asset_type": "compute_instance",
                "name": "web-01",
                "region": "us-east-1",
                "metadata": {"state": "running"},
                "evidence": {"source": "ec2.describe_instances"},
            }
        ],
        "dependencies": {"edges": []},
        "risk_analysis": {
            "findings": [
                {
                    "asset_id": "i-1234567890abcdef0",
                    "severity": "high",
                    "code": "PUBLICLY_ACCESSIBLE_ASSET",
                    "message": "Public access evidence",
                    "evidence": {"publicly_accessible": True},
                }
            ],
            "limitations": ["Evidence only"],
        },
        "collection_errors": [],
    }

    common = {
        "tenant_id": tenant_id,
        "authorization_reference": "AUTH-001",
        "provider": "aws",
        "scope": ["123456789012", "us-east-1"],
        "result": result,
        "created_at": "2026-12-19T00:00:00+00:00",
    }
    postgres_store.create_cloud_scan(scan_id="22222222-2222-4222-8222-222222222222", **common)
    postgres_store.create_cloud_scan(scan_id="33333333-3333-4333-8333-333333333333", **common)

    asset_inserts = [
        params for query, params in connection.calls
        if "INSERT INTO assets" in query
    ]
    finding_inserts = [
        params for query, params in connection.calls
        if "INSERT INTO findings" in query
    ]
    assert len(asset_inserts) == 2
    assert asset_inserts[0][0] != asset_inserts[1][0]
    assert asset_inserts[0][4] == asset_inserts[1][4] == "i-1234567890abcdef0"
    assert len(finding_inserts) == 2
    assert finding_inserts[0][2] == asset_inserts[0][0]
    assert finding_inserts[1][2] == asset_inserts[1][0]
