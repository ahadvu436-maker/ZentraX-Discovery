"""End-to-end persistence of live cloud scan service outputs in PostgreSQL."""
import os
import uuid

import pytest

DSN = os.getenv("ZENTRAX_POSTGRES_DSN")
ADMIN_DSN = os.getenv("POSTGRES_ADMIN_DSN")
pytestmark = pytest.mark.skipif(
    not DSN or not ADMIN_DSN,
    reason="PostgreSQL integration DSNs are not configured",
)


def test_cloud_scan_persists_and_retrieves_all_service_outputs(monkeypatch):
    import psycopg

    from backend.app.postgres_scan_repository import PostgresCloudScanRepository
    from backend.app.postgres_cloud_jobs import PostgresCloudJobRepository

    tenant_id = "11111111-1111-4111-8111-111111111111"
    repository = PostgresCloudScanRepository(dsn=DSN)
    jobs = PostgresCloudJobRepository(dsn=DSN)
    queued = jobs.enqueue(
        tenant_id=tenant_id,
        grant_id="ci-persisted-grant",
        authorization_reference="CI-CUSTOMER-AUTH",
        provider="aws",
        scope={"account_id": "123456789012", "regions": ["us-east-1"]},
    )
    scan_id = queued["scan_id"]
    try:
        claimed = jobs.claim_next(tenant_id=tenant_id, worker_id="ci-worker")
        assert claimed is not None and claimed["scan_id"] == scan_id

        result = {
            "assets": [
                {
                    "resource_id": "vpc-001",
                    "asset_type": "virtual_network",
                    "name": "production-vpc",
                    "region": "us-east-1",
                    "observed": {},
                    "evidence_source": "ci.fixture",
                },
                {
                    "resource_id": "subnet-001",
                    "asset_type": "network_subnet",
                    "name": "private-subnet",
                    "region": "us-east-1",
                    "observed": {"vpc_id": "vpc-001"},
                    "evidence_source": "ci.fixture",
                },
                {
                    "resource_id": "i-001",
                    "asset_type": "compute_instance",
                    "name": "public-instance",
                    "region": "us-east-1",
                    "observed": {
                        "vpc_id": "vpc-001",
                        "subnet_id": "subnet-001",
                        "publicly_accessible": True,
                    },
                    "evidence_source": "ci.fixture",
                },
                {
                    "resource_id": "arn:aws:rds:us-east-1:123456789012:db:unencrypted-db",
                    "asset_type": "database_instance",
                    "name": "unencrypted-db",
                    "region": "us-east-1",
                    "observed": {
                        "status": "available",
                        "storage_encrypted": False,
                        "publicly_accessible": False,
                    },
                    "evidence_source": "ci.fixture",
                },
                {
                    "resource_id": "backup-001",
                    "asset_type": "backup_configuration",
                    "name": "backup-vault",
                    "region": "us-east-1",
                    "observed": {"encrypted": False, "status": "failed"},
                    "evidence_source": "ci.fixture",
                },
            ],
            "collection_errors": [],
            "limitations": ["CI fixture only; not a customer cloud account."],
        }
        status = repository.complete_queued_scan(
            tenant_id=tenant_id,
            scan_id=scan_id,
            provider="aws",
            scope={"account_id": "123456789012", "regions": ["us-east-1"]},
            result=result, job_id=claimed["job_id"], worker_id="ci-worker",
        )
        assert status == "succeeded"

        report = repository.get_scan(tenant_id=tenant_id, scan_id=scan_id)
        assert report is not None
        assert report["summary"] == {
            "asset_count": 5, "dependency_count": 3, "finding_count": 6
        }
        assert report["status"] == "succeeded"
        assert {edge["relation"] for edge in report["dependencies"]} == {"network"}
        codes = {finding["code"] for finding in report["findings"]}
        assert "PUBLICLY_ACCESSIBLE_ASSET" in codes
        assert "BACKUP_ENCRYPTION_NOT_EVIDENCED" in codes
        assert "UNENCRYPTED_ASSET" in codes
        assert "BACKUP_RECOVERY_POINT_UNHEALTHY" in codes
        rds_asset_id = next(
            asset["id"] for asset in report["assets"]
            if asset["resource_id"].endswith(":unencrypted-db")
        )
        rds_encryption_finding = next(
            finding for finding in report["findings"]
            if finding["code"] == "UNENCRYPTED_ASSET"
            and finding["asset_id"] == rds_asset_id
        )
        assert rds_encryption_finding["evidence"] == {"storage_encrypted": False}

        assert report["dependency_analysis"]["edges"]
        assert any(edge["source"] == "i-001" and edge["target"] == "subnet-001"
                   for edge in report["dependency_analysis"]["edges"])
        assert report["backup_analysis"]["backup_asset_count"] == 1
        assert report["backup_analysis"]["restore_test_evidence"] == "not_provided"
        assert report["risk_analysis"]["finding_count"] >= 4
        assert report["collection_errors"] == []
        assert "CI fixture only; not a customer cloud account." in report["limitations"]

        history = repository.list_scans(tenant_id=tenant_id, limit=10)
        assert any(item["scan_id"] == scan_id and item["provider"] == "aws"
                   and item["job_status"] == "succeeded" for item in history)
    finally:
        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute("DELETE FROM scans WHERE id=%s", (scan_id,))
