"""End-to-end historical assistant comparison against PostgreSQL scan history."""
import os

import pytest

DSN = os.getenv("ZENTRAX_POSTGRES_DSN")
ADMIN_DSN = os.getenv("POSTGRES_ADMIN_DSN")
pytestmark = pytest.mark.skipif(
    not DSN or not ADMIN_DSN,
    reason="PostgreSQL integration DSNs are not configured",
)


def test_postgres_history_uses_only_same_authorization_and_exact_scope():
    import psycopg

    from backend.app.postgres_cloud_jobs import PostgresCloudJobRepository
    from backend.app.postgres_scan_repository import PostgresCloudScanRepository
    from asi_core.integrations.discovery import analyze_persisted_scan

    tenant_id = "11111111-1111-4111-8111-111111111111"
    jobs = PostgresCloudJobRepository(dsn=DSN)
    scans = PostgresCloudScanRepository(dsn=DSN)
    scope = {"account_id": "123456789012", "regions": ["ap-southeast-2"]}
    created_scan_ids = []

    def enqueue_and_complete(assets):
        queued = jobs.enqueue(
            tenant_id=tenant_id,
            grant_id="ci-history-grant",
            authorization_reference="CI-HISTORY-AUTH",
            provider="aws",
            scope=scope,
        )
        created_scan_ids.append(queued["scan_id"])
        claimed = jobs.claim_next(tenant_id=tenant_id, worker_id="ci-history-worker")
        assert claimed is not None and claimed["scan_id"] == queued["scan_id"]
        status = scans.complete_queued_scan(
            tenant_id=tenant_id,
            scan_id=queued["scan_id"],
            provider="aws",
            scope=scope,
            result={"assets": assets, "collection_errors": [], "limitations": ["CI fixture only"]},
            job_id=claimed["job_id"],
            worker_id="ci-history-worker",
        )
        assert status == "succeeded"
        return queued["scan_id"]

    try:
        previous_id = enqueue_and_complete([
            {"resource_id": "i-history-1", "asset_type": "compute_instance", "name": "old", "region": "ap-southeast-2", "observed": {}},
        ])
        current_id = enqueue_and_complete([
            {"resource_id": "i-history-1", "asset_type": "compute_instance", "name": "old", "region": "ap-southeast-2", "observed": {}},
            {"resource_id": "i-history-2", "asset_type": "compute_instance", "name": "new-public", "region": "ap-southeast-2", "observed": {"publicly_accessible": True}},
        ])

        assert scans.get_previous_scan_id(tenant_id=tenant_id, scan_id=current_id) == previous_id
        previous = scans.get_scan(tenant_id=tenant_id, scan_id=previous_id)
        current = scans.get_scan(tenant_id=tenant_id, scan_id=current_id)
        analysis = analyze_persisted_scan(current, tenant_id=tenant_id, previous_scan=previous)
        assert analysis["historical_comparison"]["baseline_scan_id"] == previous_id
        assert any(event["event_type"] == "asset_added" for event in analysis["historical_comparison"]["events"])
        assert any(event["event_type"] == "finding_new" for event in analysis["historical_comparison"]["events"])
    finally:
        with psycopg.connect(ADMIN_DSN) as admin:
            for scan_id in created_scan_ids:
                admin.execute("DELETE FROM scans WHERE tenant_id=%s AND id=%s", (tenant_id, scan_id))
