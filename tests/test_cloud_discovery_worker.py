import pytest

from backend.app.cloud_discovery_worker import configured_tenant_ids


TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"


def test_worker_accepts_explicit_multi_tenant_allowlist(monkeypatch):
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_IDS", f"{TENANT_A}, {TENANT_B}")
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_ID", raising=False)
    assert configured_tenant_ids() == (TENANT_A, TENANT_B)


def test_worker_supports_legacy_single_tenant_configuration(monkeypatch):
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_IDS", raising=False)
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_ID", TENANT_A)
    assert configured_tenant_ids() == (TENANT_A,)


def test_worker_rejects_duplicate_tenant_ids(monkeypatch):
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_IDS", f"{TENANT_A},{TENANT_A}")
    with pytest.raises(ValueError, match="duplicates"):
        configured_tenant_ids()


def test_worker_rejects_invalid_or_missing_tenant_ids(monkeypatch):
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_IDS", "not-a-uuid")
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_ID", raising=False)
    with pytest.raises(ValueError):
        configured_tenant_ids()
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_IDS", raising=False)
    with pytest.raises(ValueError, match="Set ZENTRAX_WORKER"):
        configured_tenant_ids()


def test_worker_recovers_job_when_scan_was_persisted_before_job_completion(monkeypatch):
    from backend.app import cloud_discovery_worker as worker

    class FakeJobs:
        def __init__(self):
            self.completed = []
        def claim_next(self, *, tenant_id, worker_id):
            return {
                "job_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "scan_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                "grant_id": "grant-1", "provider": "aws",
                "scope": {"account_id": "123456789012", "regions": ["us-east-1"]},
                "attempts": 2, "max_attempts": 5,
            }
        def complete(self, **kwargs):
            self.completed.append(kwargs)
        def fail(self, **_kwargs):
            raise AssertionError("a persisted scan must not be re-run or failed")

    jobs = FakeJobs()

    class FakeScanRepository:
        def get_scan(self, *, tenant_id, scan_id):
            return {"status": "succeeded"}

    monkeypatch.setattr(worker, "PostgresCloudJobRepository", lambda: jobs)
    monkeypatch.setattr(worker, "PostgresCloudScanRepository", FakeScanRepository)
    monkeypatch.setattr(
        worker, "run_persisted_authorized_cloud_discovery",
        lambda **_kwargs: (_ for _ in ()).throw(
            AssertionError("provider discovery must not run a second time")
        ),
    )

    assert worker.run_once(
        tenant_id="11111111-1111-4111-8111-111111111111",
        worker_id="ci-worker",
    )
    assert jobs.completed == [{
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "job_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "scan_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "status": "succeeded",
        "worker_id": "ci-worker",
    }]
