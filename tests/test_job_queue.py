from datetime import datetime, timedelta, timezone
import pytest
from backend.app.jobs.queue import JobQueueError, cancel, claim, create_schedule, enqueue, enqueue_due, finish, heartbeat, initialize

def setup_db(tmp_path):
    path=tmp_path/"jobs.sqlite3"
    initialize(path)
    return path

def test_enqueue_claim_finish_and_tenant_guard(tmp_path):
    path=setup_db(tmp_path)
    job_id=enqueue(path,tenant_id="tenant-a",job_type="cloud_scan",payload={"provider":"aws"})
    job=claim(path,worker_id="worker-1")
    assert job["id"]==job_id and job["tenant_id"]=="tenant-a"
    assert job["payload"]=={"provider":"aws"}
    with pytest.raises(JobQueueError):
        finish(path,tenant_id="tenant-b",job_id=job_id,worker_id="worker-1",success=True)
    finish(path,tenant_id="tenant-a",job_id=job_id,worker_id="worker-1",success=True)
    assert claim(path,worker_id="worker-2") is None

def test_attempt_limit_stops_retry(tmp_path):
    path=setup_db(tmp_path)
    job_id=enqueue(path,tenant_id="tenant-a",job_type="scan",payload={},max_attempts=1)
    claim(path,worker_id="worker-1")
    finish(path,tenant_id="tenant-a",job_id=job_id,worker_id="worker-1",success=False,error="timeout")
    assert claim(path,worker_id="worker-2") is None

def test_expired_lease_reclaimed_with_bounded_attempts(tmp_path):
    path=setup_db(tmp_path)
    start=datetime(2026,1,1,tzinfo=timezone.utc)
    job_id=enqueue(path,tenant_id="tenant-a",job_type="scan",payload={},max_attempts=2,run_at=start)
    assert claim(path,worker_id="w1",now=start,lease_seconds=10)["id"]==job_id
    reclaimed=claim(path,worker_id="w2",now=start+timedelta(seconds=11),lease_seconds=10)
    assert reclaimed["id"]==job_id and reclaimed["attempts"]==2

def test_heartbeat_requires_matching_worker(tmp_path):
    path=setup_db(tmp_path)
    job_id=enqueue(path,tenant_id="tenant-a",job_type="scan",payload={})
    claim(path,worker_id="worker-a")
    with pytest.raises(JobQueueError):
        heartbeat(path,tenant_id="tenant-a",job_id=job_id,worker_id="worker-b")

def test_cancel_only_queued_jobs(tmp_path):
    path=setup_db(tmp_path)
    job_id=enqueue(path,tenant_id="tenant-a",job_type="scan",payload={})
    cancel(path,tenant_id="tenant-a",job_id=job_id)
    with pytest.raises(JobQueueError):
        cancel(path,tenant_id="tenant-a",job_id=job_id)

def test_recurring_schedule_materializes_due_jobs(tmp_path):
    path=setup_db(tmp_path)
    start=datetime(2026,1,1,tzinfo=timezone.utc)
    create_schedule(path,tenant_id="tenant-a",job_type="scheduled_scan",payload={"scope":["acct"]},
                    interval_seconds=3600,first_run_at=start)
    assert enqueue_due(path,now=start+timedelta(seconds=1))==1
    job=claim(path,worker_id="scheduler",now=start+timedelta(seconds=2))
    assert job["tenant_id"]=="tenant-a" and job["job_type"]=="scheduled_scan"
    assert enqueue_due(path,now=start+timedelta(seconds=3))==0
