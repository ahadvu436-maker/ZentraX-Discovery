from datetime import datetime, timedelta, timezone
import hashlib
import io
import json

import pytest

from backend.app.audit_anchor import (
    AuditAnchorError,
    S3ObjectLockAnchorStore,
    anchor_latest_audit_head,
    verify_latest_external_anchor,
)


TENANT = "11111111-1111-4111-8111-111111111111"
EVENT_HASH = "a" * 64


class FakeAuditRepository:
    def __init__(self, valid=True):
        self.valid = valid

    def verify(self, *, tenant_id):
        return {"valid": self.valid, "last_event_hash": EVENT_HASH}


class FakeAnchorRepository:
    def __init__(self):
        self.head = {
            "event_id": 7, "event_hash": EVENT_HASH, "previous_hash": "b" * 64,
            "created_at": "2026-12-19T12:00:00+00:00",
        }
        self.anchors = []
        self.saved = None

    def latest_chain_head(self, *, tenant_id):
        return self.head

    def list_anchors(self, *, tenant_id, limit=50):
        return self.anchors[:limit]

    def save_anchor(self, *, tenant_id, head, stored):
        self.saved = {"anchor_id": "anchor-1", "through_event_id": head["event_id"],
                      "event_hash": head["event_hash"], **stored}
        self.anchors = [self.saved]
        return self.saved

    def event_hash_at(self, *, tenant_id, event_id):
        return self.head["event_hash"] if event_id == self.head["event_id"] else None


class FakeObjectStore:
    def __init__(self):
        self.uploads = 0
        self.payload = None

    def put_anchor(self, **kwargs):
        self.uploads += 1
        self.payload = {
            "tenant_id": kwargs["tenant_id"],
            "through_event_id": kwargs["event_id"],
            "event_hash": kwargs["event_hash"],
        }
        return {"bucket": "immutable-audit", "key": "tenant/7/hash.json",
                "version_id": "version-1", "etag": '"etag"',
                "retention_until": datetime.now(timezone.utc) + timedelta(days=365)}

    def read_anchor(self, **kwargs):
        return self.payload


class FakeS3Client:
    def __init__(self):
        self.put_args = None

    def get_bucket_versioning(self, **kwargs):
        return {"Status": "Enabled"}

    def get_object_lock_configuration(self, **kwargs):
        return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}

    def put_object(self, **kwargs):
        self.put_args = kwargs
        return {"VersionId": "version-123", "ETag": '"etag"'}


def test_anchor_latest_requires_valid_chain_before_external_write():
    repo = FakeAnchorRepository()
    store = FakeObjectStore()
    with pytest.raises(AuditAnchorError, match="verification failed"):
        anchor_latest_audit_head(
            tenant_id=TENANT, audit_repository=FakeAuditRepository(valid=False),
            anchor_repository=repo, object_store=store,
        )
    assert store.uploads == 0


def test_anchor_latest_uploads_verified_chain_head_and_is_idempotent():
    repo = FakeAnchorRepository()
    store = FakeObjectStore()
    result = anchor_latest_audit_head(
        tenant_id=TENANT, audit_repository=FakeAuditRepository(),
        anchor_repository=repo, object_store=store,
    )
    assert result["status"] == "anchored"
    assert result["through_event_id"] == 7
    assert store.uploads == 1

    again = anchor_latest_audit_head(
        tenant_id=TENANT, audit_repository=FakeAuditRepository(),
        anchor_repository=repo, object_store=store,
    )
    assert again["status"] == "already_anchored"
    assert store.uploads == 1


def test_external_anchor_verification_detects_hash_mismatch():
    repo = FakeAnchorRepository()
    repo.anchors = [{
        "anchor_id": "anchor-1", "through_event_id": 7, "event_hash": EVENT_HASH,
        "bucket": "immutable-audit", "key": "tenant/7/hash.json", "version_id": "v1",
    }]
    store = FakeObjectStore()
    store.payload = {"tenant_id": TENANT, "through_event_id": 7, "event_hash": "c" * 64}
    result = verify_latest_external_anchor(
        tenant_id=TENANT, anchor_repository=repo, object_store=store,
        audit_repository=FakeAuditRepository(),
    )
    assert result["valid"] is False
    assert result["reason"] == "external_anchor_mismatch"


def test_s3_anchor_requires_versioning_object_lock_and_kms():
    client = FakeS3Client()
    store = S3ObjectLockAnchorStore(
        bucket="immutable-audit", region="us-east-1", kms_key_id="alias/audit-key",
        retention_days=365, client=client,
    )
    result = store.put_anchor(
        tenant_id=TENANT, event_id=7, event_hash=EVENT_HASH,
        previous_hash="b" * 64, event_created_at="2026-12-19T12:00:00+00:00",
    )
    assert result["version_id"] == "version-123"
    assert client.put_args["ObjectLockMode"] == "COMPLIANCE"
    assert client.put_args["ServerSideEncryption"] == "aws:kms"
    assert client.put_args["SSEKMSKeyId"] == "alias/audit-key"
    assert client.put_args["IfNoneMatch"] == "*"
    payload = json.loads(client.put_args["Body"])
    assert payload["event_hash"] == EVENT_HASH
    assert payload["tenant_id"] == TENANT


def test_s3_anchor_fails_closed_when_bucket_lock_is_not_enabled():
    class Unlocked(FakeS3Client):
        def get_object_lock_configuration(self, **kwargs):
            return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Disabled"}}

    store = S3ObjectLockAnchorStore(
        bucket="mutable-bucket", region="us-east-1", kms_key_id="alias/audit-key",
        client=Unlocked(),
    )
    with pytest.raises(AuditAnchorError, match="Object Lock enabled"):
        store.put_anchor(
            tenant_id=TENANT, event_id=7, event_hash=EVENT_HASH,
            previous_hash=None, event_created_at="2026-12-19T12:00:00+00:00",
        )


def test_external_anchor_verification_fails_if_current_chain_is_invalid():
    repo = FakeAnchorRepository()
    repo.anchors = [{
        "anchor_id": "anchor-1", "through_event_id": 7, "event_hash": EVENT_HASH,
        "bucket": "immutable-audit", "key": "tenant/7/hash.json", "version_id": "v1",
    }]
    store = FakeObjectStore()
    result = verify_latest_external_anchor(
        tenant_id=TENANT, anchor_repository=repo, object_store=store,
        audit_repository=FakeAuditRepository(valid=False),
    )
    assert result == {"valid": False, "reason": "audit_chain_invalid"}


def test_s3_anchor_never_shortens_bucket_default_retention():
    class LongerDefault(FakeS3Client):
        def get_object_lock_configuration(self, **kwargs):
            return {"ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 400}},
            }}

    client = LongerDefault()
    store = S3ObjectLockAnchorStore(
        bucket="immutable-audit", region="us-east-1", kms_key_id="alias/audit-key",
        retention_days=365, client=client,
    )
    store.put_anchor(
        tenant_id=TENANT, event_id=7, event_hash=EVENT_HASH,
        previous_hash=None, event_created_at="2026-12-19T12:00:00+00:00",
    )
    assert client.put_args["ObjectLockRetainUntilDate"] >= (
        datetime.now(timezone.utc) + timedelta(days=399)
    )
