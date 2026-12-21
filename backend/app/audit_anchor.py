"""S3 Object Lock anchoring for verified PostgreSQL audit-chain heads.

The S3 bucket must be created with Object Lock enabled, versioning enabled,
and a customer-approved retention policy. This module never creates or changes
bucket policy/retention configuration.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from uuid import UUID


class AuditAnchorError(RuntimeError):
    """Raised when immutable external anchoring or verification fails."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class S3ObjectLockAnchorStore:
    def __init__(self, *, bucket: str | None = None, region: str | None = None,
                 kms_key_id: str | None = None, retention_days: int | None = None,
                 client: Any | None = None) -> None:
        self.bucket = bucket or os.getenv("ZENTRAX_AUDIT_ANCHOR_BUCKET")
        self.region = region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
        self.kms_key_id = kms_key_id or os.getenv("ZENTRAX_AUDIT_ANCHOR_KMS_KEY_ID")
        try:
            raw_days = retention_days if retention_days is not None else int(
                os.getenv("ZENTRAX_AUDIT_ANCHOR_RETENTION_DAYS", "365")
            )
        except (TypeError, ValueError) as exc:
            raise AuditAnchorError("Audit anchor retention days must be an integer.") from exc
        if not self.bucket or not self.region or not self.kms_key_id:
            raise AuditAnchorError(
                "Audit anchor bucket, AWS region, and KMS key ID must be configured."
            )
        if not 1 <= raw_days <= 36500:
            raise AuditAnchorError("Audit anchor retention must be between 1 and 36500 days.")
        self.retention_days = raw_days
        if client is not None:
            self.client = client
        else:
            try:
                import boto3
            except ImportError as exc:
                raise AuditAnchorError("boto3 is required for S3 audit anchoring.") from exc
            self.client = boto3.client("s3", region_name=self.region)

    def _assert_object_lock_ready(self) -> int:
        try:
            versioning = self.client.get_bucket_versioning(Bucket=self.bucket)
            lock = self.client.get_object_lock_configuration(Bucket=self.bucket)
        except Exception as exc:
            raise AuditAnchorError("Could not verify S3 Object Lock bucket configuration.") from exc
        if versioning.get("Status") != "Enabled":
            raise AuditAnchorError("Audit anchor bucket versioning must be enabled.")
        configuration = lock.get("ObjectLockConfiguration", {})
        if configuration.get("ObjectLockEnabled") != "Enabled":
            raise AuditAnchorError("Audit anchor bucket must have Object Lock enabled.")
        default = configuration.get("Rule", {}).get("DefaultRetention", {})
        if default.get("Days") is not None:
            return int(default["Days"])
        if default.get("Years") is not None:
            return int(default["Years"]) * 366
        return 0

    def put_anchor(self, *, tenant_id: str, event_id: int, event_hash: str,
                   previous_hash: str | None, event_created_at: str) -> dict[str, Any]:
        tenant_id = str(UUID(tenant_id))
        if event_id <= 0 or len(event_hash) != 64:
            raise AuditAnchorError("Audit anchor head is invalid.")
        default_retention_days = self._assert_object_lock_ready()
        now = datetime.now(timezone.utc)
        retention_until = now + timedelta(days=max(self.retention_days, default_retention_days))
        payload = {
            "schema": "zentrax.audit-anchor.v1",
            "tenant_id": tenant_id,
            "through_event_id": event_id,
            "event_hash": event_hash,
            "previous_hash": previous_hash,
            "event_created_at": event_created_at,
            "anchored_at": now.isoformat(),
            "retention_until": retention_until.isoformat(),
        }
        body = _canonical(payload)
        digest = hashlib.sha256(body).hexdigest()
        key = f"zentrax-audit/v1/{tenant_id}/{event_id}/{event_hash}.json"
        try:
            response = self.client.put_object(
                Bucket=self.bucket, Key=key, Body=body, ContentType="application/json",
                Metadata={"anchor-sha256": digest, "event-hash": event_hash},
                ServerSideEncryption="aws:kms", SSEKMSKeyId=self.kms_key_id,
                ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=retention_until,
                IfNoneMatch="*",
            )
            version_id = response.get("VersionId")
            if not version_id:
                raise AuditAnchorError("S3 did not return an immutable object version ID.")
            return {
                "bucket": self.bucket, "key": key, "version_id": version_id,
                "etag": response.get("ETag"), "payload_sha256": digest,
                "retention_until": retention_until,
            }
        except AuditAnchorError:
            raise
        except Exception as exc:
            # A previous worker may have completed the same deterministic object write.
            try:
                head = self.client.head_object(Bucket=self.bucket, Key=key)
                metadata = head.get("Metadata", {})
                version_id = head.get("VersionId")
                if not version_id or metadata.get("event-hash") != event_hash:
                    raise AuditAnchorError("An existing S3 anchor object does not match this chain head.")
                existing = self.client.get_object(
                    Bucket=self.bucket, Key=key, VersionId=version_id
                )
                existing_body = existing["Body"].read()
                existing_payload = json.loads(existing_body)
                if hashlib.sha256(existing_body).hexdigest() != metadata.get("anchor-sha256"):
                    raise AuditAnchorError("Existing S3 anchor object digest does not match its metadata.")
                if (existing_payload.get("tenant_id") != tenant_id
                        or existing_payload.get("through_event_id") != event_id
                        or existing_payload.get("event_hash") != event_hash):
                    raise AuditAnchorError("An existing S3 anchor object has different content.")
                actual_retention = head.get("ObjectLockRetainUntilDate")
                if actual_retention is None:
                    raise AuditAnchorError("Existing S3 anchor has no Object Lock retention.")
                return {
                    "bucket": self.bucket, "key": key, "version_id": version_id,
                    "etag": head.get("ETag"), "payload_sha256": metadata.get("anchor-sha256"),
                    "retention_until": actual_retention,
                }
            except AuditAnchorError:
                raise
            except Exception as head_exc:
                raise AuditAnchorError("Immutable S3 audit anchor write failed.") from head_exc

    def read_anchor(self, *, bucket: str, key: str, version_id: str) -> dict[str, Any]:
        try:
            response = self.client.get_object(Bucket=bucket, Key=key, VersionId=version_id)
            body = response["Body"].read()
            payload = json.loads(body)
            digest = hashlib.sha256(body).hexdigest()
            metadata = response.get("Metadata", {})
            if metadata.get("anchor-sha256") != digest:
                raise AuditAnchorError("S3 anchor object digest does not match its metadata.")
            if response.get("ObjectLockMode") != "COMPLIANCE":
                raise AuditAnchorError("S3 anchor is not protected by COMPLIANCE retention.")
            retain_until = response.get("ObjectLockRetainUntilDate")
            if retain_until is None or retain_until <= datetime.now(timezone.utc):
                raise AuditAnchorError("S3 anchor Object Lock retention is missing or expired.")
            return payload
        except AuditAnchorError:
            raise
        except Exception as exc:
            raise AuditAnchorError("Could not read the recorded immutable S3 anchor version.") from exc


class PostgresAuditAnchorRepository:
    def __init__(self, *, dsn: str | None = None,
                 connect_factory: Callable[..., Any] | None = None) -> None:
        self.dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self.connect_factory = connect_factory

    def _connect(self):
        if self.connect_factory is not None:
            return self.connect_factory(self.dsn)
        if not self.dsn:
            raise AuditAnchorError("ZENTRAX_POSTGRES_DSN is required.")
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise AuditAnchorError("PostgreSQL support is not installed.") from exc
        return pooled_connection()

    @staticmethod
    def _tenant(value: str) -> str:
        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Tenant ID must be a UUID.") from exc

    def latest_chain_head(self, *, tenant_id: str) -> dict[str, Any] | None:
        tenant_id = self._tenant(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cur.execute(
                    """SELECT id, event_hash, previous_hash, created_at
                    FROM audit_events WHERE tenant_id=%s ORDER BY id DESC LIMIT 1""",
                    (tenant_id,),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return {"event_id": int(row[0]), "event_hash": row[1],
                "previous_hash": row[2], "created_at": row[3].isoformat()}

    def save_anchor(self, *, tenant_id: str, head: dict[str, Any],
                    stored: dict[str, Any]) -> dict[str, Any]:
        tenant_id = self._tenant(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cur.execute(
                    """INSERT INTO audit_external_anchors
                    (tenant_id, through_event_id, event_hash, object_bucket, object_key,
                     object_version_id, object_etag, retention_until)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tenant_id, through_event_id, event_hash) DO NOTHING
                    RETURNING id, object_bucket, object_key, object_version_id,
                    object_etag, retention_until""",
                    (tenant_id, head["event_id"], head["event_hash"], stored["bucket"],
                     stored["key"], stored["version_id"], stored.get("etag"),
                     stored["retention_until"]),
                )
                row = cur.fetchone()
                if row is None:
                    cur.execute(
                        """SELECT id, object_bucket, object_key, object_version_id,
                        object_etag, retention_until FROM audit_external_anchors
                        WHERE tenant_id=%s AND through_event_id=%s AND event_hash=%s""",
                        (tenant_id, head["event_id"], head["event_hash"]),
                    )
                    row = cur.fetchone()
                if row is None:
                    raise AuditAnchorError("Could not persist external audit anchor metadata.")
        return {"anchor_id": str(row[0]), "bucket": row[1], "key": row[2],
                "version_id": row[3], "etag": row[4],
                "retention_until": row[5].isoformat()}

    def list_anchors(self, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        tenant_id = self._tenant(tenant_id)
        if not 1 <= limit <= 200:
            raise ValueError("Anchor limit must be between 1 and 200.")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cur.execute(
                    """SELECT id, through_event_id, event_hash, object_bucket, object_key,
                    object_version_id, object_etag, retention_until, created_at
                    FROM audit_external_anchors WHERE tenant_id=%s
                    ORDER BY through_event_id DESC LIMIT %s""",
                    (tenant_id, limit),
                )
                rows = cur.fetchall()
        return [{
            "anchor_id": str(r[0]), "through_event_id": r[1], "event_hash": r[2],
            "bucket": r[3], "key": r[4], "version_id": r[5], "etag": r[6],
            "retention_until": r[7].isoformat(), "created_at": r[8].isoformat(),
        } for r in rows]

    def event_hash_at(self, *, tenant_id: str, event_id: int) -> str | None:
        tenant_id = self._tenant(tenant_id)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cur.execute("SELECT event_hash FROM audit_events WHERE tenant_id=%s AND id=%s",
                            (tenant_id, event_id))
                row = cur.fetchone()
        return row[0] if row else None


def anchor_latest_audit_head(*, tenant_id: str,
                             audit_repository: Any | None = None,
                             anchor_repository: Any | None = None,
                             object_store: Any | None = None) -> dict[str, Any]:
    tenant_id = str(UUID(tenant_id))
    if audit_repository is None:
        from backend.app.postgres_audit_chain import PostgresAuditChainRepository
        audit_repository = PostgresAuditChainRepository()
    if anchor_repository is None:
        anchor_repository = PostgresAuditAnchorRepository()
    if object_store is None:
        object_store = S3ObjectLockAnchorStore()

    verification = audit_repository.verify(tenant_id=tenant_id)
    if not verification.get("valid"):
        raise AuditAnchorError("Audit chain verification failed; refusing to anchor.")
    head = anchor_repository.latest_chain_head(tenant_id=tenant_id)
    if head is None:
        return {"status": "empty", "tenant_id": tenant_id}
    if head["event_hash"] != verification.get("last_event_hash"):
        raise AuditAnchorError("Audit chain head changed during verification; retry anchoring.")
    existing = anchor_repository.list_anchors(tenant_id=tenant_id, limit=1)
    if existing and existing[0]["through_event_id"] == head["event_id"] and existing[0]["event_hash"] == head["event_hash"]:
        stored = object_store.read_anchor(bucket=existing[0]["bucket"], key=existing[0]["key"],
                                          version_id=existing[0]["version_id"])
        if stored.get("event_hash") != head["event_hash"] or stored.get("tenant_id") != tenant_id:
            raise AuditAnchorError("Existing immutable anchor does not match the verified chain head.")
        return {"status": "already_anchored", **existing[0]}

    uploaded = object_store.put_anchor(
        tenant_id=tenant_id, event_id=head["event_id"], event_hash=head["event_hash"],
        previous_hash=head["previous_hash"], event_created_at=head["created_at"],
    )
    saved = anchor_repository.save_anchor(tenant_id=tenant_id, head=head, stored=uploaded)
    return {"status": "anchored", "through_event_id": head["event_id"],
            "event_hash": head["event_hash"], **saved}


def verify_latest_external_anchor(*, tenant_id: str, anchor_repository: Any | None = None,
                                  object_store: Any | None = None,
                                  audit_repository: Any | None = None) -> dict[str, Any]:
    tenant_id = str(UUID(tenant_id))
    if anchor_repository is None:
        anchor_repository = PostgresAuditAnchorRepository()
    if object_store is None:
        object_store = S3ObjectLockAnchorStore()
    if audit_repository is None:
        from backend.app.postgres_audit_chain import PostgresAuditChainRepository
        audit_repository = PostgresAuditChainRepository()
    chain = audit_repository.verify(tenant_id=tenant_id)
    if not chain.get("valid"):
        return {"valid": False, "reason": "audit_chain_invalid"}
    anchors = anchor_repository.list_anchors(tenant_id=tenant_id, limit=1)
    if not anchors:
        return {"valid": False, "reason": "no_external_anchor"}
    anchor = anchors[0]
    payload = object_store.read_anchor(bucket=anchor["bucket"], key=anchor["key"],
                                       version_id=anchor["version_id"])
    db_hash = anchor_repository.event_hash_at(
        tenant_id=tenant_id, event_id=anchor["through_event_id"]
    )
    valid = (
        payload.get("tenant_id") == tenant_id
        and payload.get("through_event_id") == anchor["through_event_id"]
        and payload.get("event_hash") == anchor["event_hash"] == db_hash
    )
    return {"valid": valid, "anchor_id": anchor["anchor_id"],
            "through_event_id": anchor["through_event_id"],
            "anchored_event_hash": anchor["event_hash"],
            "reason": None if valid else "external_anchor_mismatch"}
