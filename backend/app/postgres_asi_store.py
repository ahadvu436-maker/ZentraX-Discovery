"""Tenant-scoped durable ZX-ASI memory and knowledge stores."""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Callable
from uuid import UUID, uuid4

from backend.app.postgres_audit_chain import append_audit_event


class PostgresASIStoreError(RuntimeError):
    """Raised when durable assistant storage is unavailable."""


class PostgresASIStore:
    def __init__(self, *, dsn: str | None = None, connect_factory: Callable[..., Any] | None = None):
        self._dsn = dsn if dsn is not None else os.getenv("ZENTRAX_POSTGRES_DSN")
        self._connect_factory = connect_factory

    def _connect(self):
        if self._connect_factory is not None:
            return self._connect_factory(self._dsn)
        if not self._dsn:
            raise PostgresASIStoreError("ZENTRAX_POSTGRES_DSN is required.")
        if self._dsn != os.getenv("ZENTRAX_POSTGRES_DSN"):
            try:
                import psycopg
            except ImportError as exc:
                raise PostgresASIStoreError("Install psycopg to use an explicit database DSN.") from exc
            return psycopg.connect(self._dsn)
        try:
            from backend.app.postgres_runtime import pooled_connection
        except ImportError as exc:
            raise PostgresASIStoreError("PostgreSQL pool support is not installed.") from exc
        return pooled_connection()

    @staticmethod
    def _tenant(tenant_id: str) -> str:
        try:
            return str(UUID(tenant_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc

    @staticmethod
    def _purge_expired(cursor: Any, tenant_id: str) -> None:
        cursor.execute(
            "DELETE FROM asi_memory_records WHERE tenant_id=%s AND expires_at IS NOT NULL AND expires_at <= now()",
            (tenant_id,),
        )
        expired_count = int(getattr(cursor, "rowcount", 0) or 0)
        if expired_count:
            append_audit_event(
                cursor, tenant_id=tenant_id, action="asi.memory_expired_purge",
                resource_type="asi_memory", resource_id=None,
                authorization_reference=None, event_data={"expired_records": expired_count},
            )

    @staticmethod
    def _json(value: Any) -> str:
        try:
            encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("memory value must be JSON serializable") from exc
        if len(encoded.encode("utf-8")) > 50000:
            raise ValueError("memory value exceeds 50000 bytes")
        return encoded

    def put_memory(
        self, *, tenant_id: str, key: str, value: Any,
        ttl_seconds: int | None = None, actor_user_id: str | None = None,
    ) -> dict[str, Any]:
        tenant_id = self._tenant(tenant_id)
        if not isinstance(key, str) or not key.strip() or len(key) > 256:
            raise ValueError("memory key must contain 1..256 characters")
        if ttl_seconds is not None and (isinstance(ttl_seconds, bool) or not 60 <= ttl_seconds <= 31_536_000):
            raise ValueError("ttl_seconds must be between 60 and 31536000")
        encoded = self._json(value)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                self._purge_expired(cursor, tenant_id)
                cursor.execute(
                    """INSERT INTO asi_memory_records
                       (tenant_id, memory_key, memory_value, expires_at, updated_at)
                       VALUES (%s, %s, %s::jsonb,
                         CASE WHEN %s::integer IS NULL THEN NULL ELSE now() + (%s::integer * interval '1 second') END,
                         now())
                       ON CONFLICT (tenant_id, memory_key) DO UPDATE
                         SET memory_value=EXCLUDED.memory_value,
                             expires_at=EXCLUDED.expires_at, updated_at=now()
                       RETURNING memory_key, memory_value, expires_at, updated_at""",
                    (tenant_id, key, encoded, ttl_seconds, ttl_seconds),
                )
                row = cursor.fetchone()
                append_audit_event(
                    cursor, tenant_id=tenant_id, action="asi.memory_upsert",
                    resource_type="asi_memory", resource_id=key,
                    authorization_reference=None,
                    event_data={"key": key, "ttl_enabled": ttl_seconds is not None},
                    actor_user_id=actor_user_id,
                )
        stored = row[1]
        return {"key": row[0], "value": stored,
                "expires_at": row[2].isoformat() if row[2] else None,
                "updated_at": row[3].isoformat()}

    def get_memory(self, *, tenant_id: str, key: str) -> dict[str, Any] | None:
        tenant_id = self._tenant(tenant_id)
        if not isinstance(key, str) or not key:
            raise ValueError("memory key is required")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                self._purge_expired(cursor, tenant_id)
                cursor.execute(
                    """SELECT memory_value, expires_at, updated_at
                       FROM asi_memory_records
                       WHERE tenant_id=%s AND memory_key=%s
                         AND (expires_at IS NULL OR expires_at > now())""",
                    (tenant_id, key),
                )
                row = cursor.fetchone()
        if row is None:
            return None
        value = row[0]
        return {"key": key, "value": value,
                "expires_at": row[1].isoformat() if row[1] else None,
                "updated_at": row[2].isoformat()}

    def delete_memory(self, *, tenant_id: str, key: str, actor_user_id: str | None = None) -> bool:
        tenant_id = self._tenant(tenant_id)
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    "DELETE FROM asi_memory_records WHERE tenant_id=%s AND memory_key=%s RETURNING memory_key",
                    (tenant_id, key),
                )
                row = cursor.fetchone()
                if row:
                    append_audit_event(
                        cursor, tenant_id=tenant_id, action="asi.memory_delete",
                        resource_type="asi_memory", resource_id=key,
                        authorization_reference=None, event_data={"key": key},
                        actor_user_id=actor_user_id,
                    )
        return row is not None

    def add_document(
        self, *, tenant_id: str, source: str, content: str,
        actor_user_id: str | None = None,
    ) -> dict[str, str]:
        tenant_id = self._tenant(tenant_id)
        if not isinstance(source, str) or not source.strip() or len(source) > 500:
            raise ValueError("document source must contain 1..500 characters")
        if not isinstance(content, str) or not content.strip() or len(content) > 50000:
            raise ValueError("document content must contain 1..50000 characters")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        document_id = str(uuid4())
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """INSERT INTO asi_knowledge_documents
                       (id, tenant_id, source, content, content_sha256)
                       VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT (tenant_id, content_sha256) DO UPDATE
                         SET source=EXCLUDED.source
                       RETURNING id""",
                    (document_id, tenant_id, source, content, digest),
                )
                row = cursor.fetchone()
                document_id = str(row[0])
                append_audit_event(
                    cursor, tenant_id=tenant_id, action="asi.knowledge_document_upsert",
                    resource_type="asi_knowledge_document", resource_id=document_id,
                    authorization_reference=None,
                    event_data={"source": source, "content_sha256": digest},
                    actor_user_id=actor_user_id,
                )
        return {"document_id": document_id, "source": source, "content_sha256": digest}

    def search_documents(self, *, tenant_id: str, query: str, limit: int = 5) -> list[dict[str, str]]:
        tenant_id = self._tenant(tenant_id)
        if not isinstance(query, str) or not query.strip() or len(query) > 500:
            raise ValueError("knowledge query must contain 1..500 characters")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
            raise ValueError("knowledge limit must be between 1 and 20")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    """SELECT id, source, substring(content FROM 1 FOR 12000)
                       FROM asi_knowledge_documents
                       WHERE tenant_id=%s
                         AND search_vector @@ plainto_tsquery('simple', %s)
                       ORDER BY ts_rank(search_vector, plainto_tsquery('simple', %s)) DESC,
                                created_at DESC
                       LIMIT %s""",
                    (tenant_id, query, query, limit),
                )
                rows = cursor.fetchall()
        return [{"document_id": str(row[0]), "source": row[1], "content": row[2]} for row in rows]

    def delete_document(self, *, tenant_id: str, document_id: str, actor_user_id: str | None = None) -> bool:
        tenant_id = self._tenant(tenant_id)
        try:
            document_id = str(UUID(document_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("document_id must be a UUID") from exc
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cursor.execute(
                    "DELETE FROM asi_knowledge_documents WHERE tenant_id=%s AND id=%s RETURNING id",
                    (tenant_id, document_id),
                )
                row = cursor.fetchone()
                if row:
                    append_audit_event(
                        cursor, tenant_id=tenant_id, action="asi.knowledge_document_delete",
                        resource_type="asi_knowledge_document", resource_id=document_id,
                        authorization_reference=None, event_data={"document_id": document_id},
                        actor_user_id=actor_user_id,
                    )
        return row is not None
