"""Tenant-scoped in-memory prototype. Not suitable for production persistence."""
from dataclasses import dataclass
from datetime import datetime, timezone

@dataclass(frozen=True)
class MemoryRecord:
    tenant_id: str
    key: str
    value: str
    created_at: str

class InMemoryStore:
    def __init__(self):
        self._records: dict[tuple[str, str], MemoryRecord] = {}

    def put(self, tenant_id: str, key: str, value: str) -> MemoryRecord:
        if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 128:
            raise ValueError("valid tenant_id is required")
        if not isinstance(key, str) or not key.strip() or len(key) > 256:
            raise ValueError("key must be 1..256 characters")
        if not isinstance(value, str) or len(value) > 10000:
            raise ValueError("value must be a string of at most 10000 characters")
        item = MemoryRecord(tenant_id, key, value, datetime.now(timezone.utc).isoformat())
        self._records[(tenant_id, key)] = item
        return item

    def get(self, tenant_id: str, key: str) -> MemoryRecord | None:
        if not tenant_id or not key:
            return None
        return self._records.get((tenant_id, key))

    def delete(self, tenant_id: str, key: str) -> bool:
        if not tenant_id or not key:
            return False
        return self._records.pop((tenant_id, key), None) is not None

    def list_for_tenant(self, tenant_id: str) -> tuple[MemoryRecord, ...]:
        if not tenant_id:
            return ()
        return tuple(value for (owner, _), value in self._records.items() if owner == tenant_id)
