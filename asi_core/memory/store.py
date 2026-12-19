from dataclasses import dataclass
from datetime import datetime, timezone
@dataclass(frozen=True)
class MemoryRecord:
    tenant_id: str
    key: str
    value: str
    created_at: str
class InMemoryStore:
    """Development-only. Replace with tenant-RLS persistent storage before production."""
    def __init__(self): self._records = {}
    def put(self, tenant_id: str, key: str, value: str) -> MemoryRecord:
        if not tenant_id or not key or len(value) > 10000: raise ValueError("invalid memory record")
        item = MemoryRecord(tenant_id, key, value, datetime.now(timezone.utc).isoformat())
        self._records[(tenant_id, key)] = item
        return item
    def get(self, tenant_id: str, key: str): return self._records.get((tenant_id, key))
    def delete(self, tenant_id: str, key: str) -> bool: return self._records.pop((tenant_id, key), None) is not None