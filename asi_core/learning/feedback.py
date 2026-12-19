from dataclasses import dataclass
from datetime import datetime, timezone
@dataclass(frozen=True)
class FeedbackRecord:
    tenant_id: str
    run_id: str
    rating: int
    notes: str
    created_at: str
class FeedbackLedger:
    """Collects reviewed feedback; never silently changes model weights."""
    def __init__(self): self._items = []
    def record(self, tenant_id: str, run_id: str, rating: int, notes: str = ""):
        if not tenant_id or not run_id or rating not in range(1, 6): raise ValueError("invalid feedback")
        item = FeedbackRecord(tenant_id, run_id, rating, notes[:2000], datetime.now(timezone.utc).isoformat())
        self._items.append(item); return item
    def for_tenant(self, tenant_id: str): return tuple(x for x in self._items if x.tenant_id == tenant_id)