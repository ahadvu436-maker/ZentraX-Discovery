from dataclasses import dataclass
from datetime import datetime, timezone
@dataclass(frozen=True)
class AuditEvent:
    tenant_id: str
    event_type: str
    actor: str
    detail: str
    timestamp: str
class AuditLog:
    """In-memory demo log; production must use durable append-only storage."""
    def __init__(self): self._events = []
    def append(self, tenant_id, event_type, actor, detail):
        if not all((tenant_id, event_type, actor)): raise ValueError("audit identity fields required")
        event = AuditEvent(tenant_id, event_type, actor, detail[:2000], datetime.now(timezone.utc).isoformat())
        self._events.append(event); return event
    def for_tenant(self, tenant_id): return tuple(e for e in self._events if e.tenant_id == tenant_id)