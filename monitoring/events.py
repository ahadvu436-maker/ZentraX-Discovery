from dataclasses import dataclass
from datetime import datetime, timezone
@dataclass(frozen=True)
class MetricEvent:
    name: str
    value: float
    tenant_id: str
    timestamp: str
class InMemoryMetrics:
    """Development sink; export through OpenTelemetry in production."""
    def __init__(self): self._events = []
    def record(self, name, value, tenant_id):
        if not name or not tenant_id: raise ValueError("metric name and tenant are required")
        self._events.append(MetricEvent(name, float(value), tenant_id, datetime.now(timezone.utc).isoformat()))
    def snapshot(self, tenant_id): return tuple(e for e in self._events if e.tenant_id == tenant_id)