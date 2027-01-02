from __future__ import annotations

from datetime import datetime, timezone

from integrations.audit_integration import AuditEvent, AuditSink
from security.tenant_context import TenantContext


class AuditService:
    def __init__(self, sink: AuditSink) -> None:
        self._sink = sink

    async def record(self, context: TenantContext, action: str, target_id: str,
                     outcome: str = "success") -> None:
        await self._sink.write(AuditEvent(
            context.tenant_id, context.principal_id, action, target_id, outcome,
            datetime.now(timezone.utc)))
