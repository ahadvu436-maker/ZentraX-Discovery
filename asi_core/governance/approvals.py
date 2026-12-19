from dataclasses import dataclass
from datetime import datetime, timezone
@dataclass(frozen=True)
class ApprovalRequest:
    request_id: str
    tenant_id: str
    action: str
    status: str
    created_at: str
class ApprovalLedger:
    """Demo ledger. Production requires durable approvals and authenticated approver identity."""
    def __init__(self): self._items = {}
    def request(self, request_id, tenant_id, action):
        if not all((request_id, tenant_id, action)): raise ValueError("approval fields are required")
        if request_id in self._items: raise ValueError("duplicate request id")
        item = ApprovalRequest(request_id, tenant_id, action, "pending", datetime.now(timezone.utc).isoformat())
        self._items[request_id] = item; return item
    def approve(self, request_id, tenant_id):
        item = self._items.get(request_id)
        if not item or item.tenant_id != tenant_id: raise LookupError("approval request not found")
        updated = ApprovalRequest(item.request_id, item.tenant_id, item.action, "approved", item.created_at)
        self._items[request_id] = updated; return updated