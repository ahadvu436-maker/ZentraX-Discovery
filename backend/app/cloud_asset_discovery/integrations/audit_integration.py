from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from integrations.database import Database, to_text


@dataclass(frozen=True, slots=True)
class AuditEvent:
    tenant_id: str
    principal_id: str
    action: str
    target_id: str
    outcome: str
    occurred_at: datetime


class AuditSink(Protocol):
    async def write(self, event: AuditEvent) -> None: ...


class DatabaseAuditSink:
    def __init__(self, database: Database) -> None:
        self._db = database

    async def write(self, event: AuditEvent) -> None:
        await self._db.transaction(lambda c: c.execute(
            "INSERT INTO audit_events (tenant_id, principal_id, action, target_id, outcome,"
            " occurred_at) VALUES (?,?,?,?,?,?)",
            (event.tenant_id, event.principal_id, event.action, event.target_id,
             event.outcome, to_text(event.occurred_at))))
        logging.getLogger("cloud_asset_discovery.audit").info(
            "tenant=%s action=%s outcome=%s", event.tenant_id, event.action, event.outcome)
