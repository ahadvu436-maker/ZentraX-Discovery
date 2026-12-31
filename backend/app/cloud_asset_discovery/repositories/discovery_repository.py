"""Per-job task counts and structured errors."""
from __future__ import annotations

import json
from dataclasses import dataclass
from types import MappingProxyType

from integrations.database import Database, from_text, to_text
from models.discovery_error import DiscoveryError, ErrorCode
from models.discovery_result import DiscoveryResult


@dataclass(frozen=True, slots=True)
class StoredResult:
    errors: tuple[DiscoveryError, ...]
    succeeded_tasks: int
    failed_tasks: int


class DiscoveryRepository:
    def __init__(self, database: Database) -> None:
        self._db = database

    async def save(self, result: DiscoveryResult) -> None:
        errors = json.dumps([{
            "code": e.code.value, "message": e.message, "retryable": e.retryable,
            "provider": e.provider, "resource_type": e.resource_type, "region": e.region,
            "details": dict(e.details), "occurred_at": to_text(e.occurred_at),
        } for e in result.errors])
        await self._db.transaction(lambda c: c.execute(
            "INSERT OR REPLACE INTO job_results VALUES (?,?,?,?,?)",
            (result.tenant_id, result.job_id, result.succeeded_tasks, result.failed_tasks,
             errors)))

    async def get(self, tenant_id: str, job_id: str) -> StoredResult | None:
        row = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM job_results WHERE tenant_id=? AND job_id=?",
            (tenant_id, job_id)).fetchone())
        if row is None:
            return None
        errors = tuple(DiscoveryError(
            tenant_id, ErrorCode(e["code"]), e["message"], e["retryable"], e["provider"],
            e["resource_type"], e["region"], MappingProxyType(e["details"]),
            from_text(e["occurred_at"])) for e in json.loads(row["errors"]))
        return StoredResult(errors, row["succeeded_tasks"], row["failed_tasks"])
