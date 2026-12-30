from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Final
from uuid import uuid4

from models.discovery_error import JobStateError


class JobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


_TRANSITIONS: Final[dict[JobStatus, frozenset[JobStatus]]] = {
    JobStatus.PENDING: frozenset({JobStatus.RUNNING, JobStatus.CANCELLED, JobStatus.FAILED}),
    JobStatus.RUNNING: frozenset({JobStatus.SUCCEEDED, JobStatus.PARTIAL,
                                  JobStatus.FAILED, JobStatus.CANCELLED}),
}


@dataclass(frozen=True, slots=True)
class DiscoveryJob:
    tenant_id: str
    account_id: str
    regions: tuple[str, ...]
    resource_types: tuple[str, ...]
    requested_by: str
    job_id: str = field(default_factory=lambda: str(uuid4()))
    idempotency_key: str | None = None
    status: JobStatus = JobStatus.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: datetime | None = None
    finished_at: datetime | None = None
    asset_count: int = 0
    error_count: int = 0

    def transition(self, status: JobStatus, *, asset_count: int | None = None,
                   error_count: int | None = None) -> DiscoveryJob:
        if status not in _TRANSITIONS.get(self.status, frozenset()):
            raise JobStateError(f"Cannot move job from {self.status.value} to {status.value}")
        now = datetime.now(timezone.utc)
        return replace(
            self,
            status=status,
            started_at=now if status is JobStatus.RUNNING else self.started_at,
            finished_at=None if status is JobStatus.RUNNING else now,
            asset_count=self.asset_count if asset_count is None else asset_count,
            error_count=self.error_count if error_count is None else error_count,
        )
