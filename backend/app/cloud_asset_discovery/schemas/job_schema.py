from __future__ import annotations

from datetime import datetime

from models.discovery_job import DiscoveryJob, JobStatus
from schemas.asset_schema import StrictSchema


class JobResponse(StrictSchema):
    job_id: str
    account_id: str
    status: JobStatus
    regions: tuple[str, ...]
    resource_types: tuple[str, ...]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    asset_count: int
    error_count: int

    @classmethod
    def from_model(cls, job: DiscoveryJob) -> JobResponse:
        return cls(
            job_id=job.job_id, account_id=job.account_id, status=job.status,
            regions=job.regions, resource_types=job.resource_types,
            created_at=job.created_at, started_at=job.started_at,
            finished_at=job.finished_at, asset_count=job.asset_count,
            error_count=job.error_count)
