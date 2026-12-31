from __future__ import annotations

from fastapi import APIRouter

from api.routes import Context, Services
from schemas.asset_schema import StrictSchema
from schemas.discovery_response import ErrorResponse
from schemas.job_schema import JobResponse

router = APIRouter(prefix="/jobs", tags=["jobs"])


class JobResultResponse(StrictSchema):
    errors: tuple[ErrorResponse, ...]
    succeeded_tasks: int
    failed_tasks: int


@router.get("/{job_id}")
async def get(job_id: str, context: Context, services: Services) -> JobResponse:
    return JobResponse.from_model(await services.lifecycle.get_job(context, job_id))


@router.get("/{job_id}/result")
async def result(job_id: str, context: Context, services: Services) -> JobResultResponse:
    stored = await services.discovery.result(context, job_id)
    return JobResultResponse(
        errors=tuple(ErrorResponse.from_model(e) for e in stored.errors),
        succeeded_tasks=stored.succeeded_tasks, failed_tasks=stored.failed_tasks)


@router.post("/{job_id}/cancel", status_code=202)
async def cancel(job_id: str, context: Context, services: Services) -> JobResponse:
    return JobResponse.from_model(await services.lifecycle.cancel(context, job_id))
