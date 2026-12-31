from __future__ import annotations

from fastapi import APIRouter

from api.routes import Context, Services
from schemas.discovery_request import DiscoveryRequest
from schemas.job_schema import JobResponse

router = APIRouter(prefix="/discoveries", tags=["discoveries"])


@router.post("", status_code=202)
async def start(body: DiscoveryRequest, context: Context, services: Services) -> JobResponse:
    return JobResponse.from_model(await services.discovery.start(context, body))
