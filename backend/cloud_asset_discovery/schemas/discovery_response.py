from __future__ import annotations

from datetime import datetime

from models.discovery_error import DiscoveryError, ErrorCode
from models.discovery_result import DiscoveryResult
from schemas.asset_schema import AssetRelationshipResponse, AssetResponse, StrictSchema


class ErrorResponse(StrictSchema):
    code: ErrorCode
    message: str
    retryable: bool
    provider: str | None
    resource_type: str | None
    region: str | None
    details: dict[str, str]
    occurred_at: datetime

    @classmethod
    def from_model(cls, error: DiscoveryError) -> ErrorResponse:
        return cls(code=error.code, message=error.message, retryable=error.retryable,
                   provider=error.provider, resource_type=error.resource_type,
                   region=error.region, details=dict(error.details),
                   occurred_at=error.occurred_at)


class DiscoveryResponse(StrictSchema):
    job_id: str
    assets: tuple[AssetResponse, ...]
    relationships: tuple[AssetRelationshipResponse, ...]
    errors: tuple[ErrorResponse, ...]
    succeeded_tasks: int
    failed_tasks: int

    @classmethod
    def from_model(cls, result: DiscoveryResult) -> DiscoveryResponse:
        return cls(
            job_id=result.job_id,
            assets=tuple(AssetResponse.from_model(a) for a in result.assets),
            relationships=tuple(AssetRelationshipResponse.from_model(r)
                                for r in result.relationships),
            errors=tuple(ErrorResponse.from_model(e) for e in result.errors),
            succeeded_tasks=result.succeeded_tasks, failed_tasks=result.failed_tasks)
