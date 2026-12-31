from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Response
from pydantic import Field

from api.routes import Context, Services
from schemas.asset_schema import StrictSchema
from schemas.provider_schema import ProviderAccountCreate, ProviderAccountResponse

router = APIRouter(prefix="/providers", tags=["providers"])


class GrantRequest(StrictSchema):
    resource_types: tuple[str, ...] = Field(default=(), max_length=200)
    valid_days: int = Field(default=90, ge=1, le=365)


class GrantResponse(StrictSchema):
    permissions: tuple[str, ...]
    expires_at: datetime


@router.post("", status_code=201)
async def create(body: ProviderAccountCreate, context: Context,
                 services: Services) -> ProviderAccountResponse:
    return ProviderAccountResponse.from_model(await services.providers.create(context, body))


@router.get("")
async def list_accounts(context: Context, services: Services) -> list[ProviderAccountResponse]:
    return [ProviderAccountResponse.from_model(a)
            for a in await services.providers.list(context)]


@router.get("/{account_id}")
async def get(account_id: str, context: Context, services: Services) -> ProviderAccountResponse:
    return ProviderAccountResponse.from_model(
        await services.providers.get(context, account_id))


@router.put("/{account_id}/grant")
async def grant(account_id: str, body: GrantRequest, context: Context,
                services: Services) -> GrantResponse:
    result = await services.providers.grant(
        context, account_id, resource_types=body.resource_types, valid_days=body.valid_days)
    return GrantResponse(permissions=tuple(sorted(result.permissions)),
                         expires_at=result.expires_at)


@router.delete("/{account_id}/grant", status_code=204)
async def revoke(account_id: str, context: Context, services: Services) -> Response:
    await services.providers.revoke(context, account_id)
    return Response(status_code=204)
