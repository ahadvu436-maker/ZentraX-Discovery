"""App factory, authentication dependency and safe error mapping."""
from __future__ import annotations

from typing import Annotated, Final

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from bootstrap import Container
from models.discovery_error import AuthorizationError, DiscoveryException, ErrorCode
from security.tenant_context import TenantContext

_STATUS: Final = {
    ErrorCode.INVALID_REQUEST: 400, ErrorCode.SCOPE: 400, ErrorCode.AUTHORIZATION: 403,
    ErrorCode.GRANT: 403, ErrorCode.NOT_FOUND: 404, ErrorCode.TENANT_ISOLATION: 404,
    ErrorCode.JOB_STATE: 409, ErrorCode.RATE_LIMITED: 429,
}
_bearer = HTTPBearer(auto_error=False)


def get_container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


Services = Annotated[Container, Depends(get_container)]


async def get_context(
    services: Services,
    header: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> TenantContext:
    if header is None:
        raise AuthorizationError("Authentication required")
    return await services.identity.authenticate(header.credentials)


Context = Annotated[TenantContext, Depends(get_context)]


def create_app(container: Container) -> FastAPI:
    from api import asset_routes, discovery_routes, job_routes, provider_routes

    app = FastAPI(title="Cloud Asset Discovery")
    app.state.container = container
    for module in (provider_routes, discovery_routes, job_routes, asset_routes):
        app.include_router(module.router, prefix="/v1")

    @app.exception_handler(DiscoveryException)
    async def domain_error(request: Request, exc: DiscoveryException) -> JSONResponse:
        status = _STATUS.get(exc.code, 500)
        if isinstance(exc, AuthorizationError) and "authorization" not in request.headers:
            status = 401
        code = ErrorCode.NOT_FOUND if exc.code is ErrorCode.TENANT_ISOLATION else exc.code
        message = "Not found" if exc.code is ErrorCode.TENANT_ISOLATION else exc.message
        return JSONResponse({"code": code.value, "message": message}, status_code=status)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Never echo input back: it may contain secret references.
        fields = [".".join(str(p) for p in e["loc"]) for e in exc.errors()]
        return JSONResponse({"code": "invalid_request", "fields": fields}, status_code=422)

    return app
