"""Tenant-authenticated, bounded AI assistant endpoint for ZentraX Discovery."""
from __future__ import annotations
import os
import json
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field, field_validator
from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from asi_core.provider import ASIOneProvider, ProviderConfig, ProviderError
from asi_core.service import IntelligenceService
from backend.app.security.rbac import Permission, AuthorizationError, authorize

router = APIRouter(prefix="/api/v1/asi", tags=["intelligence"])

class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)

    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("prompt must not be blank")
        return value

def tenant_from_key(x_api_key: str | None = Header(default=None)) -> str:
    try:
        return resolve_tenant(x_api_key)
    except TenantAuthenticationError:
        raise HTTPException(status_code=401, detail="A valid tenant API key is required.")

@router.post("/chat")
def chat(payload: ChatRequest, tenant_id: str = Depends(tenant_from_key)) -> dict:
    """Send one user prompt to the configured external provider.

    Prompts are not persisted or written to logs by this endpoint.
    The provider receives the prompt; configure data residency and contractual
    controls before sending regulated or government information.
    """
    if not payload.prompt.strip():
        raise HTTPException(status_code=422, detail="Prompt must not be blank.")
    try:
        role_map = json.loads(os.getenv("ZENTRAX_TENANT_ROLES", "{}"))
    except json.JSONDecodeError:
        raise HTTPException(status_code=503, detail="Role configuration is invalid.")
    if not isinstance(role_map, dict):
        raise HTTPException(status_code=503, detail="Role configuration is invalid.")
    try:
        authorize(role_map.get(tenant_id, "viewer"), Permission.SCAN_READ)
    except AuthorizationError:
        raise HTTPException(status_code=403, detail="Insufficient role permissions.")
    try:
        provider = ASIOneProvider(ProviderConfig.from_env())
        response = IntelligenceService(provider).ask(tenant_id=tenant_id, prompt=payload.prompt)
        return response
    except ProviderError as exc:
        message = str(exc)
        status = 503 if "not configured" in message or "unavailable" in message else 502
        raise HTTPException(status_code=status, detail=message)
