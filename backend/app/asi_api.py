"""Tenant-authenticated, bounded AI assistant endpoint for ZentraX Discovery."""
from __future__ import annotations
import os
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from backend.app.auth.tenant_context import TenantAuthenticationError, resolve_tenant
from asi_core.provider import ASIOneProvider, ProviderConfig, ProviderError
from asi_core.service import IntelligenceService

router = APIRouter(prefix="/api/v1/asi", tags=["intelligence"])

class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)

    @staticmethod
    def _validate_prompt(value: str) -> str:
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
        provider = ASIOneProvider(ProviderConfig.from_env())
        response = IntelligenceService(provider).ask(tenant_id=tenant_id, prompt=payload.prompt)
        return response
    except ProviderError as exc:
        message = str(exc)
        status = 503 if "not configured" in message or "unavailable" in message else 502
        raise HTTPException(status_code=status, detail=message)
