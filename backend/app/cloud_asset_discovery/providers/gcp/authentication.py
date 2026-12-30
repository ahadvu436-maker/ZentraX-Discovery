from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Mapping, Protocol

from models.discovery_error import CredentialError
from models.provider_account import ProviderAccount
from providers.common.secrets import SecretResolver, require_fields
from security.credential_manager import Credential, CredentialProvider


class GcpTokenIssuer(Protocol):
    async def issue(self, service_account: Mapping[str, str]) -> tuple[str, datetime]: ...


class GoogleAuthTokenIssuer:
    async def issue(self, service_account: Mapping[str, str]) -> tuple[str, datetime]:
        def invoke() -> tuple[str, datetime]:
            from google.auth.transport.requests import Request
            from google.oauth2 import service_account as sa
            # token_uri is pinned so a stored key cannot redirect the request.
            info = {**service_account, "token_uri": "https://oauth2.googleapis.com/token"}
            credentials = sa.Credentials.from_service_account_info(  # type: ignore[no-untyped-call]
                info, scopes=["https://www.googleapis.com/auth/cloud-platform"])
            credentials.refresh(Request())
            return str(credentials.token), credentials.expiry.replace(tzinfo=timezone.utc)

        try:
            return await asyncio.to_thread(invoke)
        except Exception as exc:
            raise CredentialError("GCP token request failed",
                                  details={"exception_type": type(exc).__name__}) from None


class GcpCredentialProvider(CredentialProvider):
    def __init__(self, secrets: SecretResolver, issuer: GcpTokenIssuer) -> None:
        self._secrets = secrets
        self._issuer = issuer

    async def fetch(self, account: ProviderAccount) -> Credential:
        secret = await self._secrets.resolve(account.credential_ref)
        (raw,) = require_fields(secret, "service_account_json")
        try:
            info = json.loads(raw)
        except ValueError:
            raise CredentialError("Service account secret is not valid JSON") from None
        if not isinstance(info, dict) or info.get("type") != "service_account":
            raise CredentialError("Only service_account keys are accepted")
        token, expires = await self._issuer.issue(info)
        return Credential(account.tenant_id, account.account_id,
                          {"access_token": token}, expires)
