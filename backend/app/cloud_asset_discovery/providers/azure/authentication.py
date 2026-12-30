from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Protocol

from models.discovery_error import CredentialError
from models.provider_account import ProviderAccount
from providers.common.secrets import SecretResolver, require_fields
from security.credential_manager import Credential, CredentialProvider


class AzureTokenIssuer(Protocol):
    async def issue(self, directory_id: str, client_id: str,
                    client_secret: str) -> tuple[str, datetime]: ...


class IdentityTokenIssuer:
    async def issue(self, directory_id: str, client_id: str,
                    client_secret: str) -> tuple[str, datetime]:
        def invoke() -> tuple[str, datetime]:
            from azure.identity import ClientSecretCredential
            with ClientSecretCredential(directory_id, client_id, client_secret) as credential:
                token = credential.get_token("https://management.azure.com/.default")
            return token.token, datetime.fromtimestamp(token.expires_on, timezone.utc)

        try:
            return await asyncio.to_thread(invoke)
        except Exception as exc:
            raise CredentialError("Azure token request failed",
                                  details={"exception_type": type(exc).__name__}) from None


class AzureCredentialProvider(CredentialProvider):
    def __init__(self, secrets: SecretResolver, issuer: AzureTokenIssuer) -> None:
        self._secrets = secrets
        self._issuer = issuer

    async def fetch(self, account: ProviderAccount) -> Credential:
        secret = await self._secrets.resolve(account.credential_ref)
        directory, client, key = require_fields(
            secret, "directory_id", "client_id", "client_secret")
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", directory):
            raise CredentialError("Invalid Azure directory id")
        token, expires = await self._issuer.issue(directory, client, key)
        return Credential(account.tenant_id, account.account_id,
                          {"access_token": token}, expires)
