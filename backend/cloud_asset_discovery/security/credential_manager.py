"""Short-lived credential retrieval with a per-(tenant, account) cache."""
from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Mapping
from urllib.parse import urlsplit

from config.provider_config import CloudProvider
from models.discovery_error import CredentialError
from models.provider_account import ProviderAccount
from security.grant_validator import AccessGrant
from security.tenant_context import TenantContext


class Credential:
    """Secret holder. repr is redacted and pickling is refused."""
    __slots__ = ("tenant_id", "account_id", "expires_at", "_secrets")

    def __init__(self, tenant_id: str, account_id: str,
                 secrets: Mapping[str, str], expires_at: datetime) -> None:
        self.tenant_id = tenant_id
        self.account_id = account_id
        self.expires_at = expires_at
        self._secrets = MappingProxyType(dict(secrets))

    def reveal(self, key: str) -> str:
        try:
            return self._secrets[key]
        except KeyError:
            raise CredentialError(f"Credential field missing: {key}") from None

    def __repr__(self) -> str:
        return f"Credential(tenant_id={self.tenant_id!r}, account_id={self.account_id!r}, secrets=***)"

    def __reduce__(self) -> str:
        raise TypeError("Credential cannot be serialised")


class CredentialProvider(ABC):
    @abstractmethod
    async def fetch(self, account: ProviderAccount) -> Credential: ...


class CredentialManager:
    def __init__(self, providers: Mapping[CloudProvider, CredentialProvider],
                 *, refresh_margin_seconds: int = 300) -> None:
        self._providers = dict(providers)
        self._margin = timedelta(seconds=refresh_margin_seconds)
        self._cache: dict[tuple[str, str], tuple[str, Credential]] = {}
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    async def get_credential(self, context: TenantContext, account: ProviderAccount,
                             grant: AccessGrant) -> Credential:
        context.require_tenant(account.tenant_id)
        context.require_tenant(grant.tenant_id)
        if (grant.account_id != account.account_id or grant.revoked
                or grant.expires_at <= datetime.now(timezone.utc)):
            raise CredentialError("Grant does not authorise this credential")
        self._check_ref(account)
        key = (context.tenant_id, account.account_id)
        async with self._locks.setdefault(key, asyncio.Lock()):
            cached = self._cache.get(key)
            if cached and cached[0] == account.credential_ref and self._fresh(cached[1]):
                return cached[1]
            provider = self._providers.get(account.provider)
            if provider is None:
                raise CredentialError(f"No credential provider for {account.provider.value}")
            credential = await provider.fetch(account)
            if (credential.tenant_id, credential.account_id) != key:
                raise CredentialError("Credential identity mismatch")
            if credential.expires_at <= datetime.now(timezone.utc):
                raise CredentialError("Credential provider returned an expired credential")
            self._cache[key] = (account.credential_ref, credential)
            return credential

    def invalidate(self, tenant_id: str, account_id: str) -> None:
        self._cache.pop((tenant_id, account_id), None)

    def _fresh(self, credential: Credential) -> bool:
        return credential.expires_at - self._margin > datetime.now(timezone.utc)

    @staticmethod
    def _check_ref(account: ProviderAccount) -> None:
        """Stops one tenant from pointing at another tenant's secret path."""
        parts = urlsplit(account.credential_ref)
        segments = parts.path.strip("/").split("/")
        if (not parts.scheme or parts.netloc != account.tenant_id or not all(segments)
                or ".." in segments or "%" in parts.path or parts.query or parts.fragment):
            raise CredentialError("Credential reference is not valid for this tenant")
