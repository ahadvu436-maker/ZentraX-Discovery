from __future__ import annotations

from typing import Mapping, Protocol

from models.discovery_error import CredentialError


class SecretResolver(Protocol):
    """Implemented by the deployment (Vault, secrets manager, ...)."""
    async def resolve(self, ref: str) -> Mapping[str, str]: ...


def require_fields(secret: Mapping[str, str], *names: str) -> tuple[str, ...]:
    missing = [n for n in names if not secret.get(n)]
    if missing:
        raise CredentialError("Secret is missing fields", details={"missing": ",".join(missing)})
    return tuple(secret[n] for n in names)
