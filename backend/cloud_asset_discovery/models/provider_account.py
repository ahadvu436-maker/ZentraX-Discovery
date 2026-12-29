from __future__ import annotations

from dataclasses import dataclass

from config.provider_config import CloudProvider
from models.discovery_error import InvalidRequestError


@dataclass(frozen=True, slots=True)
class ProviderAccount:
    tenant_id: str
    account_id: str  # internal id
    provider: CloudProvider
    external_id: str  # AWS account / Azure subscription / GCP project
    display_name: str
    credential_ref: str  # "<scheme>://<tenant_id>/<path>", never a secret
    regions: tuple[str, ...] = ()  # allow-list; empty means provider defaults only
    enabled: bool = True

    def __post_init__(self) -> None:
        if not all((self.tenant_id, self.account_id, self.external_id, self.credential_ref)):
            raise InvalidRequestError("Provider account is missing required fields")
