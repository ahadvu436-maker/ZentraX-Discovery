from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from config.provider_config import CloudProvider
from models.asset_metadata import AssetMetadata
from models.discovery_error import InvalidRequestError


def compute_asset_id(tenant_id: str, provider: CloudProvider, account_id: str,
                     resource_type: str, native_id: str) -> str:
    """Deterministic, tenant-scoped identity."""
    raw = json.dumps([tenant_id, provider.value, account_id, resource_type, native_id])
    return hashlib.sha256(raw.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Asset:
    tenant_id: str
    provider: CloudProvider
    account_id: str
    resource_type: str
    native_id: str
    name: str
    region: str
    metadata: AssetMetadata
    first_seen_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if not all((self.tenant_id, self.account_id, self.resource_type, self.native_id)):
            raise InvalidRequestError("Asset identity fields must be non-empty")

    @property
    def asset_id(self) -> str:
        return compute_asset_id(self.tenant_id, self.provider, self.account_id,
                                self.resource_type, self.native_id)
