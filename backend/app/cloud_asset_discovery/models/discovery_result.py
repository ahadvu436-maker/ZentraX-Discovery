from __future__ import annotations

from dataclasses import dataclass

from models.asset import Asset
from models.asset_relationship import AssetRelationship
from models.discovery_error import DiscoveryError, TenantIsolationError


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    tenant_id: str
    job_id: str
    assets: tuple[Asset, ...] = ()
    relationships: tuple[AssetRelationship, ...] = ()
    errors: tuple[DiscoveryError, ...] = ()
    succeeded_tasks: int = 0
    failed_tasks: int = 0

    def __post_init__(self) -> None:
        owners = [a.tenant_id for a in self.assets]
        owners += [r.tenant_id for r in self.relationships]
        owners += [e.tenant_id for e in self.errors]
        if any(owner != self.tenant_id for owner in owners):
            raise TenantIsolationError("Result contains data from another tenant")
