from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Sequence

from config.provider_config import get_provider_config
from config.resource_registry import ResourceRegistry
from models.discovery_error import ScopeError
from models.provider_account import ProviderAccount
from security.tenant_context import TenantContext

_REGION: Final = re.compile(r"[a-z0-9][a-z0-9-]{1,40}")


@dataclass(frozen=True, slots=True)
class ScanScope:
    regions: tuple[str, ...]
    resource_types: tuple[str, ...]
    required_permissions: frozenset[str]


class ScopeValidator:
    def __init__(self, registry: ResourceRegistry) -> None:
        self._registry = registry

    def validate(self, context: TenantContext, account: ProviderAccount,
                 regions: Sequence[str] = (), resource_types: Sequence[str] = ()) -> ScanScope:
        """Empty inputs mean: all allowed regions / all registered types for the provider."""
        context.require_tenant(account.tenant_id)
        if not account.enabled:
            raise ScopeError("Provider account is disabled")
        allowed = account.regions or get_provider_config(account.provider).default_regions
        chosen_regions = tuple(dict.fromkeys(regions or allowed))
        for region in chosen_regions:
            if not _REGION.fullmatch(region) or region not in allowed:
                raise ScopeError(f"Region not allowed: {region[:40]!r}")
        keys = tuple(dict.fromkeys(
            resource_types or (s.key for s in self._registry.list_for(account.provider))))
        if not keys:
            raise ScopeError("No resource types to scan")
        permissions: set[str] = set()
        for key in keys:
            spec = self._registry.get(key)
            if spec.provider is not account.provider:
                raise ScopeError(f"Resource type does not match provider: {key}")
            permissions |= spec.required_permissions
        return ScanScope(chosen_regions, keys, frozenset(permissions))
