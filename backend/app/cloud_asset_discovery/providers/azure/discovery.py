from __future__ import annotations

from typing import Callable

from core.retry_manager import RetryManager
from core.scan_manager import ScanContext, ScanManager
from providers.azure import (azure_sql, load_balancers, managed_disks, network_security_groups,
                             storage_accounts, virtual_machines, virtual_networks)
from providers.azure.connector import AzureReader, default_azure_client
from providers.common.rest import JsonClient
from providers.common.scanner import ResourceScanner

DEFINITIONS = tuple(d for m in (virtual_machines, managed_disks, storage_accounts,
                                virtual_networks, network_security_groups, load_balancers,
                                azure_sql) for d in m.DEFINITIONS)
SPECS = tuple(d.spec for d in DEFINITIONS)


def register_azure_scanners(manager: ScanManager, retry: RetryManager,
                            client_factory: Callable[[ScanContext], JsonClient]
                            = default_azure_client) -> None:
    for definition in DEFINITIONS:
        manager.register(ResourceScanner(
            definition, lambda ctx: AzureReader(client_factory(ctx), retry, ctx)))
