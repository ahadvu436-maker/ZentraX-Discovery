from __future__ import annotations

from typing import Callable

from core.retry_manager import RetryManager
from core.scan_manager import ScanContext, ScanManager
from providers.common.rest import JsonClient
from providers.common.scanner import ResourceScanner
from providers.gcp import (cloud_sql, cloud_storage, compute_engine, firewall_rules,
                           load_balancers, networks, persistent_disks)
from providers.gcp.connector import GcpReader, default_gcp_client

DEFINITIONS = tuple(d for m in (compute_engine, persistent_disks, cloud_storage, networks,
                                firewall_rules, load_balancers, cloud_sql)
                    for d in m.DEFINITIONS)
SPECS = tuple(d.spec for d in DEFINITIONS)


def register_gcp_scanners(manager: ScanManager, retry: RetryManager,
                          client_factory: Callable[[ScanContext], JsonClient]
                          = default_gcp_client) -> None:
    for definition in DEFINITIONS:
        manager.register(ResourceScanner(
            definition, lambda ctx: GcpReader(client_factory(ctx), retry, ctx)))
