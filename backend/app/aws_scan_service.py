"""Application service adapter for the limited AWS discovery collector.

This module deliberately does not expose an HTTP endpoint or accept credentials.
The API integration is deferred until tenant-specific authorization and credential
references are implemented.
"""
from __future__ import annotations

from typing import Any

from connectors.aws.collector import AwsDiscoveryCollector, AwsScope


def run_authorized_aws_discovery(
    *,
    account_id: str,
    regions: tuple[str, ...],
    session: Any | None = None,
) -> dict[str, Any]:
    """Run read-only inventory for an explicitly approved AWS account and regions.

    The caller is responsible for verifying written customer authorization and
    resolving credentials from a server-side role/credential provider. Never pass
    cloud credentials through an HTTP request or store them in this result.
    """
    scope = AwsScope(account_id=account_id, regions=regions)
    collector = AwsDiscoveryCollector(scope=scope, session=session)
    result = collector.collect()

    # Keep this adapter's output stable for later persistence/API layers.
    return {
        "provider": result["provider"],
        "account_id": result["account_id"],
        "authorized_regions": result["authorized_regions"],
        "assets": result["assets"],
        "collection_errors": result["collection_errors"],
        "limitations": result["limitations"],
        "read_only": True,
    }
