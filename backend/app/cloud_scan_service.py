"""Unified read-only dispatch for explicitly authorized cloud discovery scopes.

This service adapter deliberately does not expose credentials or create an HTTP route.
The caller must verify written customer authorization and resolve provider identities
server-side before invoking it.
"""
from __future__ import annotations

from typing import Any

from backend.app.aws_scan_service import run_authorized_aws_discovery
from connectors.azure.collector import AzureDiscoveryCollector, AzureScope
from connectors.gcp.collector import GcpDiscoveryCollector, GcpScope


def run_authorized_cloud_discovery(
    *,
    provider: str,
    account_id: str | None = None,
    regions: tuple[str, ...] = (),
    subscription_ids: tuple[str, ...] = (),
    project_ids: tuple[str, ...] = (),
    aws_session: Any | None = None,
    azure_client: Any | None = None,
    azure_credential: Any | None = None,
    gcp_client: Any | None = None,
) -> dict[str, Any]:
    """Dispatch to one provider collector using only its explicit authorized scope."""
    normalized = provider.strip().lower() if isinstance(provider, str) else ""
    if normalized == "aws":
        if subscription_ids or project_ids or not account_id:
            raise ValueError("AWS requires account_id and regions only.")
        result = run_authorized_aws_discovery(
            account_id=account_id, regions=regions, session=aws_session
        )
    elif normalized == "azure":
        if account_id or regions or project_ids or not subscription_ids:
            raise ValueError("Azure requires subscription_ids only.")
        result = AzureDiscoveryCollector(
            AzureScope(subscription_ids), client=azure_client,
            credential=azure_credential,
        ).collect()
    elif normalized == "gcp":
        if account_id or regions or subscription_ids or not project_ids:
            raise ValueError("GCP requires project_ids only.")
        result = GcpDiscoveryCollector(
            GcpScope(project_ids), client=gcp_client
        ).collect()
    else:
        raise ValueError("Unsupported cloud provider. Choose aws, azure or gcp.")

    return {**result, "read_only": True}
