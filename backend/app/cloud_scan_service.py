"""Authorization-gated, read-only dispatch for cloud discovery.

A caller must load a grant from a trusted server-side authorization store and
resolve credentials from a tenant-bound server-side secret/role provider first.
No HTTP route should pass raw credentials or client-supplied grant objects.
"""
from __future__ import annotations

from typing import Any, Protocol

from backend.app.cloud_authorization import (
    CloudAuthorizationGrant,
    CloudAuthorizationError,
    CloudCredentialResolver,
    ResolvedCloudCredential,
    validate_requested_scope,
)
from backend.app.aws_scan_service import run_authorized_aws_discovery
from connectors.azure.collector import AzureDiscoveryCollector, AzureScope
from connectors.gcp.collector import GcpDiscoveryCollector, GcpScope


class CloudAuthorizationRepository(Protocol):
    def get(self, *, tenant_id: str, grant_id: str) -> CloudAuthorizationGrant | None:
        """Load an active grant visible to the authenticated tenant."""
        ...


def run_persisted_authorized_cloud_discovery(
    *,
    tenant_id: str,
    grant_id: str,
    authorization_repository: CloudAuthorizationRepository,
    credential_resolver: CloudCredentialResolver,
    provider: str,
    account_id: str | None = None,
    regions: tuple[str, ...] = (),
    subscription_ids: tuple[str, ...] = (),
    project_ids: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Load a tenant-owned active grant before dispatching read-only discovery.

    The repository must enforce tenant isolation and return only active grants.
    This function deliberately accepts no grant object from an HTTP request.
    """
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise CloudAuthorizationError("An authenticated tenant context is required.")
    if not isinstance(grant_id, str) or not grant_id.strip():
        raise CloudAuthorizationError("A persisted authorization grant ID is required.")

    grant = authorization_repository.get(tenant_id=tenant_id, grant_id=grant_id)
    if grant is None:
        raise CloudAuthorizationError("No active authorization grant exists for this tenant.")
    if not isinstance(grant, CloudAuthorizationGrant):
        raise CloudAuthorizationError("The authorization repository returned an invalid grant.")

    return run_authorized_cloud_discovery(
        tenant_id=tenant_id,
        grant=grant,
        credential_resolver=credential_resolver,
        provider=provider,
        account_id=account_id,
        regions=regions,
        subscription_ids=subscription_ids,
        project_ids=project_ids,
    )


def run_authorized_cloud_discovery(
    *,
    tenant_id: str,
    grant: CloudAuthorizationGrant,
    credential_resolver: CloudCredentialResolver,
    provider: str,
    account_id: str | None = None,
    regions: tuple[str, ...] = (),
    subscription_ids: tuple[str, ...] = (),
    project_ids: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Run inventory only after tenant, grant, exact scope and credential checks."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise CloudAuthorizationError("An authenticated tenant context is required.")
    validate_requested_scope(
        grant,
        provider=provider,
        account_id=account_id,
        regions=regions,
        subscription_ids=subscription_ids,
        project_ids=project_ids,
    )
    if grant.tenant_id != tenant_id:
        raise CloudAuthorizationError("The authorization grant belongs to another tenant.")

    resolved = credential_resolver.resolve(
        tenant_id=tenant_id,
        provider=provider,
        credential_reference=grant.credential_reference,
    )
    if not isinstance(resolved, ResolvedCloudCredential):
        raise CloudAuthorizationError("The credential resolver returned an invalid result.")

    if provider == "aws":
        if resolved.session is None:
            raise CloudAuthorizationError("No server-side AWS session is available for this grant.")
        result = run_authorized_aws_discovery(
            account_id=grant.account_id or "",
            regions=grant.regions,
            session=resolved.session,
        )
    elif provider == "azure":
        if resolved.client is None and resolved.credential is None:
            raise CloudAuthorizationError("No server-side Azure credential is available for this grant.")
        result = AzureDiscoveryCollector(
            AzureScope(grant.subscription_ids),
            client=resolved.client,
            credential=resolved.credential,
        ).collect()
    elif provider == "gcp":
        if resolved.client is None:
            raise CloudAuthorizationError("No server-side GCP client is available for this grant.")
        result = GcpDiscoveryCollector(
            GcpScope(grant.project_ids), client=resolved.client
        ).collect()
    else:
        raise CloudAuthorizationError("Unsupported cloud provider.")

    # Return only opaque authorization metadata, never the credential or resolver object.
    return {
        **result,
        "read_only": True,
        "authorization": {
            "grant_id": grant.grant_id,
            "authorization_reference": grant.authorization_reference,
            "tenant_id": grant.tenant_id,
            "provider": grant.provider,
            "credential_reference": grant.credential_reference,
        },
    }
