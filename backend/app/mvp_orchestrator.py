"""Unified, evidence-preserving MVP discovery orchestration.

This service composes the existing provider collectors, dependency mapper,
backup analyzer and risk engine. It is synchronous by design for now; durable
job scheduling and API persistence are separate integration steps.
"""
from __future__ import annotations

from typing import Any

from backend.app.auth.authorization_store import verify_registered_authorization
from backend.app.cloud_scan_service import run_authorized_cloud_discovery
from backup_discovery.analyzer import analyze_backup_assets
from dependency_engine.mapper import build_dependency_map
from risk_analysis.engine import analyze_risks


SUPPORTED_PROVIDERS = {"aws", "azure", "gcp"}


def _normalize_assets(provider_result: dict[str, Any]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for raw in provider_result.get("assets", []):
        if not isinstance(raw, dict):
            continue
        resource_id = raw.get("resource_id") or raw.get("id")
        if not isinstance(resource_id, str) or not resource_id.strip():
            # Do not invent a stable identity for a resource lacking provider evidence.
            continue
        observed = raw.get("observed")
        metadata = dict(observed) if isinstance(observed, dict) else {}
        normalized.append({
            "id": resource_id,
            "resource_id": resource_id,
            "name": str(raw.get("name") or resource_id),
            "type": str(raw.get("asset_type") or "cloud_resource"),
            "asset_type": str(raw.get("asset_type") or "cloud_resource"),
            "provider": str(raw.get("provider") or provider_result.get("provider") or "unknown"),
            "region": raw.get("region"),
            "metadata": metadata,
            # Dependency mapping consumes only explicit provider resource identifiers.
            **{key: value for key, value in metadata.items()
               if key in {"depends_on", "dependency_ids", "attached_to", "network_id",
                          "subnet_id", "vpc_id", "security_group_ids", "backup_vault_id",
                          "backup_plan_id", "source_resource_id"}},
            "evidence": {
                "source": raw.get("evidence_source", "provider-collector"),
                "observed": metadata,
            },
        })
    return normalized


def run_unified_discovery(
    *,
    provider: str,
    tenant_id: str,
    authorization_reference: str,
    account_id: str | None = None,
    regions: tuple[str, ...] = (),
    subscription_ids: tuple[str, ...] = (),
    project_ids: tuple[str, ...] = (),
    aws_session: Any | None = None,
    azure_client: Any | None = None,
    azure_credential: Any | None = None,
    gcp_client: Any | None = None,
) -> dict[str, Any]:
    """Run one explicitly scoped read-only provider scan and compose MVP analyses.

    Authorization is loaded from the tenant-scoped PostgreSQL registry and
    verified before any provider collector is invoked. Credentials are resolved
    server-side; no credential is accepted in this function's public request
    contract or returned payload. The registry row must originate from a trusted
    onboarding process that independently verifies the customer approval.
    """
    normalized_provider = provider.strip().lower() if isinstance(provider, str) else ""
    if normalized_provider not in SUPPORTED_PROVIDERS:
        raise ValueError("Unsupported provider. Choose aws, azure or gcp.")
    if not isinstance(authorization_reference, str) or not authorization_reference.strip():
        raise ValueError("A customer authorization reference is required.")

    if normalized_provider == "aws":
        requested_scope = (account_id, *regions) if account_id else ()
    elif normalized_provider == "azure":
        requested_scope = tuple(subscription_ids)
    else:
        requested_scope = tuple(project_ids)

    # Fail closed before contacting a cloud provider if tenant authorization is absent.
    verify_registered_authorization(
        tenant_id=tenant_id,
        reference=authorization_reference,
        provider=normalized_provider,
        requested_scope=requested_scope,
    )

    provider_result = run_authorized_cloud_discovery(
        provider=normalized_provider,
        account_id=account_id,
        regions=regions,
        subscription_ids=subscription_ids,
        project_ids=project_ids,
        aws_session=aws_session,
        azure_client=azure_client,
        azure_credential=azure_credential,
        gcp_client=gcp_client,
    )
    assets = _normalize_assets(provider_result)
    dependencies = build_dependency_map(assets)
    backup = analyze_backup_assets(assets)
    risks = analyze_risks(assets, dependencies, backup)

    errors = provider_result.get("collection_errors", [])
    status = "partial" if errors else "completed"
    return {
        "status": status,
        "provider": normalized_provider,
        "authorization_reference": authorization_reference,
        "read_only": True,
        "asset_count": len(assets),
        "assets": assets,
        "dependencies": dependencies,
        "backup_analysis": backup,
        "risk_analysis": risks,
        "collection_errors": errors,
        "provider_limitations": provider_result.get("limitations", []),
        "evidence_policy": (
            "Findings are based only on returned provider evidence. "
            "Missing records or findings do not prove absence of risk."
        ),
    }
