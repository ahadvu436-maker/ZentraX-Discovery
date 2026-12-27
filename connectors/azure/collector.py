"""Read-only Azure Resource Graph inventory connector.

Uses Azure's default credential chain unless a credential is injected. The caller
must provide explicit, customer-authorized subscription IDs. No write APIs are used.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from uuid import UUID

from connectors.provider_timeouts import (
    ProviderTimeoutSettings,
    safe_provider_failure,
)

try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.resourcegraph import ResourceGraphClient
    from azure.mgmt.resourcegraph.models import QueryRequest
except ImportError:  # Optional provider dependency.
    DefaultAzureCredential = ResourceGraphClient = QueryRequest = None


@dataclass(frozen=True)
class AzureScope:
    subscription_ids: tuple[str, ...]

    def validate(self) -> None:
        if not self.subscription_ids or len(self.subscription_ids) > 100:
            raise ValueError("Provide between 1 and 100 explicitly authorized Azure subscriptions.")
        normalized = []
        for value in self.subscription_ids:
            try:
                normalized.append(str(UUID(value)))
            except (ValueError, TypeError, AttributeError):
                raise ValueError("Azure subscription IDs must be UUIDs.") from None
        if len(set(normalized)) != len(normalized):
            raise ValueError("Duplicate Azure subscription IDs are not allowed.")


class AzureDiscoveryCollector:
    def __init__(
        self,
        scope: AzureScope,
        client: Any | None = None,
        credential: Any | None = None,
        timeouts: ProviderTimeoutSettings | None = None,
    ):
        scope.validate()
        if client is None:
            if ResourceGraphClient is None:
                raise RuntimeError("Install requirements-cloud.txt to use the Azure connector.")
            credential = credential or DefaultAzureCredential()
            client = ResourceGraphClient(credential)
        self.scope, self.client = scope, client
        self.timeouts = timeouts or ProviderTimeoutSettings.from_env()

    def collect(self) -> dict[str, Any]:
        query = (
            "Resources | project id, name, type, location, subscriptionId, resourceGroup, "
            "kind, sku, properties | order by id asc"
        )
        assets: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        skip_token = None
        try:
            while True:
                options = {"$top": 1000}
                if skip_token:
                    options["$skipToken"] = skip_token
                request = QueryRequest(
                    subscriptions=list(self.scope.subscription_ids),
                    query=query,
                    options=options,
                )
                response = self.client.resources(
                    request,
                    connection_timeout=self.timeouts.connection_timeout_seconds,
                    read_timeout=self.timeouts.request_timeout_seconds,
                )
                rows = response.data or []
                for row in rows:
                    row = dict(row)
                    resource_id = str(row.get("id", ""))
                    resource_type = str(row.get("type", "unknown")).lower()
                    props = row.get("properties") or {}
                    if not isinstance(props, dict):
                        props = {}
                    observed = {
                        "resource_type": row.get("type"),
                        "resource_group": row.get("resourceGroup"),
                        "kind": row.get("kind"),
                        "sku": row.get("sku"),
                        "provisioning_state": props.get("provisioningState"),
                        "references": _references(props),
                        "ip_permissions": _normalized_security_rules(props),
                    }
                    assets.append({
                        "provider": "azure",
                        "asset_type": _asset_type(resource_type),
                        "resource_id": resource_id,
                        "name": row.get("name", resource_id),
                        "region": row.get("location") or "global",
                        "subscription_id": row.get("subscriptionId"),
                        "observed": observed,
                        "evidence_source": "azure.resource_graph.Resources",
                    })
                skip_token = getattr(response, "skip_token", None)
                if not skip_token:
                    break
        except Exception as exc:
            errors.append({
                "service": "azure_resource_graph", **safe_provider_failure(exc)
            })
        return {
            "provider": "azure",
            "authorized_subscriptions": list(self.scope.subscription_ids),
            "assets": assets,
            "collection_errors": errors,
            "limitations": [
                "Read-only Azure Resource Graph inventory; no resource changes are made.",
                "Coverage is limited to resources visible to the identity and returned by Resource Graph.",
                "Backup-related resource records are configuration evidence, not proof of recoverability.",
                "Collection errors or missing records do not prove resource absence.",
            ],
        }



def _port_range(value: Any) -> tuple[int | None, int | None]:
    if value in (None, "", "*"):
        return None, None
    text = str(value).strip()
    try:
        if "-" in text:
            start, end = text.split("-", 1)
            return int(start), int(end)
        port = int(text)
        return port, port
    except (TypeError, ValueError):
        return None, None


def _normalized_security_rules(properties: dict[str, Any]) -> list[dict[str, Any]]:
    rules = properties.get("securityRules")
    if not isinstance(rules, list):
        return []
    normalized: list[dict[str, Any]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if str(rule.get("direction", "")).lower() != "inbound":
            continue
        if str(rule.get("access", "")).lower() != "allow":
            continue
        sources = rule.get("sourceAddressPrefixes")
        if not isinstance(sources, list):
            sources = [rule.get("sourceAddressPrefix")]
        ports = rule.get("destinationPortRanges")
        if not isinstance(ports, list):
            ports = [rule.get("destinationPortRange")]
        for port in ports:
            start, end = _port_range(port)
            normalized.append({
                "source_ranges": [str(source) for source in sources if source],
                "protocol": str(rule.get("protocol") or "*").lower(),
                "from_port": start,
                "to_port": end,
            })
    return normalized


def _asset_type(resource_type: str) -> str:
    if "backup" in resource_type or "recoveryservices" in resource_type:
        return "backup_configuration"
    if "/virtualmachines" in resource_type:
        return "compute_instance"
    if "/disks" in resource_type:
        return "block_storage_volume"
    if "/virtualnetworks" in resource_type:
        return "virtual_network"
    if "/subnets" in resource_type:
        return "network_subnet"
    if "/networksecuritygroups" in resource_type:
        return "network_security_group"
    if "/servers" in resource_type or "/databases" in resource_type:
        return "database_instance"
    if "/storageaccounts" in resource_type:
        return "storage_account"
    return "cloud_resource"


def _references(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for item in value.values():
            found.extend(_references(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_references(item))
    elif isinstance(value, str) and value.startswith("/subscriptions/"):
        found.append(value)
    return sorted(set(found))
