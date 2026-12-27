"""Read-only Google Cloud Asset Inventory connector.

Requires explicit project IDs and Cloud Asset API search permission. Uses ADC
(Application Default Credentials) unless a client is injected for tests.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from connectors.provider_timeouts import (
    ProviderTimeoutSettings,
    gcp_retry_policy,
    safe_provider_failure,
)

try:
    from google.cloud import asset_v1
    from google.protobuf.json_format import MessageToDict
except ImportError:  # Optional provider dependency.
    asset_v1 = MessageToDict = None


@dataclass(frozen=True)
class GcpScope:
    project_ids: tuple[str, ...]

    def validate(self) -> None:
        if not self.project_ids or len(self.project_ids) > 100:
            raise ValueError("Provide between 1 and 100 explicitly authorized GCP projects.")
        for project in self.project_ids:
            # Google Cloud project IDs are 6-30 chars, start with a lowercase
            # letter, contain only lowercase letters/digits/hyphens, and end
            # with a letter or digit. Validate before making any API request.
            if (
                not isinstance(project, str)
                or not 6 <= len(project) <= 30
                or not ("a" <= project[0] <= "z")
                or not ("a" <= project[-1] <= "z" or "0" <= project[-1] <= "9")
                or any(not ("a" <= ch <= "z" or "0" <= ch <= "9" or ch == "-")
                       for ch in project)
            ):
                raise ValueError("Invalid GCP project ID in authorized scope.")
        if len(set(self.project_ids)) != len(self.project_ids):
            raise ValueError("Duplicate GCP project IDs are not allowed.")


class GcpDiscoveryCollector:
    def __init__(
        self,
        scope: GcpScope,
        client: Any | None = None,
        timeouts: ProviderTimeoutSettings | None = None,
    ):
        scope.validate()
        if client is None:
            if asset_v1 is None:
                raise RuntimeError("Install requirements-cloud.txt to use the GCP connector.")
            client = asset_v1.AssetServiceClient()
        self.scope, self.client = scope, client
        self.timeouts = timeouts or ProviderTimeoutSettings.from_env()

    def collect(self) -> dict[str, Any]:
        assets: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for project_id in self.scope.project_ids:
            try:
                request = {
                    "scope": f"projects/{project_id}",
                    "query": "",
                    "asset_types": [],
                }
                for item in self.client.search_all_resources(
                    request=request,
                    retry=gcp_retry_policy(self.timeouts),
                    timeout=self.timeouts.request_timeout_seconds,
                ):
                    asset_type = str(getattr(item, "asset_type", "unknown"))
                    name = str(getattr(item, "name", ""))
                    additional = getattr(item, "additional_attributes", {})
                    if not isinstance(additional, dict) and MessageToDict is not None:
                        try:
                            additional = MessageToDict(additional, preserving_proto_field_name=True)
                        except Exception:
                            additional = {}
                    if not isinstance(additional, dict):
                        additional = {}
                    assets.append({
                        "provider": "gcp",
                        "asset_type": _asset_type(asset_type),
                        "resource_id": name,
                        "name": str(getattr(item, "display_name", "") or name),
                        "region": str(getattr(item, "location", "") or "global"),
                        "project_id": project_id,
                        "observed": {
                            "asset_type": asset_type,
                            "state": str(getattr(item, "state", "")),
                            "additional_attributes": additional,
                            "references": _extract_references(additional),
                            "ip_permissions": _normalized_firewall_rules(additional),
                        },
                        "evidence_source": "cloudasset.search_all_resources",
                    })
            except Exception as exc:
                errors.append({
                    "service": "cloud_asset_inventory",
                    "project_id": project_id,
                    **safe_provider_failure(exc),
                })
        return {
            "provider": "gcp",
            "authorized_projects": list(self.scope.project_ids),
            "assets": assets,
            "collection_errors": errors,
            "limitations": [
                "Read-only Cloud Asset Inventory search; no resources are changed.",
                "Coverage depends on enabled APIs, asset types indexed by Cloud Asset Inventory and IAM visibility.",
                "Backup-related assets are discovered only when indexed and visible; this is not a restore test.",
                "Collection errors or missing records do not prove resource absence.",
            ],
        }




_REFERENCE_KEYS = {
    "network", "subnetwork", "sourceinstance", "targetinstance",
    "attacheddisk", "disk", "networkurl", "subnetworkurl",
    "backupvault", "backupplan", "sourceresource",
}


def _canonical_reference(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    prefix = "https://www.googleapis.com/compute/v1/"
    if value.startswith(prefix):
        return "//compute.googleapis.com/" + value[len(prefix):]
    if value.startswith("//") and ".googleapis.com/" in value:
        return value
    return None


def _extract_references(attributes: Any) -> list[str]:
    """Extract only explicit provider resource links from known reference fields."""
    found: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                normalized_key = "".join(char for char in str(key).lower() if char.isalnum())
                if normalized_key in _REFERENCE_KEYS:
                    if isinstance(child, list):
                        for item in child:
                            reference = _canonical_reference(item)
                            if reference:
                                found.add(reference)
                    else:
                        reference = _canonical_reference(child)
                        if reference:
                            found.add(reference)
                if isinstance(child, (dict, list)):
                    walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(attributes)
    return sorted(found)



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


def _normalized_firewall_rules(attributes: dict[str, Any]) -> list[dict[str, Any]]:
    if str(attributes.get("direction", "INGRESS")).upper() != "INGRESS":
        return []
    source_ranges = attributes.get("sourceRanges") or attributes.get("source_ranges") or []
    allowed = attributes.get("allowed") or []
    if not isinstance(source_ranges, list) or not isinstance(allowed, list):
        return []
    normalized: list[dict[str, Any]] = []
    for rule in allowed:
        if not isinstance(rule, dict):
            continue
        ports = rule.get("ports")
        if not isinstance(ports, list) or not ports:
            ports = [None]
        for port in ports:
            start, end = _port_range(port)
            normalized.append({
                "source_ranges": [str(value) for value in source_ranges if value],
                "protocol": str(rule.get("IPProtocol") or rule.get("ip_protocol") or "all").lower(),
                "from_port": start,
                "to_port": end,
            })
    return normalized


def _asset_type(value: str) -> str:
    normalized = value.lower()
    if "backup" in normalized or "restore" in normalized:
        return "backup_configuration"
    if "compute.googleapis.com/instance" in normalized:
        return "compute_instance"
    if "compute.googleapis.com/disk" in normalized:
        return "block_storage_volume"
    if "compute.googleapis.com/network" in normalized:
        return "virtual_network"
    if "compute.googleapis.com/subnetwork" in normalized:
        return "network_subnet"
    if "compute.googleapis.com/firewall" in normalized:
        return "network_security_group"
    if "sqladmin.googleapis.com/instance" in normalized:
        return "database_instance"
    if "storage.googleapis.com/bucket" in normalized:
        return "storage_bucket"
    return "cloud_resource"
