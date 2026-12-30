"""Use this instead of default_resource_registry() once providers are wired in."""
from __future__ import annotations

from config.resource_registry import ResourceRegistry
from providers.aws.discovery import SPECS as AWS_SPECS
from providers.azure.discovery import SPECS as AZURE_SPECS
from providers.gcp.discovery import SPECS as GCP_SPECS


def build_resource_registry() -> ResourceRegistry:
    return ResourceRegistry((*AWS_SPECS, *AZURE_SPECS, *GCP_SPECS))
