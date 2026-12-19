"""Assessment profiles add checks; they never weaken platform controls."""
from __future__ import annotations
from copy import deepcopy

_PROFILES = {
    "small_business": {"label": "Small Business", "checks": ["asset_inventory", "backup_schedule", "backup_encryption", "public_exposure", "audit_logging"], "strictness": "baseline"},
    "medium_business": {"label": "Medium Business", "checks": ["asset_inventory", "dependency_mapping", "backup_schedule", "backup_encryption", "public_exposure", "audit_logging", "recovery_evidence"], "strictness": "standard"},
    "enterprise": {"label": "Enterprise", "checks": ["asset_inventory", "dependency_mapping", "backup_schedule", "backup_encryption", "public_exposure", "audit_logging", "recovery_evidence", "identity_governance", "network_segmentation", "resilience_testing"], "strictness": "advanced"},
    "finance": {"label": "Finance", "checks": ["asset_inventory", "dependency_mapping", "backup_schedule", "backup_encryption", "public_exposure", "audit_logging", "recovery_evidence", "identity_governance", "network_segmentation", "data_residency", "resilience_testing", "change_evidence"], "strictness": "regulated"},
    "healthcare": {"label": "Healthcare", "checks": ["asset_inventory", "dependency_mapping", "backup_schedule", "backup_encryption", "public_exposure", "audit_logging", "recovery_evidence", "identity_governance", "network_segmentation", "data_residency", "sensitive_data_access", "resilience_testing"], "strictness": "regulated"},
    "government": {"label": "Government", "checks": ["asset_inventory", "dependency_mapping", "backup_schedule", "backup_encryption", "public_exposure", "audit_logging", "recovery_evidence", "identity_governance", "network_segmentation", "data_residency", "sovereign_access_control", "change_evidence"], "strictness": "regulated"},
    "critical_infrastructure": {"label": "Critical Infrastructure", "checks": ["asset_inventory", "dependency_mapping", "backup_schedule", "backup_encryption", "public_exposure", "audit_logging", "recovery_evidence", "identity_governance", "network_segmentation", "resilience_testing", "single_point_of_failure", "change_evidence"], "strictness": "critical"},
}


def list_profiles() -> list[dict[str, object]]:
    return [{"id": key, **deepcopy(value)} for key, value in _PROFILES.items()]


def get_profile(profile_id: str) -> dict[str, object]:
    try:
        profile = deepcopy(_PROFILES[profile_id])
    except KeyError as exc:
        raise ValueError(f"unknown industry profile: {profile_id}") from exc
    # Core security controls are mandatory for every profile.
    profile["mandatory_controls"] = ["tenant_isolation", "least_privilege", "explicit_authorization", "audit_logging"]
    return {"id": profile_id, **profile}
