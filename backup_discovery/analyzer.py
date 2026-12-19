"""Deterministic backup posture checks; configuration is not restore evidence."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any, Iterable


def analyze_backup_assets(assets: Iterable[dict[str, Any]]) -> dict[str, Any]:
    records = [dict(item) for item in assets]
    backups = [item for item in records if str(item.get("category", item.get("type", ""))).lower() in {"backup", "backup_plan", "backup-vault", "backup_vault", "recovery_point", "recovery-point"} or "backup" in str(item.get("type", "")).lower()]
    findings: list[dict[str, Any]] = []
    for item in backups:
        asset_id = str(item.get("id") or item.get("resource_id") or item.get("name") or "unknown")
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else item
        if str(item.get("category", "")).lower() in {"backup_plan", "backup-plan"} or "plan" in str(item.get("type", "")).lower():
            if not any(metadata.get(key) for key in ("schedule", "frequency", "backup_frequency", "rule")):
                findings.append({"asset_id": asset_id, "severity": "medium", "code": "BACKUP_SCHEDULE_NOT_EVIDENCED", "evidence": {"checked_fields": ["schedule", "frequency", "backup_frequency", "rule"]}, "message": "No backup schedule evidence was found in the collected metadata."})
        if metadata.get("encrypted") is False or (metadata.get("encryption_key") is None and metadata.get("kms_key_id") is None and metadata.get("encryption") is False):
            findings.append({"asset_id": asset_id, "severity": "high", "code": "BACKUP_ENCRYPTION_NOT_EVIDENCED", "evidence": {"encrypted": False}, "message": "Collected metadata explicitly indicates backup encryption is disabled."})
        if metadata.get("status") and str(metadata["status"]).lower() in {"failed", "error", "expired"}:
            findings.append({"asset_id": asset_id, "severity": "high", "code": "BACKUP_RECOVERY_POINT_UNHEALTHY", "evidence": {"status": metadata["status"]}, "message": "A collected recovery-point status is unhealthy."})
    return {
        "backup_asset_count": len(backups),
        "findings": findings,
        "restore_test_evidence": "not_provided",
        "rpo_rto_assessment": "not_assessed_without_customer_targets_and_timestamps",
        "limitations": ["Backup configuration does not prove that data can be restored.", "No restore operation is performed.", "Retention and RPO/RTO require provider-specific evidence and customer-defined targets."],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
