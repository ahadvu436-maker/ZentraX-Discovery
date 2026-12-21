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
            plan_rules = metadata.get("backup_plan_rules") or metadata.get("rules") or []
            rule_schedule = any(
                isinstance(rule, dict)
                and (rule.get("schedule_expression") or rule.get("schedule"))
                for rule in plan_rules
            ) if isinstance(plan_rules, list) else False
            schedule_evidence = (
                metadata.get("schedule") or metadata.get("frequency")
                or metadata.get("backup_frequency") or metadata.get("rule")
                or rule_schedule
            )
            if not schedule_evidence:
                findings.append({"asset_id": asset_id, "severity": "medium", "code": "BACKUP_SCHEDULE_NOT_EVIDENCED", "evidence": {"checked_fields": ["schedule", "frequency", "backup_frequency", "rule", "backup_plan_rules"]}, "message": "No backup schedule evidence was found in the collected metadata."})
        encryption_disabled = (
            metadata.get("encrypted") is False
            or metadata.get("is_encrypted") is False
            or (
                metadata.get("encryption") is False
                and not any(metadata.get(key) for key in (
                    "encryption_key", "kms_key_id", "encryption_key_arn"
                ))
            )
        )
        if encryption_disabled:
            findings.append({
                "asset_id": asset_id, "severity": "high",
                "code": "BACKUP_ENCRYPTION_NOT_EVIDENCED",
                "evidence": {
                    "encrypted": metadata.get("encrypted"),
                    "is_encrypted": metadata.get("is_encrypted"),
                    "encryption": metadata.get("encryption"),
                    "encryption_key_arn": metadata.get("encryption_key_arn"),
                    "kms_key_id": metadata.get("kms_key_id"),
                },
                "message": "Collected metadata explicitly indicates backup encryption is disabled.",
            })
        health_status = metadata.get("status") or metadata.get("state")
        if health_status and str(health_status).lower() in {"failed", "error", "expired", "unhealthy"}:
            findings.append({
                "asset_id": asset_id, "severity": "high",
                "code": "BACKUP_RECOVERY_POINT_UNHEALTHY",
                "evidence": {"status": health_status},
                "message": "A collected backup or recovery-point status is unhealthy.",
            })
    return {
        "backup_asset_count": len(backups),
        "findings": findings,
        "restore_test_evidence": "not_provided",
        "rpo_rto_assessment": "not_assessed_without_customer_targets_and_timestamps",
        "limitations": ["Backup configuration does not prove that data can be restored.", "No restore operation is performed.", "Retention and RPO/RTO require provider-specific evidence and customer-defined targets."],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
