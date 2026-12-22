from asi_core.agents.common import Finding, records, ref, result

class RecoveryAgent:
    """Assess evidence completeness for backup/recovery; never initiates restore."""
    name = "recovery"

    def analyze(self, payload: dict):
        backups = records(payload, "backups")
        backup_findings = records(payload, "findings", maximum=1000)
        findings = []
        for index, backup in enumerate(backups):
            backup_ref = ref(backup, f"backup-{index}")
            if backup.get("restore_tested") is not True:
                findings.append(Finding("RECOVERY_RESTORE_EVIDENCE_MISSING", "high", "Successful restore test not evidenced",
                    "No affirmative restore-test evidence was supplied. This does not prove backups are unusable.",
                    (backup_ref,), "high", "Run an owner-approved restore test in an isolated environment and record integrity results."))
            if backup.get("encrypted") is not True:
                severity = "high" if backup.get("encrypted") is False else "medium"
                findings.append(Finding("RECOVERY_ENCRYPTION_UNCONFIRMED", severity,
                    "Backup encryption is not confirmed", "Encryption status is false or unknown in the supplied record.",
                    (backup_ref,), "high", "Verify encryption at rest, key ownership, rotation and recovery procedures."))
            retention = backup.get("retention_days")
            if not isinstance(retention, (int, float)) or retention <= 0:
                findings.append(Finding("RECOVERY_RETENTION_UNKNOWN", "medium", "Backup retention is unknown or invalid",
                    "A positive retention period was not supplied.", (backup_ref,), "high"))
            if backup.get("immutable") is not True:
                findings.append(Finding("RECOVERY_IMMUTABILITY_UNCONFIRMED", "medium", "Backup immutability is not confirmed",
                    "The record does not affirm that backup copies are immutable or protected from deletion.",
                    (backup_ref,), "medium"))
            rto, rpo = backup.get("measured_rto_minutes"), backup.get("measured_rpo_minutes")
            if not isinstance(rto, (int, float)) or rto < 0 or not isinstance(rpo, (int, float)) or rpo < 0:
                findings.append(Finding("RECOVERY_OBJECTIVES_UNMEASURED", "medium", "RTO/RPO measurements missing",
                    "Recovery time and recovery point objectives require measured exercise evidence, not targets.",
                    (backup_ref,), "high"))
        for index, item in enumerate(backup_findings):
            code = str(item.get("code") or "BACKUP_EVIDENCE_REVIEW")[:120]
            severity = str(item.get("severity") or "info").lower()
            if severity not in {"critical", "high", "medium", "low", "info"}:
                severity = "info"
            evidence = item.get("asset_id") or item.get("id") or f"backup-finding-{index}"
            findings.append(Finding(
                code,
                severity,
                code.replace("_", " ").title(),
                str(item.get("message") or "Persisted backup assessment finding requires owner review."),
                (str(evidence)[:200],),
                "medium",
                "Validate the persisted backup evidence with the service owner; configuration findings do not prove restore failure.",
            ))
        return result(self.name, f"Reviewed {len(backups)} backup records and {len(backup_findings)} persisted backup findings; no restore or mutation was performed.", findings,
                      metrics={"backup_records": len(backups), "persisted_backup_findings": len(backup_findings), "restore_actions": 0})
