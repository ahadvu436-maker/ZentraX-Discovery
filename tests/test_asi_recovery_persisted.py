from asi_core.agents.recovery.agent import RecoveryAgent


def test_recovery_specialist_includes_persisted_backup_analyzer_findings():
    result = RecoveryAgent().analyze({
        "backups": [],
        "findings": [{
            "asset_id": "asset-vault",
            "severity": "high",
            "code": "BACKUP_ENCRYPTION_NOT_EVIDENCED",
            "message": "Collected metadata explicitly indicates backup encryption is disabled.",
        }],
    })
    assert result.metrics["persisted_backup_findings"] == 1
    assert "BACKUP_ENCRYPTION_NOT_EVIDENCED" in {item.code for item in result.findings}
