from backup_discovery.analyzer import analyze_backup_assets


def test_backup_plan_requires_schedule_expression_not_merely_rule_metadata():
    result = analyze_backup_assets([{
        "id": "plan-1", "type": "backup_plan", "category": "backup_plan",
        "metadata": {"backup_plan_rules": [{"rule_name": "daily"}]},
    }])
    assert any(item["code"] == "BACKUP_SCHEDULE_NOT_EVIDENCED"
               for item in result["findings"])


def test_backup_plan_schedule_expression_is_recognized():
    result = analyze_backup_assets([{
        "id": "plan-1", "type": "backup_plan", "category": "backup_plan",
        "metadata": {"backup_plan_rules": [{
            "rule_name": "daily", "schedule_expression": "cron(0 5 * * ? *)"
        }]},
    }])
    assert not any(item["code"] == "BACKUP_SCHEDULE_NOT_EVIDENCED"
                   for item in result["findings"])


def test_unencrypted_recovery_point_is_reported_and_restore_is_not_claimed():
    result = analyze_backup_assets([{
        "id": "recovery-1", "type": "backup_recovery_point",
        "category": "backup_recovery_point",
        "metadata": {"is_encrypted": False, "status": "COMPLETED"},
    }])
    assert any(item["code"] == "BACKUP_ENCRYPTION_NOT_EVIDENCED"
               for item in result["findings"])
    assert result["restore_test_evidence"] == "not_provided"
    assert result["rpo_rto_assessment"] == "not_assessed_without_customer_targets_and_timestamps"
