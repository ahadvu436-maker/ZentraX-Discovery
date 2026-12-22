from asi_core.integrations.discovery import analyze_persisted_scan, build_scan_tasks


def sample_scan():
    return {
        "scan_id": "scan-123",
        "status": "succeeded",
        "authorization_reference": "grant-1",
        "scope": {"account_id": "123456789012", "regions": ["ap-southeast-2"]},
        "created_at": "2026-12-22T00:00:00+00:00",
        "completed_at": "2026-12-22T00:05:00+00:00",
        "backup_analysis": {"findings": [{"asset_id": "asset-b", "severity": "high", "code": "BACKUP_SCHEDULE_NOT_EVIDENCED", "message": "No schedule evidence."}]},
        "assets": [
            {
                "id": "asset-a",
                "provider": "aws",
                "resource_id": "i-123",
                "asset_type": "ec2_instance",
                "name": "web",
                "region": "ap-southeast-2",
                "evidence": {
                    "observed": {
                        "criticality": "high",
                        "owner": "platform",
                        "exposure_observations": [
                            {
                                "id": "exp-1",
                                "exposure_type": "public_admin",
                                "evidence": "collector evidence ref: sg-123",
                            }
                        ],
                    }
                },
            },
            {
                "id": "asset-b",
                "provider": "aws",
                "resource_id": "sg-123",
                "asset_type": "security_group",
                "name": "web-sg",
                "region": "ap-southeast-2",
                "evidence": {"observed": {}},
            },
        ],
        "dependencies": [
            {
                "source_asset_id": "asset-a",
                "target_asset_id": "asset-b",
                "relation": "network",
            }
        ],
        "findings": [
            {
                "id": "finding-1",
                "severity": "high",
                "code": "PUBLIC_ADMIN_PORT_EXPOSED",
                "message": "An administrative port is publicly exposed.",
            }
        ],
    }


def test_build_scan_tasks_maps_all_six_discovery_specialists():
    tasks = build_scan_tasks(sample_scan())
    assert set(tasks) == {
        "infrastructure",
        "exposure",
        "historical",
        "risk",
        "dependency",
        "recovery",
    }
    assert len(tasks["infrastructure"]["assets"]) == 2
    assert tasks["dependency"]["edges"][0]["source_asset_id"] == "asset-a"
    assert tasks["risk"]["findings"][0]["code"] == "PUBLIC_ADMIN_PORT_EXPOSED"
    assert len(tasks["exposure"]["observations"]) == 2
    assert all(item["in_authorized_scope"] is True for item in tasks["exposure"]["observations"])
    assert tasks["recovery"]["findings"][0]["code"] == "BACKUP_SCHEDULE_NOT_EVIDENCED"
    assert tasks["historical"]["events"] == []


def test_analyze_persisted_scan_runs_all_specialists_without_mutation():
    result = analyze_persisted_scan(sample_scan())
    assert result["status"] == "analysis_only"
    assert result["scan_id"] == "scan-123"
    assert {item["agent"] for item in result["results"]} == {
        "infrastructure",
        "exposure",
        "historical",
        "risk",
        "dependency",
        "recovery",
    }
    assert any(
        finding["code"] == "EXPOSURE_REVIEW_REQUIRED"
        for item in result["results"]
        for finding in item["findings"]
    )
    assert any("No network scan" in item for item in result["limitations"])
    assert result["historical_comparison"]["baseline_scan_id"] is None


def test_scan_task_builder_rejects_incomplete_persisted_records():
    try:
        build_scan_tasks({"scan_id": "scan-123"})
    except ValueError as exc:
        assert "incomplete" in str(exc)
    else:
        raise AssertionError("incomplete scan evidence must be rejected")
