from asi_core.integrations.discovery import analyze_persisted_scan


def sample_scan():
    return {
        "scan_id": "scan-attack-path",
        "status": "succeeded",
        "authorization_reference": "grant-1",
        "scope": {"account_id": "123456789012", "regions": ["ap-southeast-2"]},
        "assets": [
            {
                "id": "internet-entry",
                "provider": "aws",
                "name": "public-admin",
                "region": "ap-southeast-2",
                "asset_type": "ec2_instance",
                "evidence": {
                    "evidence_source": "inventory:asset-a",
                    "observed": {
                        "criticality": "high",
                        "exposure_observations": [{
                            "id": "exposure-1",
                            "exposure_type": "public_admin",
                            "evidence": "cloudtrail:security-group-rule-1",
                        }],
                    },
                },
            },
            {
                "id": "critical-database",
                "provider": "aws",
                "name": "customer-db",
                "region": "ap-southeast-2",
                "asset_type": "database",
                "evidence": {
                    "evidence_source": "inventory:asset-b",
                    "observed": {"criticality": "critical"},
                },
            },
        ],
        "dependencies": [{
            "source_asset_id": "internet-entry",
            "target_asset_id": "critical-database",
            "relation": "network",
        }],
        "findings": [],
    }


def test_attack_path_analysis_links_authorized_exposure_to_critical_assets():
    result = analyze_persisted_scan(sample_scan())
    paths = result["attack_path_analysis"]["paths"]
    assert result["attack_path_analysis"]["status"] == "simulation_only"
    assert len(paths) == 1
    assert paths[0]["entry_node"] == "internet-entry"
    assert paths[0]["critical_asset"] == "critical-database"
    assert paths[0]["node_path"] == ["internet-entry", "critical-database"]
    assert "cloudtrail:security-group-rule-1" in paths[0]["evidence_refs"]
    assert any("do not prove network reachability" in item for item in result["attack_path_analysis"]["limitations"])


def test_attack_path_analysis_excludes_unconfirmed_authorization_scope():
    scan = sample_scan()
    scan.pop("authorization_reference")
    result = analyze_persisted_scan(scan)
    assert result["attack_path_analysis"]["paths"] == []
