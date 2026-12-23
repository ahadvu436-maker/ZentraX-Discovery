

def test_attack_path_analysis_links_authorized_exposure_to_critical_assets():
    scan = sample_scan()
    scan["assets"][1]["evidence"]["observed"]["criticality"] = "critical"
    result = analyze_persisted_scan(scan)
    paths = result["attack_path_analysis"]["paths"]
    assert result["attack_path_analysis"]["status"] == "simulation_only"
    assert len(paths) == 1
    assert paths[0]["entry_node"] == "asset-a"
    assert paths[0]["critical_asset"] == "asset-b"
    assert paths[0]["node_path"] == ["asset-a", "asset-b"]
    assert "collector evidence ref: sg-123" in paths[0]["evidence_refs"]
    assert "do not prove network reachability" in result["attack_path_analysis"]["limitations"]


def test_attack_path_analysis_excludes_unconfirmed_authorization_scope():
    scan = sample_scan()
    scan.pop("authorization_reference")
    scan["assets"][1]["evidence"]["observed"]["criticality"] = "critical"
    result = analyze_persisted_scan(scan)
    assert result["attack_path_analysis"]["paths"] == []
