import pytest
from dependency_engine.mapper import build_dependency_map
from backup_discovery.analyzer import analyze_backup_assets
from risk_analysis.engine import analyze_risks


def test_dependency_map_uses_explicit_ids_and_reports_unresolved():
    result = build_dependency_map([
        {"id": "app", "name": "App", "depends_on": ["db", "missing"]},
        {"id": "db", "type": "database"},
    ])
    assert result["edges"] == [{"source": "app", "target": "db", "relation": "depends_on", "evidence_field": "depends_on"}]
    assert result["unresolved_references"][0]["target"] == "missing"
    assert result["blast_radius"]["db"] == 1


def test_dependency_map_rejects_duplicate_ids():
    with pytest.raises(ValueError):
        build_dependency_map([{"id": "same"}, {"id": "same"}])


def test_backup_analysis_does_not_claim_restore_success():
    result = analyze_backup_assets([
        {"id": "vault-1", "category": "backup", "metadata": {"encrypted": False}},
        {"id": "rp-1", "type": "recovery_point", "metadata": {"status": "FAILED"}},
    ])
    assert result["backup_asset_count"] == 2
    assert result["restore_test_evidence"] == "not_provided"
    assert {item["code"] for item in result["findings"]} == {"BACKUP_ENCRYPTION_NOT_EVIDENCED", "BACKUP_RECOVERY_POINT_UNHEALTHY"}


def test_risk_analysis_requires_explicit_evidence_and_sorts_severity():
    result = analyze_risks([
        {"id": "a", "metadata": {"publicly_accessible": True, "encrypted": False}},
        {"id": "b", "metadata": {"encrypted": None}},
    ])
    assert result["finding_count"] == 2
    assert result["findings"][0]["severity"] == "high"
    assert all(item["evidence"] for item in result["findings"])
