from asi_core.integrations.history import compare_scans
from asi_core.agents.historical.agent import HistoricalAgent


def scan(scan_id, status, assets, findings):
    return {
        "scan_id": scan_id,
        "status": status,
        "authorization_reference": "grant-1",
        "scope": {"account_id": "123456789012", "regions": ["ap-southeast-2"]},
        "created_at": "2026-12-22T00:00:00+00:00",
        "completed_at": "2026-12-22T00:05:00+00:00",
        "assets": assets,
        "findings": findings,
    }


def test_compare_scans_detects_new_asset_and_finding_using_stable_resource_identity():
    previous = scan(
        "scan-old", "succeeded",
        [{"id": "old-db-id", "provider": "aws", "resource_id": "i-1"}],
        [],
    )
    current = scan(
        "scan-new", "succeeded",
        [
            {"id": "new-db-id", "provider": "aws", "resource_id": "i-1"},
            {"id": "asset-2", "provider": "aws", "resource_id": "i-2"},
        ],
        [{"id": "finding-2", "asset_id": "asset-2", "code": "PUBLIC_INGRESS_CIDR", "severity": "high", "message": "Public ingress observed."}],
    )
    result = compare_scans(current, previous)
    kinds = {event["event_type"] for event in result["events"]}
    assert "asset_added" in kinds
    assert "finding_new" in kinds
    assert result["baseline_scan_id"] == "scan-old"
    historical_result = HistoricalAgent().analyze({"events": result["events"]})
    assert "HISTORY_HIGH_PRIORITY_CHANGE" in {finding.code for finding in historical_result.findings}


def test_partial_current_scan_never_claims_asset_or_finding_removal():
    previous = scan(
        "scan-old", "succeeded",
        [{"id": "old-db-id", "provider": "aws", "resource_id": "i-1"}],
        [{"id": "f1", "asset_id": "old-db-id", "code": "PUBLIC_INGRESS_CIDR", "severity": "high"}],
    )
    current = scan("scan-new", "partial", [], [])
    result = compare_scans(current, previous)
    assert all(event["event_type"] not in {"asset_absent", "finding_absent"} for event in result["events"])


def test_partial_scan_is_never_used_as_historical_baseline():
    previous = scan("scan-old", "partial", [], [])
    current = scan("scan-new", "succeeded", [], [])
    try:
        compare_scans(current, previous)
    except ValueError as exc:
        assert "complete successful" in str(exc)
    else:
        raise AssertionError("partial scan must not be accepted as a historical baseline")


def test_history_comparison_rejects_different_authorization_or_scope():
    previous = scan("scan-old", "succeeded", [], [])
    current = scan("scan-new", "succeeded", [], [])
    current["authorization_reference"] = "different-grant"
    try:
        compare_scans(current, previous)
    except ValueError as exc:
        assert "same authorization" in str(exc)
    else:
        raise AssertionError("cross-authorization history must be rejected")
