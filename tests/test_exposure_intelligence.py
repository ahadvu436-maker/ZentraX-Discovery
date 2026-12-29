from exposure_intelligence.internet import analyze_internet_exposure
from exposure_intelligence.historical import build_exposure_timeline


def test_internet_exposure_requires_timestamp_and_source_and_is_not_a_vulnerability_verdict():
    result = analyze_internet_exposure([
        {
            "domain": "example.com",
            "ip": "8.8.8.8",
            "port": 443,
            "observed_at": "2026-01-01T00:00:00Z",
            "evidence_source": "customer-cmdb",
        },
        {"domain": "bad.example", "ip": "8.8.4.4"},
        {
            "domain": "private.example",
            "ip": "10.0.0.1",
            "observed_at": "2026-01-01T00:00:00Z",
            "evidence_source": "dns-export",
        },
    ])
    assert result["asset_count"] == 2
    assert result["public_endpoint_count"] == 1
    assert result["findings"][0]["severity"] == "info"
    assert "not itself proof" in result["findings"][0]["message"]


def test_historical_timeline_does_not_infer_creation_or_continuous_exposure():
    result = build_exposure_timeline([
        {
            "asset_id": "asset-1",
            "observed_at": "2026-01-01T00:00:00Z",
            "exposure_state": "exposed",
            "evidence_source": "snapshot-a",
        },
        {
            "asset_id": "asset-1",
            "observed_at": "2026-01-03T00:00:00Z",
            "exposure_state": "exposed",
            "evidence_source": "snapshot-b",
        },
    ])
    item = result["timelines"][0]
    assert item["first_observed_at"].startswith("2026-01-01")
    assert item["exposed_observation_span_seconds"] == 172800
    assert item["continuous_exposure_proven"] is False
    assert item["history_boundary"] == "bounded_by_available_evidence"


def test_historical_rejects_timezone_naive_and_missing_source_rows():
    result = build_exposure_timeline([
        {
            "asset_id": "a",
            "observed_at": "2026-01-01T00:00:00",
            "evidence_source": "x",
        },
        {"asset_id": "b", "observed_at": "2026-01-01T00:00:00Z"},
    ])
    assert result["asset_count"] == 0
    assert result["rejected_observation_count"] == 2
