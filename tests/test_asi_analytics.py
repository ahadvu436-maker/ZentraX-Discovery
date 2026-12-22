from asi_core.analytics import BehavioralAnalytics, AttackPathSimulator


def test_behavioral_analytics_explains_large_deviation():
    baseline = [{"actor_id": "user-1", "action": "read"} for _ in range(10)]
    current = [{"actor_id": "user-1", "action": "delete"} for _ in range(4)]
    report = BehavioralAnalytics().analyze(baseline=baseline, current=current)
    assert report.status == "analysis_only"
    assert len(report.anomalies) == 1
    finding = report.anomalies[0]
    assert finding["action"] == "delete"
    assert finding["baseline_count"] == 0
    assert finding["classification"] == "behavioral_deviation_not_confirmed_threat"
    assert "threshold" in finding and "explanation" in finding


def test_behavioral_analytics_does_not_flag_small_baseline():
    report = BehavioralAnalytics().analyze(
        baseline=[{"actor_id": "u", "action": "read"}],
        current=[{"actor_id": "u", "action": "delete"} for _ in range(20)],
    )
    assert report.anomalies == ()


def test_behavioral_analytics_rejects_malformed_event():
    try:
        BehavioralAnalytics().analyze(baseline=[], current=[{"action": "read"}])
    except ValueError as exc:
        assert "actor_id" in str(exc)
    else:
        raise AssertionError("malformed event was accepted")


def test_attack_path_simulation_finds_exposure_to_critical_asset():
    report = AttackPathSimulator().simulate(
        nodes=[
            {"id": "web", "internet_exposed": True, "evidence_ref": "asset:web"},
            {"id": "api", "evidence_ref": "asset:api"},
            {"id": "db", "critical_asset": True, "evidence_ref": "asset:db"},
        ],
        edges=[{"source": "web", "target": "api"}, {"source": "api", "target": "db"}],
    )
    assert report.status == "simulation_only"
    assert len(report.paths) == 1
    assert report.paths[0]["node_path"] == ["web", "api", "db"]
    assert report.paths[0]["status"] == "simulated_path_requires_validation"


def test_attack_path_simulation_does_not_invent_missing_edges():
    report = AttackPathSimulator().simulate(
        nodes=[{"id": "web", "internet_exposed": True}, {"id": "db", "critical_asset": True}],
        edges=[],
    )
    assert report.paths == ()


def test_attack_path_simulation_rejects_unknown_edge_target():
    try:
        AttackPathSimulator().simulate(nodes=[{"id": "web"}], edges=[{"source": "web", "target": "missing"}])
    except ValueError as exc:
        assert "unknown node" in str(exc)
    else:
        raise AssertionError("invalid graph was accepted")
