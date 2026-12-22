from asi_core.threat_intel import ThreatIntelligenceMatcher


def test_matches_domain_ip_and_sha256_with_evidence():
    report = ThreatIntelligenceMatcher().analyze(
        indicators=[
            {"type": "domain", "value": "BAD.example", "source": "test-feed", "confidence": "high", "evidence_ref": "feed:1"},
            {"type": "ipv4", "value": "203.0.113.9"},
            {"type": "sha256", "value": "a" * 64},
        ],
        events=[{"event_id": "evt-1", "domain": "bad.example", "ip": "203.0.113.9", "file_sha256": "A" * 64, "evidence_ref": "log:1"}],
    )
    assert report.status == "analysis_only"
    assert len(report.matches) == 3
    assert all(m["classification"] == "threat_intel_match_requires_validation" for m in report.matches)
    assert any(m["indicator_evidence_ref"] == "feed:1" for m in report.matches)


def test_does_not_match_partial_or_unrelated_observables():
    report = ThreatIntelligenceMatcher().analyze(
        indicators=[{"type": "domain", "value": "bad.example"}],
        events=[{"event_id": "evt", "domain": "notbad.example"}],
    )
    assert report.matches == ()


def test_rejects_invalid_indicator_and_unsupported_type():
    matcher = ThreatIntelligenceMatcher()
    for indicator in [{"type": "sha256", "value": "abc"}, {"type": "cve", "value": "CVE-2026-0001"}]:
        try:
            matcher.analyze(indicators=[indicator], events=[])
        except ValueError:
            pass
        else:
            raise AssertionError("invalid indicator was accepted")


def test_url_indicator_rejects_credentials_and_non_http_scheme():
    matcher = ThreatIntelligenceMatcher()
    for value in ["ftp://bad.example/file", "https://user:pass@bad.example/path"]:
        try:
            matcher.analyze(indicators=[{"type": "url", "value": value}], events=[])
        except ValueError:
            pass
        else:
            raise AssertionError("unsafe URL indicator was accepted")


def test_rejects_unbounded_batches():
    try:
        ThreatIntelligenceMatcher().analyze(indicators=[], events=[{}] * 5001)
    except ValueError as exc:
        assert "5000" in str(exc)
    else:
        raise AssertionError("oversized event batch was accepted")
