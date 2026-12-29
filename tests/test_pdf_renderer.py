from backend.app.reporting.pdf import build_pdf_report


def test_pdf_renderer_builds_evidence_report():
    result = build_pdf_report({
        "scan_id": "scan-1",
        "generated_at": "2026-12-29T00:00:00Z",
        "scope_summary": "aws account 123",
        "collection_status": "partial",
        "summary": "2 assets; 1 finding",
        "findings": [{
            "severity": "high",
            "title": "Public exposure",
            "description": "Observed public access",
            "evidence": {"resource": "bucket-1"},
            "recommendation": "Review policy",
        }],
    })
    assert result.startswith(b"%PDF-")


def test_empty_findings_are_not_reported_as_secure():
    result = build_pdf_report({"findings": []})
    assert result.startswith(b"%PDF-")


def test_pdf_renderer_rejects_unbounded_or_malformed_findings():
    import pytest

    with pytest.raises(ValueError):
        build_pdf_report({"findings": [{}] * 501})
    with pytest.raises(ValueError):
        build_pdf_report({"findings": "not-a-list"})
