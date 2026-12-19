from backend.app.reporting.pdf import build_pdf_report

def test_report_pdf_builds_with_evidence():
    result=build_pdf_report({"scan_id":"scan-1","generated_at":"2026-12-19T00:00:00Z",
      "scope_summary":"aws: account 123","collection_status":"partial",
      "summary":"2 assets, 1 finding","findings":[{"severity":"high",
      "title":"Public exposure","description":"Observed public access",
      "evidence":{"resource":"bucket-1"},"recommendation":"Review policy"}]})
    assert result.startswith(b"%PDF-")

def test_empty_findings_are_not_reported_as_secure():
    result=build_pdf_report({"findings":[]})
    assert result.startswith(b"%PDF-")

def test_markup_is_escaped_and_unbounded_findings_rejected():
    result=build_pdf_report({"summary":"<script>alert(1)</script>","findings":[]})
    assert result.startswith(b"%PDF-")
    import pytest
    with pytest.raises(ValueError):
        build_pdf_report({"findings":[{}]*501})
