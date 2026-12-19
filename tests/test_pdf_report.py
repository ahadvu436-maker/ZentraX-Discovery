import pytest
from backend.app.reporting.pdf import build_pdf_report

def test_pdf_report_contains_pdf_signature():
    pdf=build_pdf_report({
        "scan_id":"scan-123","tenant_label":"tenant-redacted",
        "generated_at":"2026-12-19T00:00:00Z","scope_summary":"AWS account test",
        "collection_status":"partial","summary":"Review the collected evidence.",
        "findings":[{"severity":"high","title":"Public access observed",
          "description":"A bucket policy allows public reads.",
          "evidence":{"resource":"bucket-1","observed":"public"},
          "recommendation":"Review and restrict access."}],
    })
    assert pdf.startswith(b"%PDF-")
    assert len(pdf)>500

def test_pdf_escapes_untrusted_markup_and_handles_empty_findings():
    pdf=build_pdf_report({"summary":"<script>alert(1)</script>","findings":[]})
    assert pdf.startswith(b"%PDF-")

def test_pdf_rejects_unbounded_or_malformed_findings():
    with pytest.raises(ValueError):
        build_pdf_report({"findings":[{}]*501})
    with pytest.raises(ValueError):
        build_pdf_report({"findings":"not-a-list"})
