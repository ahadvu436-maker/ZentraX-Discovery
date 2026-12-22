from backend.app.main import _pdf_safe_text


def test_pdf_safe_text_escapes_reportlab_markup():
    assert _pdf_safe_text("<b>attacker</b> & 'quoted'") == "&lt;b&gt;attacker&lt;/b&gt; &amp; 'quoted'"


def test_pdf_safe_text_bounds_untrusted_values():
    assert _pdf_safe_text("x" * 600, limit=12) == "x" * 12


def test_pdf_safe_text_rejects_non_positive_limit():
    import pytest

    with pytest.raises(ValueError):
        _pdf_safe_text("value", limit=0)


def test_text_pdf_builder_creates_valid_pdf_without_optional_image_dependencies():
    from backend.app.pdf_text import build_text_pdf

    pdf = build_text_pdf(
        "ZentraX Discovery text-only assessment",
        [("Finding", ["Severity: High", "Evidence: public ingress"])],
    )
    assert pdf.startswith(b"%PDF-1.4")
    assert b"/BaseFont /Helvetica" in pdf
    assert b"startxref" in pdf
    assert b"Severity: High" in pdf
