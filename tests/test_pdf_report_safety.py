from backend.app.main import _pdf_safe_text


def test_pdf_safe_text_escapes_reportlab_markup():
    assert _pdf_safe_text("<b>attacker</b> & 'quoted'") == "&lt;b&gt;attacker&lt;/b&gt; &amp; 'quoted'"


def test_pdf_safe_text_bounds_untrusted_values():
    assert _pdf_safe_text("x" * 600, limit=12) == "x" * 12


def test_pdf_safe_text_rejects_non_positive_limit():
    import pytest

    with pytest.raises(ValueError):
        _pdf_safe_text("value", limit=0)
