"""Dependency-free, text-only PDF generation for evidence reports."""
from __future__ import annotations

import re
from typing import Iterable, Sequence


def _pdf_literal(value: str) -> bytes:
    safe = value.encode("latin-1", "replace").decode("latin-1")
    safe = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", safe)
    safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return safe.encode("latin-1")


def build_text_pdf(title: str, sections: Sequence[tuple[str, Iterable[str]]]) -> bytes:
    """Build a paginated Helvetica PDF without image or third-party dependencies."""
    lines: list[tuple[str, bool]] = [(title[:110], True), ("", False)]
    for heading, entries in sections:
        lines.append((str(heading)[:110], True))
        for entry in entries:
            raw = str(entry).replace("\r", " ").replace("\n", " ")
            if not raw:
                lines.append(("", False))
                continue
            while raw:
                lines.append((raw[:96], False))
                raw = raw[96:]
        lines.append(("", False))

    page_lines = [lines[index:index + 48] for index in range(0, len(lines), 48)] or [[]]
    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [] /Count 0 >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    page_ids: list[int] = []
    for page in page_lines:
        content = bytearray(b"BT\n/F1 9 Tf\n50 750 Td\n")
        for text, is_heading in page:
            if is_heading:
                content.extend(b"/F1 11 Tf\n")
            content.extend(b"(" + _pdf_literal(text) + b") Tj\n0 -14 Td\n")
            if is_heading:
                content.extend(b"/F1 9 Tf\n")
        content.extend(b"ET\n")
        content_id = len(objects) + 1
        objects.append(b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + bytes(content) + b"endstream")
        page_id = len(objects) + 1
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 3 0 R >> >> /Contents "
            + str(content_id).encode("ascii") + b" 0 R >>"
        )
        page_ids.append(page_id)
    kids = b" ".join(str(item).encode("ascii") + b" 0 R" for item in page_ids)
    objects[1] = b"<< /Type /Pages /Kids [" + kids + b"] /Count " + str(len(page_ids)).encode("ascii") + b" >>"

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(str(number).encode("ascii") + b" 0 obj\n" + obj + b"\nendobj\n")
    xref_offset = len(output)
    output.extend(b"xref\n0 " + str(len(objects) + 1).encode("ascii") + b"\n")
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        b"trailer\n<< /Size " + str(len(objects) + 1).encode("ascii")
        + b" /Root 1 0 R >>\nstartxref\n"
        + str(xref_offset).encode("ascii") + b"\n%%EOF\n"
    )
    return bytes(output)
