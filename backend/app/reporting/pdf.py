"""Evidence-oriented PDF report rendering.

This module renders supplied report data only. It does not infer that missing
inventory is secure or that a backup restore has succeeded.
"""
from __future__ import annotations
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
    KeepTogether,
)

MAX_FINDINGS = 500
MAX_TEXT = 4000

def _text(value, *, default="Not provided") -> str:
    if value is None:
        value = default
    if not isinstance(value, (str, int, float, bool)):
        value = default
    return escape(str(value)[:MAX_TEXT])

def build_pdf_report(report: dict) -> bytes:
    """Build a bounded PDF from a normalized scan report dictionary."""
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    findings = report.get("findings", [])
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("findings must be a list of at most 500 items")
    if any(not isinstance(item, dict) for item in findings):
        raise ValueError("each finding must be an object")

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
        topMargin=18*mm, bottomMargin=18*mm,
        title="ZentraX Discovery Evidence Report",
        author="ZentraX Discovery",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ZXTitle", parent=styles["Title"], alignment=TA_CENTER, spaceAfter=10)
    heading = styles["Heading2"]
    body = styles["BodyText"]
    small = ParagraphStyle("ZXSmall", parent=body, fontSize=8, leading=10)
    story = [
        Paragraph("ZentraX Discovery — Evidence Report", title_style),
        Paragraph("Read-only infrastructure discovery and resilience assessment", body),
        Spacer(1, 8),
    ]
    metadata = [
        ["Scan ID", _text(report.get("scan_id"))],
        ["Tenant reference", _text(report.get("tenant_label"), default="Redacted")],
        ["Generated at (UTC)", _text(report.get("generated_at"))],
        ["Provider / scope", _text(report.get("scope_summary"))],
        ["Collection status", _text(report.get("collection_status"))],
    ]
    table = Table(metadata, colWidths=[42*mm, 125*mm], repeatRows=0)
    table.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#E8EDF4")),
        ("GRID",(0,0),(-1,-1),0.35,colors.HexColor("#AAB4C0")),
        ("VALIGN",(0,0),(-1,-1),"TOP"),
        ("FONTNAME",(0,0),(0,-1),"Helvetica-Bold"),
        ("FONTSIZE",(0,0),(-1,-1),8),
        ("LEFTPADDING",(0,0),(-1,-1),6),
        ("RIGHTPADDING",(0,0),(-1,-1),6),
        ("TOPPADDING",(0,0),(-1,-1),5),
        ("BOTTOMPADDING",(0,0),(-1,-1),5),
    ]))
    story.extend([table, Spacer(1,10), Paragraph("Executive summary",heading),
                  Paragraph(_text(report.get("summary")),body),
                  Spacer(1,8), Paragraph("Evidence-backed findings",heading)])
    if not findings:
        story.append(Paragraph("No findings were supplied for this report. This is not proof that the environment is secure or that collection was complete.",body))
    for index, item in enumerate(findings, start=1):
        evidence = item.get("evidence", {})
        if not isinstance(evidence, (dict, list, str, int, float, bool)):
            evidence = "Evidence unavailable"
        if isinstance(evidence, (dict, list)):
            import json
            evidence_text = json.dumps(evidence, ensure_ascii=True, sort_keys=True)[:MAX_TEXT]
        else:
            evidence_text = str(evidence)[:MAX_TEXT]
        content = [
            Paragraph(f"{index}. {_text(item.get('title'))}", styles["Heading3"]),
            Paragraph(f"Severity: {_text(item.get('severity'), default='Unclassified')}", small),
            Paragraph(_text(item.get("description")), body),
            Paragraph(f"<b>Evidence:</b> {_text(evidence_text)}", small),
            Paragraph(f"<b>Recommendation:</b> {_text(item.get('recommendation'))}", body),
            Spacer(1,7),
        ]
        story.append(KeepTogether(content))
    story.extend([
        Spacer(1,10), Paragraph("Interpretation and limitations",heading),
        Paragraph(_text(report.get("limitations"),
            default="Read-only collected evidence is limited by permissions, provider coverage and collection errors. Missing assets are not proof of absence. No finding is not proof of security. This report does not prove restore success or guarantee RPO/RTO."),body),
    ])
    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica",7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(18*mm,10*mm,"ZentraX Discovery • Evidence report • Review collection errors and scope")
        canvas.drawRightString(A4[0]-18*mm,10*mm,f"Page {document.page}")
        canvas.restoreState()
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
