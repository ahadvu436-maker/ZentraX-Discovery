"""Safe PDF rendering for tenant-scoped discovery reports."""
from __future__ import annotations
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

MAX_FINDINGS=500
MAX_TEXT=4000

def _safe(value, default="Not provided"):
    if value is None:
        value=default
    if not isinstance(value,(str,int,float,bool)):
        value=default
    return escape(str(value)[:MAX_TEXT])

def build_pdf_report(report: dict) -> bytes:
    if not isinstance(report,dict):
        raise ValueError("report must be an object")
    findings=report.get("findings",[])
    if not isinstance(findings,list) or len(findings)>MAX_FINDINGS:
        raise ValueError("findings must be a list of at most 500 items")
    if any(not isinstance(x,dict) for x in findings):
        raise ValueError("each finding must be an object")
    buffer=BytesIO()
    doc=SimpleDocTemplate(buffer,pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,
      topMargin=18*mm,bottomMargin=18*mm,title="ZentraX Discovery Evidence Report",
      author="ZentraX Discovery")
    styles=getSampleStyleSheet()
    title=ParagraphStyle("ZXTitle",parent=styles["Title"],alignment=TA_CENTER,spaceAfter=10)
    small=ParagraphStyle("ZXSmall",parent=styles["BodyText"],fontSize=8,leading=10)
    story=[Paragraph("ZentraX Discovery — Evidence Report",title),
      Paragraph("Read-only infrastructure discovery and resilience assessment",styles["BodyText"]),
      Spacer(1,8)]
    rows=[
      ["Scan ID",_safe(report.get("scan_id"))],
      ["Tenant",_safe(report.get("tenant_label"),"Tenant-scoped")],
      ["Generated (UTC)",_safe(report.get("generated_at"))],
      ["Scope",_safe(report.get("scope_summary"))],
      ["Collection status",_safe(report.get("collection_status"))],
    ]
    table=Table(rows,colWidths=[42*mm,125*mm])
    table.setStyle(TableStyle([
      ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#E8EDF4")),
      ("GRID",(0,0),(-1,-1),0.35,colors.grey),("VALIGN",(0,0),(-1,-1),"TOP"),
      ("FONTNAME",(0,0),(0,-1),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),8),
      ("LEFTPADDING",(0,0),(-1,-1),6),("RIGHTPADDING",(0,0),(-1,-1),6),
    ]))
    story += [table,Spacer(1,10),Paragraph("Executive summary",styles["Heading2"]),
      Paragraph(_safe(report.get("summary")),styles["BodyText"]),Spacer(1,8),
      Paragraph("Evidence-backed findings",styles["Heading2"])]
    if not findings:
      story.append(Paragraph("No findings were supplied. This is not proof that the environment is secure or that collection was complete.",styles["BodyText"]))
    for i,item in enumerate(findings,1):
      evidence=item.get("evidence",{})
      if isinstance(evidence,(dict,list)):
        import json
        evidence=json.dumps(evidence,ensure_ascii=True,sort_keys=True)[:MAX_TEXT]
      story.append(KeepTogether([
        Paragraph(f"{i}. {_safe(item.get('title'))}",styles["Heading3"]),
        Paragraph(f"Severity: {_safe(item.get('severity'),'Unclassified')}",small),
        Paragraph(_safe(item.get("description")),styles["BodyText"]),
        Paragraph(f"<b>Evidence:</b> {_safe(evidence)}",small),
        Paragraph(f"<b>Recommendation:</b> {_safe(item.get('recommendation'))}",styles["BodyText"]),
        Spacer(1,7)]))
    story += [Spacer(1,10),Paragraph("Limitations",styles["Heading2"]),
      Paragraph(_safe(report.get("limitations"),
        "Read-only evidence is limited by scope, permissions and collection errors. Missing assets are not proof of absence. No finding is not proof of security. No restore success or RPO/RTO guarantee is implied."),styles["BodyText"])]
    def footer(canvas,document):
      canvas.saveState()
      canvas.setFont("Helvetica",7)
      canvas.setFillColor(colors.grey)
      canvas.drawString(18*mm,10*mm,"ZentraX Discovery • Evidence report • Validate scope and collection errors")
      canvas.drawRightString(A4[0]-18*mm,10*mm,f"Page {document.page}")
      canvas.restoreState()
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return buffer.getvalue()
