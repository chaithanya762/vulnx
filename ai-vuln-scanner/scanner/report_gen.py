from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from datetime import datetime
import os

SEVERITY_COLORS = {
    "High":     colors.HexColor("#FF4444"),
    "Medium":   colors.HexColor("#FF8C00"),
    "Low":      colors.HexColor("#FFD700"),
    "Info":     colors.HexColor("#4A90D9"),
}

def generate_report(scan, vulnerabilities, output_path):
    doc = SimpleDocTemplate(output_path, pagesize=letter,
                            leftMargin=0.75*inch, rightMargin=0.75*inch,
                            topMargin=0.75*inch, bottomMargin=0.75*inch)
    styles = getSampleStyleSheet()
    story  = []

    # ── Title ──────────────────────────────────────────────────────────────────
    title_style = ParagraphStyle("title", fontSize=24, fontName="Helvetica-Bold",
                                  textColor=colors.HexColor("#0D1117"), spaceAfter=4,
                                  alignment=TA_CENTER)
    sub_style   = ParagraphStyle("sub",   fontSize=11, fontName="Helvetica",
                                  textColor=colors.HexColor("#555"), spaceAfter=20,
                                  alignment=TA_CENTER)
    story.append(Paragraph("🔐 Security Scan Report", title_style))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%B %d, %Y %H:%M')}", sub_style))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0D1117")))
    story.append(Spacer(1, 16))

    # ── Summary table ──────────────────────────────────────────────────────────
    high   = sum(1 for v in vulnerabilities if v.get("severity") == "High")
    medium = sum(1 for v in vulnerabilities if v.get("severity") == "Medium")
    low    = sum(1 for v in vulnerabilities if v.get("severity") == "Low")

    summary_data = [
        ["Target URL",    scan.get("target_url", "N/A")],
        ["Scan Date",     scan.get("scan_date",  "N/A")],
        ["Risk Score",    scan.get("risk_score", "N/A")],
        ["Total Issues",  str(len(vulnerabilities))],
        ["High Severity", str(high)],
        ["Medium Severity", str(medium)],
        ["Low Severity",  str(low)],
    ]
    summary_table = Table(summary_data, colWidths=[2*inch, 5*inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#0D1117")),
        ("TEXTCOLOR",  (0,0), (0,-1), colors.white),
        ("FONTNAME",   (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTSIZE",   (0,0), (-1,-1), 10),
        ("ROWBACKGROUNDS", (1,0), (-1,-1), [colors.HexColor("#F8F8F8"), colors.white]),
        ("GRID",       (0,0), (-1,-1), 0.5, colors.HexColor("#DDDDDD")),
        ("PADDING",    (0,0), (-1,-1), 8),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 24))

    # ── Vulnerabilities ────────────────────────────────────────────────────────
    heading_style = ParagraphStyle("heading", fontSize=14, fontName="Helvetica-Bold",
                                    textColor=colors.HexColor("#0D1117"), spaceAfter=12)
    story.append(Paragraph("Vulnerability Details", heading_style))

    if not vulnerabilities:
        story.append(Paragraph("✅ No vulnerabilities detected.", styles["Normal"]))
    else:
        for i, vuln in enumerate(vulnerabilities, 1):
            sev   = vuln.get("severity", "Info")
            color = SEVERITY_COLORS.get(sev, colors.grey)

            vuln_data = [
                [f"#{i}  {vuln.get('vuln_type','Unknown')}", f"Severity: {sev}"],
                ["URL", vuln.get("url", "N/A")],
                ["Description", vuln.get("description", "")],
                ["AI Explanation", vuln.get("ai_explanation", "N/A")],
                ["Recommended Fix", vuln.get("ai_fix", "N/A")],
            ]
            vtable = Table(vuln_data, colWidths=[1.5*inch, 5.5*inch])
            vtable.setStyle(TableStyle([
                ("BACKGROUND",  (0,0), (-1,0), color),
                ("TEXTCOLOR",   (0,0), (-1,0), colors.white),
                ("FONTNAME",    (0,0), (-1,0), "Helvetica-Bold"),
                ("FONTSIZE",    (0,0), (-1,-1), 9),
                ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#FFF9F9"), colors.white]),
                ("GRID",        (0,0), (-1,-1), 0.4, colors.HexColor("#DDD")),
                ("PADDING",     (0,0), (-1,-1), 7),
                ("VALIGN",      (0,0), (-1,-1), "TOP"),
            ]))
            story.append(vtable)
            story.append(Spacer(1, 12))

    # ── Footer ─────────────────────────────────────────────────────────────────
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CCC")))
    footer_style = ParagraphStyle("footer", fontSize=8, textColor=colors.grey,
                                   alignment=TA_CENTER, spaceBefore=8)
    story.append(Paragraph(
        "Generated by AI Vulnerability Scanner — For authorized testing only.", footer_style
    ))

    doc.build(story)
    return output_path
