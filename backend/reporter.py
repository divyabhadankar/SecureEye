"""
backend/reporter.py - PDF Report Generator
"""
import os, json
from datetime import datetime
from pathlib import Path

REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table,
        TableStyle, HRFlowable
    )
    RL_OK = True
except ImportError:
    RL_OK = False

SEV_COLORS = {
    "CRITICAL": "#f85149", "HIGH": "#ff7b72",
    "MEDIUM":   "#d29922", "LOW":  "#58a6ff",
    "INFO":     "#8b949e", "CLEAN":"#3fb950",
}


class ReportService:

    def generate_pdf(self, scan: dict, user: dict, notes: str = "") -> str:
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        name = f"secureeye_report_{scan['target'].replace('.','_')}_{ts}.pdf"
        path = str(REPORTS_DIR / name)

        if not RL_OK:
            # Fallback: save JSON report
            path = path.replace(".pdf", ".json")
            with open(path, "w") as f:
                json.dump({"scan": scan, "user": user["username"],
                           "notes": notes, "generated": datetime.now().isoformat()}, f, indent=2)
            return path

        doc    = SimpleDocTemplate(path, pagesize=A4,
                                   leftMargin=2*cm, rightMargin=2*cm,
                                   topMargin=2*cm, bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        story  = []

        def h(text, size=18, color="#0d1117"):
            return Paragraph(text, ParagraphStyle("H", parent=styles["Normal"],
                fontSize=size, fontName="Helvetica-Bold",
                textColor=colors.HexColor(color), spaceAfter=6))

        def p(text, size=10):
            return Paragraph(text, ParagraphStyle("P", parent=styles["Normal"],
                fontSize=size, leading=15))

        def hr():
            return HRFlowable(width="100%", thickness=0.5,
                              color=colors.HexColor("#e0e0e0"), spaceAfter=8)

        # Header
        story += [h("SecureEye", 24, "#0d1117"),
                  h("Security Audit Report", 14, "#555"),
                  hr(), Spacer(1, 0.3*cm)]

        # Meta table
        risk_color = colors.HexColor(SEV_COLORS.get(scan.get("risk_level","CLEAN"), "#555"))
        meta = [
            ["Auditor",    user["username"]],
            ["Target",     scan["target"]],
            ["IP",         scan.get("ip", "—")],
            ["Scan Type",  scan.get("scan_type","—")],
            ["Duration",   f"{scan.get('duration',0):.1f}s"],
            ["Risk Score", f"{scan.get('risk_score',0)}/100"],
            ["Risk Level", scan.get("risk_level","—")],
            ["Generated",  datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ]
        mt = Table(meta, colWidths=[4*cm, 13*cm])
        mt.setStyle(TableStyle([
            ("FONTNAME",     (0,0),(0,-1),"Helvetica-Bold"),
            ("FONTSIZE",     (0,0),(-1,-1),10),
            ("ROWBACKGROUNDS",(0,0),(-1,-1),[colors.HexColor("#f8f8f8"),colors.white]),
            ("GRID",         (0,0),(-1,-1),0.5,colors.HexColor("#e0e0e0")),
            ("TEXTCOLOR",    (1,5),(1,5), risk_color),
            ("FONTNAME",     (1,6),(1,6),"Helvetica-Bold"),
            ("TEXTCOLOR",    (1,6),(1,6), risk_color),
            ("TOPPADDING",   (0,0),(-1,-1),5),
            ("BOTTOMPADDING",(0,0),(-1,-1),5),
        ]))
        story += [mt, Spacer(1, 0.5*cm)]

        # Open ports
        open_ports = scan.get("results", [])
        open_ports = [r for r in open_ports if r.get("state") == "open"]
        if open_ports:
            story.append(h("Open Ports", 13))
            rows = [["Port","Service","Version","Severity"]]
            for r in open_ports:
                rows.append([str(r["port"]), r.get("service","—"),
                             r.get("version","—") or "—", r.get("severity","INFO")])
            pt = Table(rows, colWidths=[2*cm,4*cm,8*cm,3*cm])
            sev_s = []
            for i, row in enumerate(rows[1:], 1):
                c = colors.HexColor(SEV_COLORS.get(row[3], "#555"))
                sev_s += [("TEXTCOLOR",(3,i),(3,i),c),
                          ("FONTNAME", (3,i),(3,i),"Helvetica-Bold")]
            pt.setStyle(TableStyle([
                ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),
                ("FONTSIZE",(0,0),(-1,-1),9),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#f8f8f8")]),
                ("GRID",(0,0),(-1,-1),0.5,colors.HexColor("#e0e0e0")),
                ("TOPPADDING",(0,0),(-1,-1),4),
                ("BOTTOMPADDING",(0,0),(-1,-1),4),
            ] + sev_s))
            story += [pt, Spacer(1, 0.5*cm)]

        # Vulnerabilities
        vulns = scan.get("vulns", [])
        if vulns:
            story.append(h("Vulnerability Details", 13))
            for v in vulns:
                sev   = v.get("severity","INFO")
                scol  = colors.HexColor(SEV_COLORS.get(sev,"#555"))
                story.append(Paragraph(
                    f"[{sev}]  {v.get('service','—')}  —  Port {v.get('port','')}",
                    ParagraphStyle("VH", parent=styles["Normal"],
                        fontSize=11, fontName="Helvetica-Bold",
                        textColor=scol, spaceBefore=10, spaceAfter=3)
                ))
                story.append(p(v.get("description","")))
                story.append(p(f"<b>Fix:</b> {v.get('remediation','')}"))
                story.append(hr())

        # Notes
        if notes.strip():
            story += [h("Auditor Notes", 13), p(notes), Spacer(1,0.3*cm)]

        # Footer
        story += [Spacer(1,cm), hr(),
                  p("Generated by SecureEye — only use on systems you are authorized to test.", 8)]

        doc.build(story)
        return path
