import os
import sys
from datetime import datetime

_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(3): _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from config.settings import REPORTS_DIR

BG      = colors.HexColor("#0a0a0f")
ACCENT  = colors.HexColor("#00ff88")
DANGER  = colors.HexColor("#ff3366")
WARNING = colors.HexColor("#ffaa00")
CARD    = colors.HexColor("#12121a")
MUTED   = colors.HexColor("#555555")
BORDER  = colors.HexColor("#1e1e2e")
TEXT    = colors.HexColor("#e0e0e0")


def _verdict_color(verdict):
    return {"PHISHING": DANGER, "SUSPICIOUS": WARNING, "LIKELY SAFE": ACCENT}.get(verdict, MUTED)


def generate_report(url, result, username):
    """
    Args:
        url      : scanned URL string
        result   : dict returned by scan_url()
        username : logged-in username string
    Returns:
        filepath : absolute path to generated PDF
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"scan_report_{timestamp}.pdf"
    filepath  = os.path.join(REPORTS_DIR, filename)

    verdict    = result.get("verdict", "UNKNOWN")
    confidence = result.get("confidence", 0)
    risk_level = result.get("risk_level", "UNKNOWN")
    score      = result.get("combined_score", result.get("score", 0))
    flags      = result.get("flags", [])
    details    = result.get("details", {})
    vt         = result.get("apis", {}).get("virustotal", {})
    gsb        = result.get("apis", {}).get("google_safe_browsing", {})
    op         = result.get("apis", {}).get("openphish", {})
    vc         = _verdict_color(verdict)

    from reportlab.platypus import SimpleDocTemplate
    doc = SimpleDocTemplate(
        filepath, pagesize=letter,
        leftMargin=20*mm, rightMargin=20*mm,
        topMargin=20*mm, bottomMargin=20*mm,
    )

    def s(name, **kw):
        return ParagraphStyle(name, fontName="Courier", **kw)

    s_title   = s("t",  fontSize=20, textColor=ACCENT,  alignment=TA_CENTER, spaceAfter=2)
    s_sub     = s("s",  fontSize=8,  textColor=MUTED,   alignment=TA_CENTER, spaceAfter=4)
    s_verdict = s("v",  fontSize=26, textColor=vc,      alignment=TA_CENTER, spaceBefore=4, spaceAfter=4)
    s_conf    = s("c",  fontSize=9,  textColor=MUTED,   alignment=TA_CENTER, spaceAfter=0)
    s_section = s("sc", fontSize=9,  textColor=ACCENT,  spaceBefore=10, spaceAfter=4)
    s_flag    = s("f",  fontSize=8,  textColor=WARNING, spaceAfter=2, leftIndent=8)
    s_ok      = s("ok", fontSize=8,  textColor=ACCENT,  spaceAfter=2, leftIndent=8)
    s_body    = s("b",  fontSize=8,  textColor=TEXT,    spaceAfter=2)
    s_url     = s("u",  fontSize=7,  textColor=MUTED,   wordWrap="CJK")
    s_footer  = s("ft", fontSize=7,  textColor=MUTED,   alignment=TA_CENTER)

    story = []

    # Header
    story.append(Paragraph("⬡ PhishGuard", s_title))
    story.append(Paragraph("PHISHING DETECTION REPORT", s_sub))
    story.append(Paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ·  User: {username}", s_sub))
    story.append(Spacer(1, 4*mm))
    story.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    story.append(Spacer(1, 4*mm))

    # Verdict box
    vbox = Table(
        [[Paragraph(verdict, s_verdict)],
         [Paragraph(f"Confidence: {confidence}%  ·  Risk: {risk_level}  ·  Score: {score}/100", s_conf)]],
        colWidths=["100%"]
    )
    vbox.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,-1), CARD),
        ("BOX",          (0,0),(-1,-1), 1.5, vc),
        ("TOPPADDING",   (0,0),(-1,-1), 10),
        ("BOTTOMPADDING",(0,0),(-1,-1), 10),
        ("ALIGN",        (0,0),(-1,-1), "CENTER"),
    ]))
    story.append(vbox)
    story.append(Spacer(1, 4*mm))

    # URL
    story.append(Paragraph("SCANNED URL", s_section))
    url_t = Table([[Paragraph(url, s_url)]], colWidths=["100%"])
    url_t.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,-1), CARD),
        ("BOX",          (0,0),(-1,-1), 0.5, BORDER),
        ("TOPPADDING",   (0,0),(-1,-1), 8),
        ("BOTTOMPADDING",(0,0),(-1,-1), 8),
        ("LEFTPADDING",  (0,0),(-1,-1), 10),
    ]))
    story.append(url_t)
    story.append(Spacer(1, 3*mm))

    # Flags
    story.append(Paragraph("DETECTED FLAGS", s_section))
    flag_rows = [[Paragraph(f"⚠  {f}", s_flag)] for f in flags] if flags \
                else [[Paragraph("✓  No red flags detected", s_ok)]]
    ft = Table(flag_rows, colWidths=["100%"])
    ft.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,-1), CARD),
        ("BOX",          (0,0),(-1,-1), 0.5, BORDER),
        ("LINEBELOW",    (0,0),(-1,-2), 0.3, BORDER),
        ("TOPPADDING",   (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
        ("LEFTPADDING",  (0,0),(-1,-1), 8),
    ]))
    story.append(ft)
    story.append(Spacer(1, 3*mm))

    # Details
    if details:
        story.append(Paragraph("URL ANALYSIS DETAILS", s_section))
        det_rows = [
            [Paragraph(k.replace("_"," ").title(), ParagraphStyle("k", fontName="Courier", fontSize=8, textColor=MUTED)),
             Paragraph(str(v), s_body)]
            for k, v in details.items()
        ]
        dt = Table(det_rows, colWidths=["40%","60%"])
        dt.setStyle(TableStyle([
            ("BACKGROUND",   (0,0),(-1,-1), CARD),
            ("BOX",          (0,0),(-1,-1), 0.5, BORDER),
            ("LINEBELOW",    (0,0),(-1,-2), 0.3, BORDER),
            ("TOPPADDING",   (0,0),(-1,-1), 5),
            ("BOTTOMPADDING",(0,0),(-1,-1), 5),
            ("LEFTPADDING",  (0,0),(-1,-1), 10),
        ]))
        story.append(dt)
        story.append(Spacer(1, 3*mm))

    # API Results
    story.append(Paragraph("EXTERNAL API RESULTS", s_section))

    # OpenPhish row
    if op.get("flagged"):
        op_text = op.get("summary", "Found in phishing feed"); op_c = DANGER
    elif op.get("available"):
        op_text = op.get("summary", "Not in feed"); op_c = ACCENT
    else:
        op_text = op.get("reason", "Unavailable"); op_c = MUTED

    if vt.get("error"):
        vt_text = f"Error: {vt.get('error')}"
        vt_c    = WARNING
    elif vt.get("flagged"):
        vt_text = vt.get("summary", "Flagged")
        vt_c    = DANGER
    elif vt.get("available"):
        vt_text = vt.get("summary", "Clean")
        vt_c    = ACCENT
    else:
        vt_text = vt.get("reason", "API key not configured")
        vt_c    = MUTED

    api_t = Table([
        [Paragraph("OpenPhish",  ParagraphStyle("ok", fontName="Courier", fontSize=8, textColor=MUTED)),
         Paragraph(op_text,      ParagraphStyle("ov", fontName="Courier", fontSize=8, textColor=op_c))],
        [Paragraph("VirusTotal", ParagraphStyle("vk", fontName="Courier", fontSize=8, textColor=MUTED)),
         Paragraph(vt_text,      ParagraphStyle("vv", fontName="Courier", fontSize=8, textColor=vt_c))],
        [Paragraph("Google SB",  ParagraphStyle("gk", fontName="Courier", fontSize=8, textColor=MUTED)),
         Paragraph("Disabled",   ParagraphStyle("gv", fontName="Courier", fontSize=8, textColor=MUTED))],
    ], colWidths=["40%","60%"])
    api_t.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,-1), CARD),
        ("BOX",          (0,0),(-1,-1), 0.5, BORDER),
        ("LINEBELOW",    (0,0),(-1,-2), 0.3, BORDER),
        ("TOPPADDING",   (0,0),(-1,-1), 6),
        ("BOTTOMPADDING",(0,0),(-1,-1), 6),
        ("LEFTPADDING",  (0,0),(-1,-1), 10),
    ]))
    story.append(api_t)

    # Footer
    story.append(Spacer(1, 6*mm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=BORDER))
    story.append(Spacer(1, 2*mm))
    story.append(Paragraph(
        "PhishGuard v1.0  ·  For educational and authorized security testing only", s_footer))

    def dark_bg(canv, doc):
        canv.saveState()
        canv.setFillColor(BG)
        canv.rect(0, 0, letter[0], letter[1], fill=1, stroke=0)
        canv.restoreState()

    doc.build(story, onFirstPage=dark_bg, onLaterPages=dark_bg)
    return filepath
