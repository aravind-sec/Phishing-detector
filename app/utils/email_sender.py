import smtplib
import os
import sys
from email.message import EmailMessage

_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(3): _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)

from config.settings import SMTP_EMAIL, SMTP_PASSWORD


def send_report(receiver_email: str, report_path: str, result: dict) -> tuple:
    verdict    = result.get("verdict", "Unknown")
    score      = result.get("combined_score", result.get("score", "N/A"))
    confidence = result.get("confidence", "N/A")
    url        = result.get("url", "N/A")

    if not SMTP_EMAIL or not SMTP_PASSWORD:
        return False, "SMTP credentials not configured in .env file"

    msg = EmailMessage()
    msg["Subject"] = f"PhishGuard Scan Report — {verdict}"
    msg["From"]    = SMTP_EMAIL
    msg["To"]      = receiver_email

    msg.set_content(f"""
PhishGuard Scan Completed
─────────────────────────

URL Scanned : {url}
Verdict     : {verdict}
Confidence  : {confidence}%
Risk Score  : {score}/100

Please see the attached PDF report for full details including
detected flags, URL analysis breakdown, and API check results.

─────────────────────────
PhishGuard · Automated Security Report
For educational and authorized security testing only.
""")

    # Attach PDF
    if report_path and os.path.exists(report_path):
        with open(report_path, "rb") as f:
            file_data = f.read()
            file_name = os.path.basename(report_path)
        msg.add_attachment(
            file_data,
            maintype="application",
            subtype="pdf",
            filename=file_name
        )
    else:
        return False, f"Report file not found: {report_path}"

    try:
        server = smtplib.SMTP_SSL("smtp.gmail.com", 465)
        server.login(SMTP_EMAIL, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()
        return True, "Report emailed successfully"
    except smtplib.SMTPAuthenticationError:
        return False, "Gmail auth failed — use an App Password, not your real password"
    except Exception as e:
        return False, str(e)
