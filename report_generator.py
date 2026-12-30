"""PDF report made from the same log that the monitor writes."""
import collections
import hashlib
import os
import platform
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFError, TTFont
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from monitor_engine import EventLog

INK, SOFT, LINE = colors.HexColor("#1d2433"), colors.HexColor("#667085"), colors.HexColor("#d5dbe6")
LEVELS = {"CRITICAL": colors.HexColor("#b42318"), "WARNING": colors.HexColor("#b25e09"), "INFO": SOFT}
MAX_ALERTS, MAX_ACTIVITY = 300, 60


def fonts():
    """Arial shows more alphabets than the built-in PDF font. Use it when the PC has it."""
    folder = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts")
    try:
        pdfmetrics.registerFont(TTFont("Report", os.path.join(folder, "arial.ttf")))
        pdfmetrics.registerFont(TTFont("Report-Bold", os.path.join(folder, "arialbd.ttf")))
        return "Report", "Report-Bold"
    except (OSError, TTFError):
        return "Helvetica", "Helvetica-Bold"


class ForensicReporter:
    def __init__(self, log=None):
        self.log = log or EventLog()

    def generate_pdf(self, path=None, hours=24):
        events = self.log.read(hours)
        now = datetime.now()
        if not path:
            folder = os.path.join(self.log.folder, "reports")
            os.makedirs(folder, exist_ok=True)
            path = os.path.join(folder, f"Forensic_Report_{now:%Y%m%d_%H%M%S}.pdf")
        normal, bold = fonts()

        def style(name, size, font=normal, colour=INK, **more):
            return ParagraphStyle(name, fontName=font, fontSize=size, leading=size * 1.35, textColor=colour,
                                  wordWrap="CJK" if more.pop("anywhere", False) else None, **more)
        title, head = style("title", 18, bold), style("head", 12.5, bold, spaceBefore=12, spaceAfter=5)
        text, small = style("text", 9.5), style("small", 8, colour=SOFT)
        cell, cell_head = style("cell", 7.8, anywhere=True), style("cellhead", 8, bold)

        def table(names, rows, widths, colours=None):
            data = [[Paragraph(name, cell_head) for name in names]]
            data += [[Paragraph(escape(str(value if value is not None else "")).replace("\n", "<br/>"), cell) for value in row]
                     for row in rows]
            looks = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
                     ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef1f6")),
                     ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
            for number, colour in enumerate(colours or (), 1):
                looks.append(("LINEBEFORE", (0, number), (0, number), 3, colour))
            return Table(data, [width * mm for width in widths], repeatRows=1, style=TableStyle(looks))

        count = collections.Counter(event.get("level") for event in events)
        alerts = [event for event in events if event.get("level") in ("CRITICAL", "WARNING")]
        alerts.sort(key=lambda event: (event["level"] != "CRITICAL", ))
        worst = "CRITICAL" if count["CRITICAL"] else "WARNING" if count["WARNING"] else None
        verdict = {"CRITICAL": "Critical alerts were found. Check them first.",
                   "WARNING": "Only warnings were found. Check whether each one is expected.",
                   None: "No alerts. This does not prove that the PC is clean."}[worst]

        story = [Paragraph("Endpoint Forensic Report", title), Spacer(1, 2 * mm),
                 Paragraph(f"PC: {escape(platform.node())} &nbsp;&nbsp; Windows {escape(platform.version())}"
                           f"<br/>Made on {now:%d %b %Y, %H:%M:%S}, covering the last {hours} hours", text),
                 Spacer(1, 4 * mm),
                 Table([[Paragraph(f"<font color='white'><b>{verdict}</b></font>", style("band", 11, bold))]],
                       [180 * mm], style=TableStyle([
                           ("BACKGROUND", (0, 0), (-1, -1), LEVELS[worst] if worst else colors.HexColor("#1b7a4b")),
                           ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 7),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 8)])),
                 Spacer(1, 3 * mm),
                 Paragraph(f"Critical: <b>{count['CRITICAL']}</b> &nbsp;&nbsp; Warnings: <b>{count['WARNING']}</b>"
                           f" &nbsp;&nbsp; Normal events: <b>{count['INFO']}</b>", text),
                 Paragraph("Alerts", head)]
        if alerts:
            rows = []
            for event in alerts[:MAX_ALERTS]:
                what = event.get("message", "")
                if event.get("command"):
                    what += f"\nCommand: {event['command']}"
                who = event.get("process") or "-"
                if event.get("pid"):
                    who += f" (PID {event['pid']})"
                if event.get("parent"):
                    who += f", started by {event['parent']}"
                rows.append((event["timestamp"], event["level"], what, who, event.get("technique") or "-"))
            story.append(table(["Time", "Level", "What", "Program", "MITRE"], rows, [33, 20, 70, 40, 17],
                               [LEVELS[event["level"]] for event in alerts[:MAX_ALERTS]]))
            if len(alerts) > MAX_ALERTS:
                story.append(Paragraph(f"{len(alerts) - MAX_ALERTS} more alerts are in the log file.", small))
        else:
            story.append(Paragraph("None.", text))

        activity = [event for event in events if event.get("type") == "NEW_PROCESS"]
        story.append(Paragraph(f"Latest programs started ({min(len(activity), MAX_ACTIVITY)} of {len(activity)})",
                               head))
        if activity:
            story.append(table(["Time", "Program", "Started by", "User", "RAM"], [
                (event["timestamp"], f"{event.get('process')} (PID {event.get('pid')})", event.get("parent") or "-",
                 event.get("user") or "-", f"{event['ram_mb']} MB" if event.get("ram_mb") is not None else "-")
                for event in reversed(activity[-MAX_ACTIVITY:])], [33, 52, 38, 38, 19]))
        else:
            story.append(Paragraph("None.", text))

        story.append(KeepTogether([Paragraph("Evidence", head), Paragraph(
            f"Log file: {escape(self.log.json_path)}<br/>SHA256 when this report was made: {self.log_hash()}", small)]))

        def foot(canvas, page):
            canvas.setFont(normal, 8)
            canvas.setFillColor(SOFT)
            canvas.drawString(15 * mm, 9 * mm, "Confidential - Security Incident Documentation")
            canvas.drawRightString(195 * mm, 9 * mm, f"Page {page.page}")
        SimpleDocTemplate(path, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                          bottomMargin=17 * mm, title="Endpoint Forensic Report", author="Endpoint Forensics").build(
            story, onFirstPage=foot, onLaterPages=foot)
        return path

    def log_hash(self):
        try:
            with self.log.lock, open(self.log.json_path, "rb") as handle:
                return hashlib.sha256(handle.read()).hexdigest()
        except FileNotFoundError:
            return "no log yet"


if __name__ == "__main__":
    print("Report saved:", ForensicReporter().generate_pdf())
