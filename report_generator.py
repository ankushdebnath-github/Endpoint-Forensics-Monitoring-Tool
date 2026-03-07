from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib import colors
import json
from datetime import datetime

# --- Step 6: THE FORENSIC REPORTING MODULE ---

class ForensicReporter:
    def __init__(self, input_log="forensic_log.json"):
        self.input_log = input_log
        self.report_name = f"Forensic_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf"

    def generate_pdf(self):
        c = canvas.Canvas(self.report_name, pagesize=letter)
        width, height = letter

        # --- Header ---
        c.setFont("Helvetica-Bold", 16)
        c.drawString(50, height - 50, "SOC-Level Endpoint Forensic Summary")
        
        c.setFont("Helvetica", 10)
        c.drawString(50, height - 70, f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        c.line(50, height - 80, width - 50, height - 80)

        # --- Data Parsing ---
        y_position = height - 110
        try:
            with open(self.input_log, "r") as f:
                lines = f.readlines()
                
            c.setFont("Helvetica-Bold", 12)
            c.drawString(50, y_position, "Detected Events:")
            y_position -= 20

            c.setFont("Courier", 9)
            for line in lines[-15:]:  # Report last 15 events
                data = json.loads(line)
                
                # Highlight if it was a high-priority process (like those in OSCP syllabus)
                if any(tool in data['process'].lower() for tool in ["nmap", "hydra", "nc"]):
                    c.setFillColor(colors.red)
                else:
                    c.setFillColor(colors.black)

                log_entry = f"[{data['timestamp']}] PID: {data['pid']} | PROC: {data['process']} | USER: {data['user']}"
                c.drawString(60, y_position, log_entry)
                
                y_position -= 15
                if y_position < 50: # Simple page overflow check
                    c.showPage()
                    y_position = height - 50

        except FileNotFoundError:
            c.drawString(50, y_position, "No log data found to generate report.")

        # --- Footer ---
        c.setFont("Helvetica-Oblique", 8)
        c.setFillColor(colors.grey)
        c.drawString(50, 30, "Confidential - Security Incident Documentation")
        
        c.save()
        print(f"[*] Forensic Report Generated: {self.report_name}")
        return self.report_name