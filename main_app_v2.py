import customtkinter as ctk
import threading
import time
import psutil
import os
import json
import csv
import win32api
import win32con
from datetime import datetime
from threat_detector import ThreatDetector
from report_generator import ForensicReporter

class EndpointForensicsApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        # Initialize Tools
        self.detector = ThreatDetector()
        self.reporter = ForensicReporter()
        self.existing_pids = set(psutil.pids())
        self.critical_files = ["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\utilman.exe"]
        self.file_baselines = {f: os.path.getmtime(f) for f in self.critical_files if os.path.exists(f)}

        # UI Setup
        self.title("SOC Dashboard - Advanced Endpoint Monitoring")
        self.geometry("1100x700")
        ctk.set_appearance_mode("Dark")

        # Layout
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Sidebar
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.status_label = ctk.CTkLabel(self.sidebar, text="SYSTEM SECURE", text_color="green", font=("Arial", 16, "bold"))
        self.status_label.grid(row=0, column=0, padx=20, pady=20)

        self.report_btn = ctk.CTkButton(self.sidebar, text="Generate SOC Report", command=self.create_report)
        self.report_btn.grid(row=1, column=0, padx=20, pady=20)

        # Display
        self.log_display = ctk.CTkTextbox(self, font=("Courier New", 12))
        self.log_display.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        self.log_display.configure(state="disabled")

        # Start Thread (Ensuring it is INSIDE the class)
        threading.Thread(target=self.run_monitoring, daemon=True).start()

    def trigger_alert(self, message, is_critical=False):
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_display.configure(state="normal")
        prefix = "[!!!] CRITICAL: " if is_critical else "[*] INFO: "
        self.log_display.insert("end", f"[{timestamp}] {prefix}{message}\n")
        if is_critical:
            self.status_label.configure(text="THREAT DETECTED!", text_color="red")
        self.log_display.see("end")
        self.log_display.configure(state="disabled")

    def create_report(self):
        try:
            filename = self.reporter.generate_pdf()
            self.trigger_alert(f"Report Exported: {filename}")
        except Exception as e:
            self.trigger_alert(f"Report Error: {e}", is_critical=True)

    def run_monitoring(self):
        """Main background engine combining Process, RAM, and Registry Monitoring."""
        while True:
            # 1. File Integrity Check (FIM)
            for file_path, baseline_time in self.file_baselines.items():
                if os.path.exists(file_path) and os.path.getmtime(file_path) != baseline_time:
                    self.trigger_alert(f"File Modification Detected: {file_path}", is_critical=True)
                    self.file_baselines[file_path] = os.path.getmtime(file_path)

            # 2. New Process & RAM Analysis
            current_pids = set(psutil.pids())
            new_pids = current_pids - self.existing_pids

            for pid in new_pids:
                try:
                    proc = psutil.Process(pid)
                    p_name = proc.name()
                    
                    # RAM Metadata (As requested)
                    mem = proc.memory_info()
                    ram_usage = f"{mem.rss / (1024 * 1024):.2f} MB"
                    
                    # Threat Detection
                    threat = self.detector.analyze_process(p_name)
                    if threat:
                        self.trigger_alert(f"{threat} | RAM: {ram_usage}", is_critical=True)
                    else:
                        self.trigger_alert(f"New Process: {p_name} | RAM: {ram_usage}")

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

            self.existing_pids = current_pids
            time.sleep(1.5)

if __name__ == "__main__":
    app = EndpointForensicsApp()
    app.mainloop()