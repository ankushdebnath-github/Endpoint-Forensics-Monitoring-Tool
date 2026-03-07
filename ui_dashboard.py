import customtkinter as ctk
import tkinter as tk
from datetime import datetime

# --- Theme Configuration ---
ctk.set_appearance_mode("Dark")  # For that Cyberpunk feel
ctk.set_default_color_theme("blue")

class ForensicDashboard(ctk.CTk):
    def __init__(self):
        super().__init__()

        # Window Setup
        self.title("Endpoint Forensics & Monitoring Tool")
        self.geometry("900x600")

        # --- Layout Grid ---
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # --- Sidebar ---
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        self.logo_label = ctk.CTkLabel(self.sidebar, text="FORENSIC EYE v1.0", font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        self.status_btn = ctk.CTkButton(self.sidebar, text="System Status: Active", fg_color="green", state="disabled")
        self.status_btn.grid(row=1, column=0, padx=20, pady=10)

        # --- Main Alert Log Area ---
        self.log_frame = ctk.CTkFrame(self, corner_radius=10)
        self.log_frame.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        self.log_frame.grid_rowconfigure(1, weight=1)
        self.log_frame.grid_columnconfigure(0, weight=1)

        self.label_title = ctk.CTkLabel(self.log_frame, text="Real-Time Security Alerts", font=ctk.CTkFont(size=18, weight="bold"))
        self.label_title.grid(row=0, column=0, padx=20, pady=(10, 0), sticky="w")

        # Scrollable Text Box for Logs
        self.log_display = ctk.CTkTextbox(self.log_frame, font=("Courier New", 12))
        self.log_display.grid(row=1, column=0, padx=20, pady=20, sticky="nsew")
        self.log_display.configure(state="disabled") # Read-only

    def add_alert(self, message):
        """Method to thread-safely add alerts to the UI."""
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_msg = f"[{timestamp}] ALERT: {message}\n"
        
        self.log_display.configure(state="normal")
        self.log_display.insert("end", formatted_msg)
        self.log_display.see("end") # Scroll to bottom
        self.log_display.configure(state="disabled")

if __name__ == "__main__":
    app = ForensicDashboard()
    # Dummy alert for demonstration
    app.add_alert("Monitoring Engine Initialized...")
    app.add_alert("Scanning for suspicious network connections (Module 8/Pivoting)...")
    app.mainloop()