import psutil
import time
import json
import csv
import threading
from datetime import datetime
import os

# --- Configuration & Forensic Logging ---
LOG_JSON = "forensic_data.json"
LOG_CSV = "forensic_data.csv"

def save_event(event):
    """Saves forensic data to both JSON and CSV for SOC-level analysis."""
    # Append to JSON
    with open(LOG_JSON, "a") as jfile:
        json.dump(event, jfile)
        jfile.write("\n")
    
    # Append to CSV
    file_exists = os.path.isfile(LOG_CSV)
    with open(LOG_CSV, "a", newline="") as cfile:
        writer = csv.DictWriter(cfile, fieldnames=event.keys())
        if not file_exists:
            writer.writeheader()
        writer.writerow(event)

class EndpointMonitor:
    def __init__(self):
        self.running = True
        self.existing_pids = set(psutil.pids())

    def monitor_processes(self):
        """Detects new processes and unauthorized access attempts."""
        print("[*] Monitoring Process Activity...")
        while self.running:
            current_pids = set(psutil.pids())
            new_pids = current_pids - self.existing_pids

            for pid in new_pids:
                try:
                    proc = psutil.Process(pid)
                    # Checking for network connections linked to the process
                    connections = [f"{c.raddr.ip}:{c.raddr.port}" for c in proc.connections() if c.raddr]
                    
                    event = {
                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "event_type": "NEW_PROCESS",
                        "pid": pid,
                        "name": proc.name(),
                        "user": proc.username(),
                        "connections": ", ".join(connections) if connections else "None"
                    }
                    
                    print(f"[!] New Process: {event['name']} by {event['user']}")
                    save_event(event)
                    
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            
            self.existing_pids = current_pids
            time.sleep(1)

    def start(self):
        # Using Multi-threading as per project specs to maintain low overhead
        self.thread = threading.Thread(target=self.monitor_processes, daemon=True)
        self.thread.start()

if __name__ == "__main__":
    monitor = EndpointMonitor()
    monitor.monitor_processes()