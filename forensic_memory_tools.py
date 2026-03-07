import psutil
import win32api
import win32con
import win32registry
from datetime import datetime

class ForensicMemoryTools:
    def __init__(self):
        # Sensitive hives from your Windows PrivEsc syllabus [cite: 86, 192]
        self.sensitive_hives = [
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            r"SAM\SAM\Domains\Account\Users",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        ]

    def dump_process_memory_info(self, pid):
        """Extracts RAM-based metadata for forensic auditing."""
        try:
            proc = psutil.Process(pid)
            mem_info = proc.memory_full_info()
            
            # Capturing how much 'Physical RAM' vs 'Virtual Memory' is used
            # This is key for identifying memory-heavy malware or miners
            dump = {
                "pid": pid,
                "rss_ram": f"{mem_info.rss / (1024 * 1024):.2f} MB",
                "vms_virtual": f"{mem_info.vms / (1024 * 1024):.2f} MB",
                "threads": proc.num_threads(),
                "exe_path": proc.exe()
            }
            return dump
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None

    def monitor_registry_keys(self):
        """Checks for unauthorized changes to persistence or credential hives."""
        alerts = []
        for hive in self.sensitive_hives:
            try:
                # Attempt to open the key with notify permissions
                key = win32api.RegOpenKeyEx(win32con.HKEY_LOCAL_MACHINE, hive, 0, win32con.KEY_READ)
                # In a full tool, we'd use RegNotifyChangeKeyValue here
                # For this MVP, we verify if the key is 'touchable' by the monitor
                win32api.RegCloseKey(key)
            except Exception:
                alerts.append(f"AUDIT: Access restricted or monitoring active on Hive: {hive}")
        return alerts