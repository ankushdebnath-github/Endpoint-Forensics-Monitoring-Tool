import psutil
import win32evtlog # Requires: pip install pywin32

class AdvancedDetector:
    def __init__(self):
        # Tracking for Parent-Child anomalies (OSCP Module 6)
        self.suspicious_parents = ["explorer.exe", "svchost.exe", "runtimebroker.exe"]
        self.dangerous_children = ["cmd.exe", "powershell.exe", "whoami.exe", "net.exe"]
        
        # Tracking for Web Shells (OWASP Top 10)
        self.web_servers = ["httpd.exe", "nginx.exe", "w3wp.exe"]

    def check_brute_force(self):
        """Monitors Windows Security Logs for Event ID 4625 (Failed Login)."""
        server = 'localhost'
        log_type = 'Security'
        try:
            hand = win32evtlog.OpenEventLog(server, log_type)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            
            failed_count = 0
            for event in events:
                if event.EventID == 4625: # Logon Failure code
                    failed_count += 1
            
            if failed_count > 5:
                return f"CRITICAL: {failed_count} Failed Login Attempts Detected (Brute-Force)"
        except Exception:
            return None
        return None

    def check_process_tree(self, proc_name, parent_name):
        """Detects if a common process is spawning a shell (Privilege Escalation check)."""
        if parent_name.lower() in self.suspicious_parents and proc_name.lower() in self.dangerous_children:
            return f"WARNING: Suspicious Parent-Child Relationship ({parent_name} -> {proc_name})"
        return None

    def check_web_shell(self, proc_name, parent_name):
        """Detects if a web server is spawning a system shell (OWASP Command Injection)."""
        if parent_name.lower() in self.web_servers and proc_name.lower() in self.dangerous_children:
            return f"CRITICAL: Potential Web Shell / Command Injection detected from {parent_name}"
        return None