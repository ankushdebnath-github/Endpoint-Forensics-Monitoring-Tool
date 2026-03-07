import os

# --- Step 4: THREAT DETECTION LOGIC ---

class ThreatDetector:
    def __init__(self):
        # Tools from your Skills list and OSCP syllabus that shouldn't run on a standard endpoint
        self.blacklisted_tools = {
            "nmap.exe": "Network Enumeration/Scanning",
            "hydra.exe": "Brute-Force Attack",
            "metasploit": "Exploitation Framework",
            "nc.exe": "Netcat (Potential Reverse Shell)",
            "responder.exe": "LLMNR/NBT-NS Poisoning",
            "winpeas.exe": "Privilege Escalation Script",
            "mimikatz.exe": "Credential Dumping",
            "hoaxshell": "Reverse Shell Payload"
        }

        # Ports often used for C2 (Command & Control) or reverse shells
        self.suspicious_ports = [4444, 5555, 8888, 9001]

    def analyze_process(self, process_name):
        """Checks if a process name matches a known hacking tool."""
        name_lower = process_name.lower()
        for tool, category in self.blacklisted_tools.items():
            if tool in name_lower:
                return f"CRITICAL: {category} tool detected ({process_name})"
        return None

    def analyze_connection(self, remote_ip, port):
        """Checks if a connection is being made to a common attack port."""
        if port in self.suspicious_ports:
            return f"WARNING: Connection to common C2/Exploit port detected ({port})"
        return None

    def check_file_integrity(self, file_path):
        """Simple check to see if a sensitive system file is being accessed."""
        # This relates to your 'Abusing SAM & Registry Hive' module in the syllabus
        sensitive_files = ["C:\\Windows\\System32\\config\\SAM", "C:\\Windows\\System32\\config\\SYSTEM"]
        if file_path in sensitive_files:
            return "CRITICAL: Access attempt to Windows SAM/System hive"
        return None