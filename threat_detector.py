"""Known attack tools and ports. Every check returns a Finding, or None when all is normal."""
import ipaddress
import ntpath
import re
from collections import namedtuple

# level: "WARNING" or "CRITICAL".  technique: MITRE ATT&CK number, for the report.
Finding = namedtuple("Finding", "level message technique")


def stem(name):
    """'C:\\Tools\\NC.exe' -> 'nc'"""
    base = ntpath.basename((name or "").strip().strip('"')).lower()
    return re.sub(r"\.(exe|com|py|ps1|bat|cmd|rb|pl|sh|jar)$", "", base)


class ThreatDetector:
    def __init__(self):
        # The name has to match exactly, so sync.exe is not mistaken for nc.exe
        self.blacklisted_tools = {
            "nmap": ("Network scanning", "T1046"),
            "masscan": ("Network scanning", "T1046"),
            "hydra": ("Password brute-force", "T1110"),
            "nc": ("Netcat (possible reverse shell)", "T1059"),
            "nc64": ("Netcat (possible reverse shell)", "T1059"),
            "ncat": ("Netcat (possible reverse shell)", "T1059"),
            "responder": ("LLMNR/NBT-NS poisoning", "T1557.001"),
            "rubeus": ("Kerberos ticket theft", "T1558"),
            "sharphound": ("Active Directory mapping", "T1087.002"),
            "lazagne": ("Password theft", "T1555"),
        }
        # These come in versions such as winPEASx64.exe, so the start of the name is enough
        self.blacklisted_starts = {
            "mimikatz": ("Credential dumping", "T1003"),
            "winpeas": ("Privilege escalation script", "T1068"),
            "metasploit": ("Exploitation framework", "T1203"),
            "msfconsole": ("Exploitation framework", "T1203"),
            "hoaxshell": ("Reverse shell", "T1059.001"),
        }
        self.script_runners = {"python", "pythonw", "py", "ruby", "perl", "powershell", "pwsh", "java", "bash"}
        # Ports often used for remote control of a hacked PC (C2) or reverse shells
        self.suspicious_ports = {4444, 5555, 8888, 9001}

    def lookup(self, name):
        if name in self.blacklisted_tools:
            return self.blacklisted_tools[name]
        for start, found in self.blacklisted_starts.items():
            if name.startswith(start):
                return found
        return None

    def analyze_process(self, process_name, arguments=()):
        """Is this a known attack tool, or a script runner that was started with one?"""
        found = self.lookup(stem(process_name))
        shown = process_name
        if not found and stem(process_name).rstrip("0123456789.") in self.script_runners:
            for argument in arguments[1:]:
                found = self.lookup(stem(argument))
                if found:
                    shown = f"{ntpath.basename(argument)} (run by {process_name})"
                    break
        if found:
            return Finding("CRITICAL", f"{found[0]} tool: {shown}", found[1])
        return None

    def analyze_connection(self, remote_ip, port):
        """Is the PC talking to a port that attack tools like to use?"""
        if port not in self.suspicious_ports:
            return None
        try:
            if ipaddress.ip_address(remote_ip.split("%")[0]).is_loopback:
                return None                     # a program talking to itself on this PC
        except ValueError:
            pass
        return Finding("WARNING", f"Connection to {remote_ip} port {port}, often used by attack tools", "T1571")
