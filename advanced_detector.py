"""Suspicious behaviour: who started what, risky commands, fake system programs, failed logins."""
import collections
import ctypes
import ntpath
import os
import re
import xml.etree.ElementTree as ET

from threat_detector import Finding, stem

SHELLS = {"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "whoami", "net", "net1"}
OFFICE = {"winword", "excel", "powerpnt", "outlook", "msaccess", "acrord32", "acrobat"}
WEB_SERVERS = {"httpd", "nginx", "w3wp", "php-cgi", "tomcat9", "tomcat10"}
QUIET_PARENTS = {"wmiprvse", "runtimebroker"}      # these rarely have a reason to open a shell

# (pattern in the command line, level, what it means, MITRE number)
RISKY_COMMANDS = [(re.compile(pattern, re.I), level, meaning, technique) for pattern, level, meaning, technique in (
    (r"\b(powershell|pwsh)\b.*\s-e(c|nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}", "WARNING",
     "PowerShell with a hidden (encoded) command", "T1027"),
    (r"\b(powershell|pwsh)\b.*(downloadstring|downloadfile|invoke-expression|\biex\b).*https?://|"
     r"\b(powershell|pwsh)\b.*https?://.*(\biex\b|invoke-expression)", "CRITICAL",
     "PowerShell downloads and runs code", "T1059.001"),
    (r"\bcertutil\b.*-urlcache", "CRITICAL", "certutil used to download a file", "T1105"),
    (r"\bbitsadmin\b.*/transfer", "WARNING", "bitsadmin used to download a file", "T1197"),
    (r"\bmshta\b.*(https?:|javascript:|vbscript:)", "CRITICAL", "mshta runs code from a link", "T1218.005"),
    (r"\bregsvr32\b.*/i:https?:", "CRITICAL", "regsvr32 runs code from a link", "T1218.010"),
    (r"\bvssadmin\b.*\bdelete\b.*\bshadows\b|\bwmic\b.*\bshadowcopy\b.*\bdelete\b", "CRITICAL",
     "Backups (shadow copies) deleted, typical for ransomware", "T1490"),
    (r"\bwevtutil\b.*\s(cl|clear-log)\s", "CRITICAL", "Windows event log cleared", "T1070.001"),
    (r"\breg\b.*\bsave\b.*\bhklm\\(sam|system|security)\b", "CRITICAL", "Password database copied", "T1003.002"),
    (r"\bcomsvcs(\.dll)?\b.*minidump|\bprocdump(64)?\b.*\blsass\b", "CRITICAL",
     "Memory of the login process copied", "T1003.001"),
)]

# Windows programs that only ever run from the Windows folder
SYSTEM_PROGRAMS = {"svchost", "lsass", "csrss", "winlogon", "services", "smss", "wininit", "spoolsv", "taskhostw"}


class AdvancedDetector:
    def __init__(self, attempts=5, minutes=10):
        self.attempts, self.minutes = attempts, minutes
        self.system_root = os.environ.get("SystemRoot", r"C:\Windows").lower()

    def check_process_tree(self, proc_name, parent_name):
        """A document or a background service that opens a shell is a classic first step of an attack.

        Explorer opening cmd or PowerShell is left out: that is simply someone using the Start menu.
        """
        child, parent = stem(proc_name), stem(parent_name)
        if child not in SHELLS:
            return None
        if parent in OFFICE:
            return Finding("CRITICAL", f"{parent_name} opened {proc_name} (possible malicious document)", "T1204.002")
        if parent in QUIET_PARENTS:
            return Finding("WARNING", f"Unusual start: {parent_name} opened {proc_name}", "T1047")
        return None

    def check_web_shell(self, proc_name, parent_name):
        """A web server that opens a shell usually means somebody runs commands through the website."""
        if stem(parent_name) in WEB_SERVERS and stem(proc_name) in SHELLS:
            return Finding("CRITICAL", f"Possible web shell: {parent_name} opened {proc_name}", "T1505.003")
        return None

    def check_command_line(self, arguments):
        line = " ".join(arguments or ())
        for pattern, level, meaning, technique in RISKY_COMMANDS:
            if pattern.search(line):
                return Finding(level, meaning, technique)
        return None

    def check_fake_system_program(self, proc_name, path):
        """svchost.exe in a Downloads folder is not the real svchost.exe."""
        if stem(proc_name) not in SYSTEM_PROGRAMS or not path or not ntpath.isabs(path):
            return None
        if path.lower().startswith(self.system_root + "\\"):
            return None
        return Finding("CRITICAL", f"{proc_name} runs from the wrong folder: {path}", "T1036.005")

    def check_brute_force(self):
        """Failed logins (event 4625) in the last minutes. Raises PermissionError without administrator rights."""
        query = (f"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= {self.minutes * 60000}]]]")
        return self.judge_logins(read_event_log("Security", query))

    def judge_logins(self, events):
        if len(events) < self.attempts:
            return None
        accounts, sources = collections.Counter(), collections.Counter()
        for text in events:
            values = event_values(text)
            accounts[values.get("TargetUserName") or "?"] += 1
            address = values.get("IpAddress") or "-"
            sources["this PC" if address in ("-", "::1", "127.0.0.1") else address] += 1
        return Finding("CRITICAL", f"{len(events)} failed logins in {self.minutes} minutes. Most tried account: "
                                   f"{accounts.most_common(1)[0][0]}. From: {sources.most_common(1)[0][0]}", "T1110")


def event_values(text):
    values = {}
    for item in ET.fromstring(text).iter():
        if item.tag.endswith("}Data") and item.get("Name"):
            values[item.get("Name")] = (item.text or "").strip()
    return values


def read_event_log(channel, query, limit=200):
    """Newest events of a Windows log as XML text, read with Windows' own function (wevtapi)."""
    api = ctypes.WinDLL("wevtapi", use_last_error=True)
    handle = ctypes.c_void_p
    api.EvtQuery.restype = handle
    api.EvtQuery.argtypes = [handle, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    api.EvtNext.argtypes = [handle, ctypes.c_uint32, ctypes.POINTER(handle), ctypes.c_uint32, ctypes.c_uint32,
                            ctypes.POINTER(ctypes.c_uint32)]
    api.EvtRender.argtypes = [handle, handle, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                              ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
    api.EvtClose.argtypes = [handle]
    results = api.EvtQuery(None, channel, query, 0x1 | 0x200)          # a log by name, newest first
    if not results:
        code = ctypes.get_last_error()
        if code == 5:
            raise PermissionError(f"Administrator rights are needed to read the {channel} log")
        raise OSError(code, f"The {channel} log could not be read: {ctypes.FormatError(code)}")
    texts = []
    try:
        event, got = handle(), ctypes.c_uint32()
        while len(texts) < limit and api.EvtNext(results, 1, ctypes.byref(event), 1000, 0, ctypes.byref(got)):
            try:
                used, count = ctypes.c_uint32(), ctypes.c_uint32()
                api.EvtRender(None, event, 1, 0, None, ctypes.byref(used), ctypes.byref(count))
                room = ctypes.create_unicode_buffer(used.value // 2 + 1)
                if api.EvtRender(None, event, 1, used.value, room, ctypes.byref(used), ctypes.byref(count)):
                    texts.append(room.value)
            finally:
                api.EvtClose(event)
    finally:
        api.EvtClose(results)
    return texts
