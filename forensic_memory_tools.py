"""Memory facts of a program, and changes in start-up settings and important Windows files. Read-only."""
import hashlib
import os
import winreg

import psutil

from threat_detector import Finding

RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
# (where, key, only these values or None for all, level when it changes, MITRE number)
WATCHED_KEYS = [
    ("HKLM", RUN, None, "WARNING", "T1547.001"), ("HKLM", RUN + "Once", None, "WARNING", "T1547.001"),
    ("HKCU", RUN, None, "WARNING", "T1547.001"), ("HKCU", RUN + "Once", None, "WARNING", "T1547.001"),
    ("HKLM", WINLOGON, ("Shell", "Userinit"), "CRITICAL", "T1547.004"),
    ("HKLM", LSA, ("Security Packages", "Notification Packages", "Authentication Packages", "RunAsPPL"),
     "CRITICAL", "T1547.005"),
]
ROOTS = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
# The accessibility programs open from the lock screen, so attackers replace them with cmd.exe
LOCK_SCREEN_PROGRAMS = ["utilman.exe", "sethc.exe", "osk.exe", "Magnify.exe", "Narrator.exe"]
WATCHED_FILES = [os.path.join(SYSTEM32, name) for name in ["cmd.exe"] + LOCK_SCREEN_PROGRAMS] + [
    os.path.join(SYSTEM32, "drivers", "etc", "hosts")]


class ForensicMemoryTools:
    def dump_process_memory_info(self, pid):
        """Facts about one running program. This does not copy the memory itself."""
        try:
            proc = psutil.Process(pid)
            facts = proc.as_dict(["name", "exe", "memory_info", "num_threads", "username", "create_time", "cmdline"],
                                 ad_value=None)
        except psutil.Error:
            return None
        memory = facts.pop("memory_info")
        facts["pid"] = pid
        facts["ram_mb"] = round(memory.rss / 1048576, 1) if memory else None
        facts["virtual_mb"] = round(memory.vms / 1048576, 1) if memory else None
        return facts

    # -- start-up settings in the registry
    def read_registry(self, watched=None):
        """{(where, key, value name): data}. Keys that cannot be read are left out."""
        found = {}
        for root, path, names, _, _ in watched or WATCHED_KEYS:
            try:
                key = winreg.OpenKey(ROOTS[root], path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            except OSError:
                continue
            with key:
                for number in range(winreg.QueryInfoKey(key)[1]):
                    try:
                        name, data, _ = winreg.EnumValue(key, number)
                    except OSError:
                        break
                    if names is None or name in names:
                        found[(root, path, name)] = str(data)
        return found

    def compare_registry(self, before, after):
        rules = {(root, path): (level, technique) for root, path, _, level, technique in WATCHED_KEYS}
        findings = []
        for place in sorted(set(before) | set(after)):
            old, new = before.get(place), after.get(place)
            if old == new:
                continue
            level, technique = rules.get(place[:2], ("WARNING", "T1112"))
            where = f"{place[0]}\\{place[1].rsplit(chr(92), 1)[-1]}\\{place[2]}"
            if old is None:
                findings.append(Finding(level, f"New start-up entry {where} = {new[:200]}", technique))
            elif new is None:
                findings.append(Finding("INFO", f"Start-up entry removed: {where}", ""))
            else:
                findings.append(Finding(level, f"Start-up entry changed: {where} = {new[:200]} "
                                               f"(before: {old[:200]})", technique))
        return findings

    # -- important files
    def read_files(self, before=None, paths=None):
        """{path: (size, time, sha256)}. The slow hash is only worked out again when size or time changed."""
        found = {}
        for path in paths or WATCHED_FILES:
            try:
                info = os.stat(path)
                old = (before or {}).get(path)
                if old and old[:2] == (info.st_size, info.st_mtime_ns):
                    found[path] = old
                    continue
                with open(path, "rb") as handle:
                    found[path] = (info.st_size, info.st_mtime_ns, hashlib.sha256(handle.read()).hexdigest())
            except OSError:
                continue
        return found

    def compare_files(self, before, after, known_gone=()):
        findings = []
        for path, new in after.items():
            old = before.get(path)
            if old and old[2] != new[2]:
                findings.append(Finding("CRITICAL", f"Important file changed: {path} (a Windows update can also do "
                                                    "this)", "T1565.001"))
        for path in before:
            if path not in after and path not in known_gone:
                findings.append(Finding("WARNING", f"Important file is gone or locked: {path}", "T1565.001"))
        return findings

    def check_lock_screen(self, files):
        """Is one of the lock screen programs really cmd.exe under another name?"""
        shell = files.get(os.path.join(SYSTEM32, "cmd.exe"))
        return [Finding("CRITICAL", f"Lock screen backdoor: {name} is a copy of cmd.exe", "T1546.008")
                for name in LOCK_SCREEN_PROGRAMS
                if shell and files.get(os.path.join(SYSTEM32, name), ("", "", None))[2] == shell[2]]
