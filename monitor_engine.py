"""Watches the PC and writes what it sees to the log. It only reads: it never stops or deletes anything.

Without a window:  py monitor_engine.py
"""
import csv
import ctypes
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta

import psutil

from advanced_detector import AdvancedDetector
from forensic_memory_tools import ForensicMemoryTools
from pivot_detector import PivotDetector
from threat_detector import Finding, ThreatDetector, stem

DATA_DIR = os.path.join(os.path.expanduser("~"), ".endpoint-forensics")
FIELDS = ["timestamp", "level", "type", "message", "process", "pid", "parent", "user", "ram_mb", "path",
          "command", "technique"]
RANK = {"INFO": 0, "WARNING": 1, "CRITICAL": 2}
MAX_LOG = 20 * 1024 * 1024


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def hide_passwords(text):
    """Command lines sometimes hold passwords. They must not end up in a log or a report."""
    text = re.sub(r"(?i)((?<![a-z])(?:password|passwd|pwd|pass|token|secret|api[-_]?key)[\"']?\s*[:=\s]\s*)"
                  r"(\"[^\"]*\"|'[^']*'|\S+)", r"\1***", text)
    text = re.sub(r"(?i)(authorization:\s*\w+\s+)[^\s\"']+", r"\1***", text)
    return re.sub(r"(://[^/\s:@]+:)[^@\s/]+@", r"\1***@", text)


class EventLog:
    """One log for everything: the window, the console and the report all use these files."""

    def __init__(self, folder=None):
        self.folder = folder or DATA_DIR
        os.makedirs(self.folder, exist_ok=True)
        self.json_path = os.path.join(self.folder, "forensic_data.json")
        self.csv_path = os.path.join(self.folder, "forensic_data.csv")
        self.lock = threading.Lock()

    @staticmethod
    def make_room(path):
        """Start a new file at 20 MB and keep the one before it."""
        if os.path.exists(path) and os.path.getsize(path) > MAX_LOG:
            os.replace(path, path + ".old")

    def save(self, event):
        with self.lock:
            self.make_room(self.json_path)
            self.make_room(self.csv_path)
            with open(self.json_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, ensure_ascii=False) + "\n")
            is_new = not os.path.exists(self.csv_path)
            with open(self.csv_path, "a", encoding="utf-8-sig" if is_new else "utf-8", newline="") as handle:
                writer = csv.writer(handle)
                if is_new:
                    writer.writerow(FIELDS)
                writer.writerow([self.safe_cell(event.get(name, "")) for name in FIELDS])

    @staticmethod
    def safe_cell(value):
        """Stop Excel from running a hostile file name as a formula."""
        value = "" if value is None else str(value)
        return "'" + value if value[:1] in ("=", "+", "-", "@") else value

    def read(self, hours=24):
        """Events of the last hours, oldest first. Damaged lines are skipped."""
        since = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        events = []
        with self.lock:
            for path in (self.json_path + ".old", self.json_path):
                try:
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        for line in handle:
                            try:
                                event = json.loads(line)
                                if event["timestamp"] >= since:
                                    events.append(event)
                            except (ValueError, KeyError, TypeError):
                                continue
                except FileNotFoundError:
                    continue
        return events


class EndpointMonitor:
    def __init__(self, on_event=print, log=None):
        self.on_event = on_event
        self.log = log or EventLog()
        self.threats, self.advanced = ThreatDetector(), AdvancedDetector()
        self.pivots, self.memory = PivotDetector(), ForensicMemoryTools()
        self.stopping, self.paused = threading.Event(), threading.Event()
        self.existing_pids, self.seen_connections = set(), set()
        self.registry, self.files, self.gone_files = {}, {}, set()
        self.last_login_alert, self.logins_readable = 0.0, True
        self.allow_path = os.path.join(self.log.folder, "allowlist.txt")
        self.allowed = self.read_allowlist()
        self.thread = None

    # -- programs the user trusts
    def read_allowlist(self):
        try:
            with open(self.allow_path, encoding="utf-8") as handle:
                return {line.strip().lower() for line in handle if line.strip() and not line.startswith("#")}
        except FileNotFoundError:
            return set()

    def allow(self, process_name):
        self.allowed = self.allowed | {process_name.lower()}
        with open(self.allow_path, "w", encoding="utf-8") as handle:
            handle.write("# Programs that no longer raise an alert, one name on each line\n")
            handle.write("\n".join(sorted(self.allowed)) + "\n")

    # -- making events
    def report(self, kind, finding, facts=None):
        facts = facts or {}
        name = facts.get("name") or ""
        if name.lower() in self.allowed and finding.level != "INFO":
            finding = finding._replace(level="INFO", message=finding.message + " (allowed by you)")
        memory = facts.get("memory_info")
        event = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "level": finding.level, "type": kind,
            "message": hide_passwords(finding.message), "process": name, "pid": facts.get("pid"),
            "parent": facts.get("parent") or "", "user": facts.get("username") or "",
            "ram_mb": round(memory.rss / 1048576, 1) if memory else None, "path": facts.get("exe") or "",
            # Only kept for alerts: normal command lines are nobody's business
            "command": hide_passwords(" ".join(facts.get("cmdline") or ()))[:600] if finding.level != "INFO" else "",
            "technique": finding.technique}
        self.log.save(event)
        self.on_event(event)
        return event

    # -- programs
    def look_at(self, pid):
        """Facts of one program, or None when it is already gone."""
        try:
            proc = psutil.Process(pid)
            facts = proc.as_dict(["name", "username", "exe", "cmdline", "memory_info", "ppid"], ad_value=None)
            facts["pid"] = pid
            try:
                parent = proc.parent()          # None when the number was given to a newer program
                facts["parent"] = parent.name() if parent else ""
            except psutil.Error:
                facts["parent"] = ""
            return facts
        except (psutil.NoSuchProcess, OSError):
            return None

    def judge(self, facts):
        """Every check for one program. Returns the most serious finding, or None."""
        name, parent, arguments = facts.get("name") or "", facts.get("parent") or "", facts.get("cmdline") or []
        found = [self.threats.analyze_process(name, arguments), self.pivots.check_tool(name),
                 self.advanced.check_web_shell(name, parent), self.advanced.check_process_tree(name, parent),
                 self.advanced.check_command_line(arguments),
                 self.advanced.check_fake_system_program(name, facts.get("exe"))]
        found = [finding for finding in found if finding]
        return max(found, key=lambda finding: RANK[finding.level]) if found else None

    def check_processes(self, first=False):
        current = set(psutil.pids())
        for pid in sorted(current - self.existing_pids):
            facts = self.look_at(pid) if pid not in (0, os.getpid()) else None
            if not facts:
                continue
            finding = self.judge(facts)
            if finding:
                self.report("PROCESS", finding, facts)
            elif not first:
                self.report("NEW_PROCESS", Finding("INFO", f"Started: {facts['name']}", ""), facts)
        self.existing_pids = current

    # -- network
    def check_connections(self):
        now = set()
        for link in psutil.net_connections(kind="inet"):
            if link.status == psutil.CONN_LISTEN:
                finding = self.pivots.check_listener(link.laddr.ip, link.laddr.port)
                place = ("open", link.pid, link.laddr.port)
            elif link.raddr:
                finding = self.threats.analyze_connection(link.raddr.ip, link.raddr.port)
                place = ("to", link.pid, link.raddr.ip, link.raddr.port)
            else:
                continue
            if finding:
                now.add(place)
                if place not in self.seen_connections:
                    self.report("NETWORK", finding, self.look_at(link.pid) if link.pid else None)
        self.seen_connections = now             # one that closes and comes back is reported again

    # -- registry, files and logins
    def check_registry(self):
        current = self.memory.read_registry()
        for finding in self.memory.compare_registry(self.registry, current):
            self.report("REGISTRY", finding)
        self.registry = current

    def check_files(self):
        current = self.memory.read_files(self.files)
        for finding in self.memory.compare_files(self.files, current, self.gone_files):
            self.report("FILE", finding)
        self.files = {**self.files, **current}
        self.gone_files = set(self.files) - set(current)

    def check_logins(self):
        if not self.logins_readable:
            return
        try:
            finding = self.advanced.check_brute_force()
        except PermissionError:
            self.logins_readable = False
            self.report("STATUS", Finding("INFO", "Failed logins cannot be checked. Start as administrator for "
                                                  "that.", ""))
            return
        if finding and time.monotonic() - self.last_login_alert > self.advanced.minutes * 60:
            self.last_login_alert = time.monotonic()
            self.report("LOGIN", finding)

    # -- the loop
    def baseline(self):
        """Learn what is normal now, and check what is already running."""
        self.last_login_alert = -self.advanced.minutes * 60 - 1
        self.registry, self.files = self.memory.read_registry(), self.memory.read_files()
        self.report("STATUS", Finding("INFO", f"Monitoring started. {len(psutil.pids())} programs running, "
                                              f"{len(self.registry)} start-up settings and {len(self.files)} "
                                              "files watched.", ""))
        for finding in self.memory.check_lock_screen(self.files):
            self.report("FILE", finding)
        self.check_processes(first=True)

    def monitor_processes(self):
        jobs = [[self.check_processes, 1.5, 0.0], [self.check_connections, 5, 0.0], [self.check_logins, 20, 0.0],
                [self.check_registry, 10, 0.0], [self.check_files, 30, 0.0]]
        broken = set()
        self.guard(self.baseline, broken)
        while not self.stopping.wait(0.5):
            if self.paused.is_set():
                continue
            for job in jobs:
                if time.monotonic() >= job[2]:
                    self.guard(job[0], broken)
                    job[2] = time.monotonic() + job[1]

    def guard(self, work, broken):
        """One check that fails must not stop the others, and must not stay unnoticed."""
        try:
            work()
            broken.discard(work.__name__)
        except Exception as problem:
            if work.__name__ not in broken:
                broken.add(work.__name__)
                try:
                    self.report("STATUS", Finding("WARNING", f"{work.__name__} does not work: "
                                                             f"{type(problem).__name__}: {problem}", ""))
                except OSError:
                    self.on_event({"timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "level": "WARNING",
                                   "type": "STATUS", "message": f"The log cannot be written: {problem}"})

    def pause(self, on):
        if on:
            self.paused.set()
        else:                                   # what started during the pause still gets checked
            self.paused.clear()

    def start(self):
        self.thread = threading.Thread(target=self.monitor_processes, daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread:
            self.thread.join(5)


def show(event):
    print(f"[{event['timestamp']}] {event['level']:8} {event['message']}")


if __name__ == "__main__":
    print("Monitoring. Press Ctrl+C to stop.")
    monitor = EndpointMonitor(show)
    monitor.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        monitor.stop()
        print("Stopped. Log:", monitor.log.json_path)
