"""The window. It shows what the monitor reports; all checking is done in monitor_engine.py."""
import collections
import ctypes
import os
import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

import psutil

from monitor_engine import EndpointMonitor, is_admin
from report_generator import ForensicReporter

BG, PANEL, FIELD, LINE = "#0f1522", "#182033", "#0b101b", "#2a3550"
TEXT, SOFT, ACCENT = "#e8edf7", "#9aa7c2", "#3d7bfd"
COLOURS = {"CRITICAL": "#ff5168", "WARNING": "#f2b04a", "INFO": "#9aa7c2"}
GOOD = "#3ecf8e"
MAX_ROWS = 3000


class ForensicDashboard(tk.Tk):
    def __init__(self, monitor=None):
        super().__init__()
        self.withdraw()
        self.inbox = queue.Queue()              # the monitor runs beside the window and only talks through this
        self.monitor = monitor or EndpointMonitor()
        self.monitor.on_event = lambda event: self.inbox.put(("event", event))
        self.reporter = ForensicReporter(self.monitor.log)
        self.events, self.count = {}, collections.Counter()
        self.open_alerts = collections.Counter()
        self.number, self.reading = 0, False
        self.unit = max(1.0, self.winfo_fpixels("1i") / 96)

        self.title("Endpoint Forensics & Monitoring Tool 3.0")
        width = min(self.px(1200), self.winfo_screenwidth() - 40)
        height = min(self.px(780), self.winfo_screenheight() - 90)
        self.geometry(f"{width}x{height}+{(self.winfo_screenwidth() - width) // 2}+20")
        self.minsize(self.px(900), self.px(580))
        self.configure(bg=BG)
        self.make_style()
        self.make_head()
        self.make_details()                     # placed before the tabs so it never gets squeezed out
        self.make_tabs()
        self.show_status()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.deiconify()
        self.monitor.start()
        self.after(150, self.read_inbox)

    def px(self, number):
        return int(number * self.unit)

    # ------------------------------------------------------------ look
    def make_style(self):
        style, font = ttk.Style(self), ("Segoe UI", 10)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=TEXT, fieldbackground=FIELD, bordercolor=LINE,
                        lightcolor=LINE, darkcolor=LINE, troughcolor=FIELD, font=font, focuscolor=ACCENT)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("Soft.TLabel", foreground=SOFT)
        style.configure("Status.TLabel", background=PANEL, font=("Segoe UI Semibold", 19))
        style.configure("Hint.TLabel", background=PANEL, foreground=SOFT)
        style.configure("Number.TLabel", background=PANEL, font=("Segoe UI Semibold", 19))
        style.configure("TButton", background="#24304a", foreground=TEXT, padding=(self.px(12), self.px(6)),
                        borderwidth=0, relief="flat", anchor="center")
        style.map("TButton", background=[("disabled", "#1a2235"), ("active", "#314062")],
                  foreground=[("disabled", "#5d6982")])
        style.configure("Main.TButton", background=ACCENT, foreground="#ffffff", font=("Segoe UI Semibold", 10))
        style.map("Main.TButton", background=[("disabled", "#1f3564"), ("active", "#5a90ff")])
        style.configure("TEntry", foreground=TEXT, insertcolor=TEXT, padding=self.px(5))
        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=0)
        style.configure("TNotebook.Tab", background=BG, foreground=SOFT, padding=(self.px(16), self.px(7)),
                        borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", PANEL)], foreground=[("selected", TEXT)],
                  padding=[("selected", (self.px(16), self.px(7)))],
                  lightcolor=[("selected", ACCENT), ("!selected", BG)],
                  bordercolor=[("selected", LINE), ("!selected", BG)])
        style.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=TEXT,
                        rowheight=self.px(25), borderwidth=0)
        style.configure("Treeview.Heading", background="#24304a", foreground=SOFT, padding=self.px(5), relief="flat")
        style.map("Treeview.Heading", background=[("active", "#314062")])
        style.map("Treeview", background=[("selected", "#2b4a8f")], foreground=[("selected", "#ffffff")])
        style.configure("TScrollbar", background="#3a4a70", troughcolor=FIELD, arrowcolor=SOFT, borderwidth=0,
                        gripcount=0, bordercolor=FIELD, lightcolor=FIELD, darkcolor=FIELD)
        style.map("TScrollbar", background=[("disabled", FIELD), ("active", "#4b5e8c")])

    def make_head(self):
        card = ttk.Frame(self, style="Panel.TFrame", padding=self.px(16))
        card.pack(fill="x", padx=self.px(18), pady=(self.px(16), self.px(10)))
        left = ttk.Frame(card, style="Panel.TFrame")
        left.pack(side="left", fill="both", expand=True)
        self.status_label = ttk.Label(left, style="Status.TLabel")
        self.status_label.pack(anchor="w")
        self.hint = ttk.Label(left, style="Hint.TLabel")
        self.hint.pack(anchor="w")
        row = ttk.Frame(left, style="Panel.TFrame")
        row.pack(anchor="w", pady=(self.px(10), 0))
        self.report_btn = self.button(row, "Generate PDF report", self.create_report, "Main.TButton")
        self.pause_btn = self.button(row, "Pause", self.toggle_pause)
        self.seen_btn = self.button(row, "Mark alerts as seen", self.mark_seen)
        self.button(row, "Open log folder", lambda: os.startfile(self.monitor.log.folder))
        self.numbers = {}
        for level, name in (("INFO", "Events"), ("WARNING", "Warnings"), ("CRITICAL", "Critical")):
            box = ttk.Frame(card, style="Panel.TFrame")
            box.pack(side="left", padx=(self.px(28), 0))
            self.numbers[level] = ttk.Label(box, text="0", style="Number.TLabel",
                                            foreground=TEXT if level == "INFO" else COLOURS[level])
            self.numbers[level].pack()
            ttk.Label(box, text=name, style="Hint.TLabel").pack()

    def button(self, parent, text, command, style="TButton"):
        button = ttk.Button(parent, text=text, command=command, style=style)
        button.pack(side="left", padx=(0, self.px(8)))
        return button

    def make_details(self):
        card = ttk.Frame(self, style="Panel.TFrame", padding=self.px(10))
        card.pack(side="bottom", fill="x", padx=self.px(18), pady=(0, self.px(14)))
        side = ttk.Frame(card, style="Panel.TFrame")
        side.pack(side="right", anchor="n", padx=(self.px(10), 0))
        self.allow_btn = ttk.Button(side, text="Trust this program", command=self.allow_selected)
        self.allow_btn.pack()
        self.allow_btn.state(["disabled"])
        self.details = tk.Text(card, height=7, bg=PANEL, fg=TEXT, relief="flat", wrap="word", font=("Segoe UI", 10),
                               highlightthickness=0, state="disabled", selectbackground="#2b4a8f",
                               tabs=(self.px(100),))
        self.details.tag_configure("name", foreground=SOFT)
        self.details.tag_configure("value", lmargin2=self.px(100))
        self.details.pack(side="left", fill="x", expand=True)
        self.show_details([("", "Click a row to see its details.")])

    def make_tabs(self):
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=self.px(18), pady=(0, self.px(10)))
        pages = {}
        for name in ("Alerts", "All activity", "Running programs"):
            pages[name] = ttk.Frame(self.tabs, padding=self.px(10))
            self.tabs.add(pages[name], text=name)
        self.pages = pages
        event_columns = [("Time", 150), ("Level", 90), ("What", 560), ("Program", 170), ("Started by", 140)]
        self.alert_table = self.table(pages["Alerts"], event_columns)
        row = ttk.Frame(pages["All activity"])
        row.pack(fill="x", pady=(0, self.px(8)))
        ttk.Label(row, text="Find", style="Soft.TLabel").pack(side="left", padx=(0, self.px(8)))
        self.find = tk.StringVar()
        self.find.trace_add("write", lambda *_: self.fill_activity())
        ttk.Entry(row, textvariable=self.find, width=34).pack(side="left")
        self.all_table = self.table(pages["All activity"], event_columns)
        row = ttk.Frame(pages["Running programs"])
        row.pack(fill="x", pady=(0, self.px(8)))
        self.refresh_btn = self.button(row, "Refresh", self.load_programs)
        self.program_note = ttk.Label(row, style="Soft.TLabel")
        self.program_note.pack(side="left")
        self.program_table = self.table(pages["Running programs"], [
            ("Program", 240), ("PID", 80), ("RAM (MB)", 100), ("Threads", 80), ("User", 200), ("Path", 420)])
        for table in (self.alert_table, self.all_table):
            table.bind("<<TreeviewSelect>>", lambda event: self.event_chosen(event.widget))
        self.program_table.bind("<<TreeviewSelect>>", lambda event: self.program_chosen())
        self.tabs.bind("<<NotebookTabChanged>>", lambda event: self.tab_changed())

    def table(self, parent, columns):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        table = ttk.Treeview(frame, columns=[name for name, _ in columns], show="headings", selectmode="browse")
        widest = max(width for _, width in columns)
        for name, width in columns:
            table.heading(name, text=name, anchor="w", command=lambda n=name: self.sort_table(table, n))
            table.column(name, width=self.px(width), minwidth=self.px(50), anchor="w", stretch=width == widest)
        bar = ttk.Scrollbar(frame, command=table.yview)
        table.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        table.pack(side="left", fill="both", expand=True)
        for level, colour in COLOURS.items():
            table.tag_configure(level, foreground=colour)
        table.sorted_by = None
        return table

    @staticmethod
    def sort_table(table, column):
        def key(row):
            value = table.set(row, column)
            try:
                return 0, float(value), ""
            except ValueError:
                return 1, 0.0, value.lower()
        backwards = table.sorted_by == (column, False)
        for place, row in enumerate(sorted(table.get_children(), key=key, reverse=backwards)):
            table.move(row, "", place)
        table.sorted_by = (column, backwards)

    # ------------------------------------------------------------ events
    def read_inbox(self):
        changed = False
        try:
            for _ in range(200):
                kind, value = self.inbox.get_nowait()
                if kind == "event":
                    self.add_event(value)
                    changed = True
                elif kind == "programs":
                    self.show_programs(value)
                elif kind == "report":
                    self.report_done(*value)
        except queue.Empty:
            pass
        if changed:
            self.show_status()
        self.after(150, self.read_inbox)

    def add_event(self, event):
        self.number += 1
        row = str(self.number)
        self.events[row] = event
        level = event["level"]
        self.count[level] += 1
        self.open_alerts[level] += 1
        if level != "INFO":
            self.put_row(self.alert_table, row, event)
        if self.matches(event):
            self.put_row(self.all_table, row, event)
        if len(self.events) > MAX_ROWS:         # the log file keeps everything; the window keeps the newest
            oldest = next(iter(self.events))
            del self.events[oldest]
            for table in (self.alert_table, self.all_table):
                if table.exists(oldest):
                    table.delete(oldest)

    @staticmethod
    def put_row(table, row, event):
        table.insert("", 0, iid=row, tags=(event["level"],), values=(
            event["timestamp"], event["level"], event["message"], event.get("process") or "",
            event.get("parent") or ""))

    def matches(self, event):
        words = self.find.get().strip().lower()
        return not words or words in " ".join(str(value) for value in event.values()).lower()

    def fill_activity(self):
        self.all_table.delete(*self.all_table.get_children())
        for row, event in self.events.items():
            if self.matches(event):
                self.put_row(self.all_table, row, event)

    def show_status(self):
        for level, label in self.numbers.items():
            label["text"] = str(self.count[level])
        self.tabs.tab(self.pages["Alerts"], text=f"Alerts ({self.count['WARNING'] + self.count['CRITICAL']})")
        if self.monitor.paused.is_set():
            words, colour, hint = "PAUSED", COLOURS["INFO"], "Nothing is being checked. Press Continue."
        elif self.open_alerts["CRITICAL"]:
            words, colour, hint = "THREAT DETECTED", COLOURS["CRITICAL"], "Look at the red lines under Alerts first."
        elif self.open_alerts["WARNING"]:
            words, colour, hint = "CHECK WARNINGS", COLOURS["WARNING"], "Something unusual, but it can be harmless."
        else:
            words, colour, hint = "NO THREATS SEEN", GOOD, "Watching programs, network, start-up settings and files."
        if not is_admin():
            hint += "  Start as administrator to also check failed logins."
        self.status_label.configure(text=words, foreground=colour)
        self.hint["text"] = hint

    def mark_seen(self):
        self.open_alerts.clear()
        self.show_status()

    def toggle_pause(self):
        self.monitor.pause(not self.monitor.paused.is_set())
        self.pause_btn["text"] = "Continue" if self.monitor.paused.is_set() else "Pause"
        self.show_status()

    # ------------------------------------------------------------ details
    def show_details(self, facts, program=None):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        for name, value in facts:
            if value not in (None, ""):
                self.details.insert("end", f"{name}\t" if name else "", "name", f"{value}\n", "value")
        self.details.configure(state="disabled")
        self.chosen_program = program
        self.allow_btn.state(["!disabled" if program else "disabled"])

    def event_chosen(self, table):
        event = self.events.get(table.selection()[0]) if table.selection() else None
        if event:
            ram = f", {event['ram_mb']} MB RAM" if event.get("ram_mb") is not None else ""
            pid = f" (PID {event['pid']}{ram})" if event.get("pid") else ""
            self.show_details([
                ("What", event["message"]), ("Program", (event.get("process") or "") + pid),
                ("Started by", event.get("parent")), ("User", event.get("user")), ("Path", event.get("path")),
                ("Command", event.get("command")), ("MITRE", event.get("technique"))],
                event.get("process") if event["level"] != "INFO" else None)

    def allow_selected(self):
        name = self.chosen_program
        if name and messagebox.askyesno(
                "Trust this program", f"Stop raising alerts for {name}?\n\nIt is still written to the log. To undo "
                "this, remove the name from allowlist.txt in the log folder.", parent=self):
            self.monitor.allow(name)
            self.allow_btn.state(["disabled"])

    # ------------------------------------------------------------ running programs
    def tab_changed(self):
        if self.tabs.select() == str(self.pages["Running programs"]) and not self.program_table.get_children():
            self.load_programs()

    def load_programs(self):
        if self.reading:
            return
        self.reading = True
        self.refresh_btn.state(["disabled"])
        self.program_note["text"] = "Reading…"

        def work():
            rows = []
            for proc in psutil.process_iter(["name", "pid", "memory_info", "num_threads", "username", "exe"]):
                facts = proc.info
                if facts["pid"]:
                    memory = facts["memory_info"]
                    rows.append((facts["name"] or "?", facts["pid"], round(memory.rss / 1048576, 1) if memory else "",
                                 facts["num_threads"] or "", facts["username"] or "", facts["exe"] or ""))
            rows.sort(key=lambda row: -(row[2] or 0))
            self.inbox.put(("programs", rows))
        threading.Thread(target=work, daemon=True).start()

    def show_programs(self, rows):
        self.program_table.delete(*self.program_table.get_children())
        for row in rows:
            self.program_table.insert("", "end", values=row)
        self.program_table.sorted_by = None
        self.program_note["text"] = f"{len(rows)} programs, most RAM first. Read at {time.strftime('%H:%M:%S')}."
        self.reading = False
        self.refresh_btn.state(["!disabled"])

    def program_chosen(self):
        chosen = self.program_table.selection()
        if not chosen:
            return
        facts = self.monitor.memory.dump_process_memory_info(int(self.program_table.set(chosen[0], "PID")))
        if not facts:
            self.show_details([("", "This program has already closed. Press Refresh.")])
            return
        started = time.strftime("%d %b %Y, %H:%M:%S", time.localtime(facts["create_time"])) if facts[
            "create_time"] else ""
        self.show_details([
            ("Program", f"{facts['name']} (PID {facts['pid']})"), ("Started", started), ("User", facts["username"]),
            ("RAM", f"{facts['ram_mb']} MB in use, {facts['virtual_mb']} MB reserved" if facts["ram_mb"] else ""),
            ("Threads", facts["num_threads"]), ("Path", facts["exe"])])

    # ------------------------------------------------------------ report
    def create_report(self):
        self.report_btn.state(["disabled"])

        def work():
            try:
                self.inbox.put(("report", (self.reporter.generate_pdf(), None)))
            except Exception as problem:
                self.inbox.put(("report", (None, problem)))
        threading.Thread(target=work, daemon=True).start()

    def report_done(self, path, problem):
        self.report_btn.state(["!disabled"])
        if problem:
            messagebox.showerror("Report", f"The report could not be made:\n{problem}", parent=self)
        elif messagebox.askyesno("Report", f"Report saved:\n{path}\n\nOpen it now?", parent=self):
            os.startfile(path)

    def close(self):
        self.monitor.stopping.set()
        self.destroy()


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)      # sharp text on scaled screens
    except (AttributeError, OSError):
        pass
    ForensicDashboard().mainloop()


if __name__ == "__main__":
    main()
