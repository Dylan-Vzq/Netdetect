from collections import Counter
import tkinter as tk
from tkinter import ttk

import customtkinter as ctk

from .models import EventFilter, SEVERITIES, SEVERITY_RANK, filter_events

BG = "#101821"
PANEL = "#192530"
TEXT = "#e7eef5"
MUTED = "#a2b4c5"
ACCENT = "#36bba5"
COLORS = {"Info": "#a2b4c5", "Low": "#67c5c1", "Medium": "#f4c36a",
          "High": "#f79a71", "Critical": "#ff7e91"}


def label(parent, text, size=14, color=TEXT, bold=False, **kwargs):
    return ctk.CTkLabel(parent, text=text, text_color=color,
                        font=("Arial", size, "bold" if bold else "normal"), **kwargs)


class EventTable(ctk.CTkFrame):
    PAGE_SIZE = 100

    def __init__(self, master, columns, on_select=None):
        super().__init__(master, fg_color=PANEL)
        self.columns = columns  # (attribute name, heading, initial pixel width)
        self.records = []
        self.page = 0
        self.sort_column = "timestamp"
        self.descending = True
        self.on_select = on_select
        self.visible = {}
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(self, columns=[c[0] for c in columns],
                                 show="headings", selectmode="browse",
                                 style="NetDetect.Treeview")
        for name, heading, width in columns:
            self.tree.heading(name, text=heading, command=lambda key=name: self.sort(key))
            self.tree.column(name, width=width, minwidth=70, stretch=False)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=(8, 0))
        vertical = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        horizontal = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        vertical.grid(row=0, column=1, sticky="ns", pady=(8, 0), padx=(0, 8))
        horizontal.grid(row=1, column=0, sticky="ew", padx=8)
        self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.tree.bind("<<TreeviewSelect>>", self._selected)
        for severity, color in COLORS.items():
            self.tree.tag_configure(severity, foreground=color)
        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.grid(row=2, column=0, columnspan=2, sticky="ew", padx=12, pady=10)
        footer.grid_columnconfigure(0, weight=1)
        self.status = label(footer, "", 12, MUTED)
        self.status.grid(row=0, column=0, sticky="w")
        self.previous = ctk.CTkButton(footer, text="Previous", width=85,
                                      command=lambda: self.move(-1))
        self.previous.grid(row=0, column=1, padx=4)
        self.next = ctk.CTkButton(footer, text="Next", width=85,
                                  command=lambda: self.move(1))
        self.next.grid(row=0, column=2, padx=4)

    def set_records(self, records):
        self.records = list(records)
        self.page = 0
        self._sort_records()
        self.render()

    def _sort_records(self):
        def key(record):
            value = getattr(record, self.sort_column)
            if self.sort_column == "severity":
                return SEVERITY_RANK.get(value, -1)
            return value.casefold() if isinstance(value, str) else value
        self.records.sort(key=key, reverse=self.descending)

    def sort(self, column):
        self.descending = not self.descending if column == self.sort_column else False
        self.sort_column = column
        self.page = 0
        self._sort_records()
        self.render()

    def move(self, amount):
        last = max(0, (len(self.records) - 1) // self.PAGE_SIZE)
        self.page = max(0, min(last, self.page + amount))
        self.render()

    def render(self):
        self.tree.delete(*self.tree.get_children())
        self.visible.clear()
        start = self.page * self.PAGE_SIZE
        for index, record in enumerate(self.records[start:start + self.PAGE_SIZE]):
            values = []
            for name, _, _ in self.columns:
                value = getattr(record, name)
                if name == "timestamp":
                    value = value.strftime("%Y-%m-%d %H:%M:%S")
                values.append(value)
            iid = str(index)
            self.visible[iid] = record
            self.tree.insert("", "end", iid=iid, values=values, tags=(record.severity,))
        total = len(self.records)
        page_count = max(1, (total + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
        self.status.configure(text=(f"{start + 1 if total else 0}-{min(start + self.PAGE_SIZE, total)} "
                                    f"of {total:,}  |  Page {self.page + 1}/{page_count}"
                                    if total else "No matching records. Try clearing the filters."))
        self.previous.configure(state="normal" if self.page > 0 else "disabled")
        self.next.configure(state="normal" if self.page + 1 < page_count else "disabled")
        for name, heading, _ in self.columns:
            arrow = (" ▼" if self.descending else " ▲") if name == self.sort_column else ""
            self.tree.heading(name, text=heading + arrow)
        if self.on_select:
            self.on_select(None)

    def _selected(self, _event):
        selected = self.tree.selection()
        if selected and self.on_select:
            self.on_select(self.visible.get(selected[0]))


EVENT_COLUMNS = (
    ("timestamp", "Time", 170), ("source_ip", "Source IP", 130),
    ("destination_ip", "Destination IP", 140), ("port", "Port", 75),
    ("protocol", "Protocol", 85), ("event_type", "Event type", 130),
    ("status", "Status", 85), ("severity", "Severity", 90), ("id", "Event ID", 100),
)
DETECTION_COLUMNS = (
    ("timestamp", "Time", 170), ("rule", "Rule", 245),
    ("source_ip", "Source IP", 130), ("severity", "Severity", 90),
    ("event_count", "Events", 75), ("id", "Finding ID", 100),
)


class LogViewer(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.related_ids = None
        self.pending_search = None
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)
        controls = ctk.CTkFrame(self, fg_color=PANEL)
        controls.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        for column in range(4):
            controls.grid_columnconfigure(column, weight=1, uniform="filters")
        self.search = self._entry(controls, "Search all event fields", 0, 0)
        self.source = self._entry(controls, "Source IP (partial match)", 0, 1)
        self.event_type = self._menu(controls, "Event type", ["All"], 0, 2)
        self.severity = self._menu(controls, "Severity", ["All", *SEVERITIES], 0, 3)
        self.start = self._entry(controls, "From date / time", 2, 0)
        self.end = self._entry(controls, "Through date / time", 2, 1)
        ctk.CTkButton(controls, text="Apply filters", command=self.apply_filters).grid(
            row=3, column=2, sticky="ew", padx=10, pady=(0, 14))
        ctk.CTkButton(controls, text="Clear filters", fg_color="#334758",
                      command=self.clear_filters).grid(
            row=3, column=3, sticky="ew", padx=10, pady=(0, 14))
        for entry in (self.search, self.source):
            entry.bind("<KeyRelease>", self._schedule_search)
        for entry in (self.start, self.end):
            entry.bind("<Return>", lambda _event: self.apply_filters())
        label(self, "Dates: YYYY-MM-DD or YYYY-MM-DD HH:MM[:SS]. Blank means no limit. "
              "All active filters combine.", 12, MUTED).grid(row=1, column=0, sticky="w")
        self.message = label(self, "", 12, MUTED, anchor="w")
        self.message.grid(row=2, column=0, sticky="ew", pady=(2, 6))
        self.table = EventTable(self, EVENT_COLUMNS)
        self.table.grid(row=3, column=0, sticky="nsew")

    def _entry(self, parent, title, row, column):
        label(parent, title, 12, MUTED).grid(row=row, column=column, sticky="w", padx=10, pady=(8, 0))
        entry = ctk.CTkEntry(parent, height=34)
        entry.grid(row=row + 1, column=column, sticky="ew", padx=10, pady=(0, 10))
        return entry

    def _menu(self, parent, title, values, row, column):
        label(parent, title, 12, MUTED).grid(row=row, column=column, sticky="w", padx=10, pady=(8, 0))
        menu = ctk.CTkOptionMenu(parent, values=values, height=34,
                                command=lambda _value: self.apply_filters())
        menu.grid(row=row + 1, column=column, sticky="ew", padx=10, pady=(0, 10))
        return menu

    def _schedule_search(self, _event):
        if self.pending_search is not None:
            self.after_cancel(self.pending_search)
        self.pending_search = self.after(250, self.apply_filters)

    def refresh(self):
        values = ["All", *sorted({event.event_type for event in self.app.events})]
        self.event_type.configure(values=values)
        if self.event_type.get() not in values:
            self.event_type.set("All")
        self.apply_filters()

    def apply_filters(self):
        if self.pending_search is not None:
            self.after_cancel(self.pending_search)
            self.pending_search = None
        criteria = EventFilter(self.search.get(), self.source.get(), self.event_type.get(),
                               self.severity.get(), self.start.get(), self.end.get())
        events = self.app.events
        if self.related_ids is not None:
            events = [event for event in events if event.id in self.related_ids]
        try:
            filtered = filter_events(events, criteria)
        except ValueError as error:
            self.message.configure(text=f"{error} Previous results remain displayed.", text_color=COLORS["High"])
            return
        self.table.set_records(filtered)
        scope = "Linked events only. Clear filters to show all events. " if self.related_ids is not None else ""
        self.message.configure(text=f"{scope}{len(filtered):,} of {len(self.app.events):,} events match.", text_color=MUTED)

    def clear_filters(self):
        self.related_ids = None
        for entry in (self.search, self.source, self.start, self.end):
            entry.delete(0, "end")
        self.event_type.set("All")
        self.severity.set("All")
        self.apply_filters()

    def show_related(self, event_ids):
        self.clear_filters()
        self.related_ids = set(event_ids)
        self.apply_filters()


class DetectionResults(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.selected = None
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        label(controls, "Finding severity", 13, MUTED).pack(side="left", padx=(0, 12))
        self.severity = ctk.CTkOptionMenu(controls, values=["All", *SEVERITIES],
                                         command=lambda _value: self.refresh())
        self.severity.pack(side="left")
        label(controls, "Select a finding for its explanation and linked events.", 12, MUTED).pack(side="left", padx=16)
        self.table = EventTable(self, DETECTION_COLUMNS, self.select)
        self.table.grid(row=1, column=0, sticky="nsew")
        detail = ctk.CTkFrame(self, fg_color=PANEL)
        detail.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        detail.grid_columnconfigure(0, weight=1)
        self.detail_title = label(detail, "Select a finding", 16, bold=True)
        self.detail_title.grid(row=0, column=0, sticky="w", padx=16, pady=(12, 2))
        self.description = ctk.CTkTextbox(detail, height=96, fg_color="transparent", wrap="word", font=("Arial", 13))
        self.description.grid(row=1, column=0, sticky="ew", padx=12)
        self.description.configure(state="disabled")
        self.link_button = ctk.CTkButton(detail, text="View linked events", command=self.open_related, state="disabled")
        self.link_button.grid(row=2, column=0, sticky="w", padx=16, pady=(4, 14))

    def refresh(self):
        value = self.severity.get()
        self.table.set_records([d for d in self.app.detections if value == "All" or d.severity == value])

    def select(self, detection):
        self.selected = detection
        self.detail_title.configure(text=(f"{detection.id} · {detection.rule} · {detection.severity}"
                                          if detection else "Select a finding"))
        self.description.configure(state="normal")
        self.description.delete("1.0", "end")
        self.description.insert("1.0", detection.description if detection else
                                "Findings shown here are prepared examples. No analysis engine is connected.")
        self.description.configure(state="disabled")
        self.link_button.configure(state="normal" if detection and detection.event_ids else "disabled")

    def open_related(self):
        if self.selected and self.selected.event_ids:
            self.app.pages["Log viewer"].show_related(self.selected.event_ids)
            self.app.show_page("Log viewer")


class Dashboard(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.grid(row=0, column=0, sticky="ew")
        self.metrics = []
        for index, title in enumerate(("EVENTS", "SOURCE IPs", "FINDINGS", "HIGH / CRITICAL")):
            cards.grid_columnconfigure(index, weight=1, uniform="cards")
            card = ctk.CTkFrame(cards, fg_color=PANEL)
            card.grid(row=0, column=index, sticky="ew", padx=(0, 12 if index < 3 else 0))
            label(card, title, 12, MUTED).pack(anchor="w", padx=16, pady=(16, 0))
            metric = label(card, "0", 32, ACCENT, bold=True)
            metric.pack(anchor="w", padx=16, pady=(2, 16))
            self.metrics.append(metric)
        middle = ctk.CTkFrame(self, fg_color=PANEL)
        middle.grid(row=1, column=0, sticky="ew", pady=14)
        middle.grid_columnconfigure(0, weight=1)
        self.range = label(middle, "", 12, MUTED, anchor="w")
        self.range.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 8))
        self.breakdown = label(middle, "", 13, anchor="w")
        self.breakdown.grid(row=1, column=0, sticky="w", padx=16, pady=(0, 12))
        ctk.CTkButton(middle, text="Explore events", width=125,
                      command=lambda: app.show_page("Log viewer")).grid(row=0, column=1, rowspan=2, padx=16)
        recent = ctk.CTkFrame(self, fg_color="transparent")
        recent.grid(row=2, column=0, sticky="nsew")
        recent.grid_rowconfigure(1, weight=1)
        recent.grid_columnconfigure(0, weight=1)
        label(recent, "Recent findings", 19, bold=True).grid(row=0, column=0, sticky="w", pady=(0, 10))
        self.table = EventTable(recent, DETECTION_COLUMNS)
        self.table.grid(row=1, column=0, sticky="nsew")

    def refresh(self):
        events, detections = self.app.events, self.app.detections
        values = (len(events), len({e.source_ip for e in events}), len(detections),
                  sum(d.severity in ("High", "Critical") for d in detections))
        for widget, value in zip(self.metrics, values):
            widget.configure(text=f"{value:,}")
        if events:
            first = min(e.timestamp for e in events).strftime("%Y-%m-%d %H:%M")
            last = max(e.timestamp for e in events).strftime("%Y-%m-%d %H:%M")
            self.range.configure(text=f"Sample event range: {first} to {last} (local time)")
        else:
            self.range.configure(text="No event data available.")
        counts = Counter(d.severity for d in detections)
        self.breakdown.configure(text="Findings:   " + "   ·   ".join(f"{s} {counts[s]}" for s in SEVERITIES))
        self.table.set_records(sorted(detections, key=lambda d: d.timestamp, reverse=True)[:10])


class NetDetectApp(ctk.CTk):
    def __init__(self, events=(), detections=()):
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__()
        self.title("NetDetect — GUI")
        self.geometry("1280x840")
        self.minsize(1080, 740)
        self.configure(fg_color=BG)
        self.events = tuple(events)
        self.detections = tuple(detections)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._style_tables()

        sidebar = ctk.CTkFrame(self, width=188, corner_radius=0, fg_color=PANEL)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_columnconfigure(0, weight=1)
        sidebar.grid_rowconfigure(6, weight=1)
        label(sidebar, "NetDetect", 25, bold=True).grid(row=0, column=0, sticky="w", padx=20, pady=(28, 2))
        label(sidebar, "LOG ANALYSIS", 11, ACCENT).grid(row=1, column=0, sticky="w", padx=22, pady=(0, 30))
        self.nav = {}
        for index, name in enumerate(("Dashboard", "Log viewer", "Detection results"), start=2):
            button = ctk.CTkButton(sidebar, text=name, anchor="w", height=42,
                                   command=lambda page=name: self.show_page(page))
            button.grid(row=index, column=0, sticky="ew", padx=12, pady=5)
            self.nav[name] = button
        label(sidebar, "Sample data only\nNo backend connected", 12, MUTED,
              justify="left").grid(row=7, column=0, sticky="w", padx=20, pady=24)

        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=0, column=1, sticky="nsew", padx=24, pady=22)
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(3, weight=1)
        self.heading = label(content, "Dashboard", 28, bold=True)
        self.heading.grid(row=0, column=0, sticky="w")
        label(content, "Inspect events and review suspicious activity findings.", 13, MUTED).grid(
            row=1, column=0, sticky="w", pady=(0, 14))
        notice = ctk.CTkFrame(content, fg_color="#173b3b", corner_radius=6)
        notice.grid(row=2, column=0, sticky="ew", pady=(0, 16))
        label(notice, "Test Values  ·  All data is made up",
              12, "#9fe1d5").pack(anchor="w", padx=12, pady=9)
        container = ctk.CTkFrame(content, fg_color="transparent")
        container.grid(row=3, column=0, sticky="nsew")
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)
        self.pages = {
            "Dashboard": Dashboard(container, self),
            "Log viewer": LogViewer(container, self),
            "Detection results": DetectionResults(container, self),
        }
        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")
            page.refresh()
        self.show_page("Dashboard")

    def _style_tables(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("NetDetect.Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, rowheight=30, borderwidth=0, font=("Arial", 11))
        style.configure("NetDetect.Treeview.Heading", background="#243645", foreground=TEXT,
                        relief="flat", font=("Arial", 10, "bold"), padding=(8, 10))
        style.map("NetDetect.Treeview", background=[("selected", "#246c68")],
                  foreground=[("selected", "#ffffff")])
        style.map("NetDetect.Treeview.Heading", background=[("active", "#345064")])

    def show_page(self, name):
        self.heading.configure(text=name)
        self.pages[name].tkraise()
        for page_name, button in self.nav.items():
            button.configure(fg_color="#246c68" if page_name == name else "transparent",
                             hover_color="#31505b")
