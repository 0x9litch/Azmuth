"""
Logs: live journal viewer with filters.

The collector fetches new journal lines every 15 s (incrementally, using
the journal cursor) into a per-server buffer; this tab only filters and
draws that buffer. New lines are appended without redrawing everything,
so the scroll position is kept while reading.

Responsiveness (a full redraw of 1500 wrapped lines takes ~0.5 s):
- opening the tab redraws only if the server or a filter changed since the
  last drawing; otherwise just the new lines are appended;
- a redraw runs as a cancellable worker in batches, yielding to the UI
  between batches, so keys and the screen keep working while it draws;
- typing in the search box waits SEARCH_DELAY after the last key;
- lines are built as rich Text directly (no markup to parse).

Problem analysis lives in the Incidents tab (7).
"""

import asyncio
import time

from rich.text import Text
from textual.binding import Binding
from textual.markup import escape as esc
from textual.widgets import Input, RichLog, Static

from ..styles.theme import P
from ..widgets import SearchBar
from .base import BaseTab

MAX_DRAWN = 1500
# "at least" levels: WARNING shows warning + error + critical
LEVELS = ("ALL", "WARNING", "ERROR", "CRITICAL")
_RANK = {"INFO": 0, "WARNING": 1, "ERROR": 2, "CRITICAL": 3}
RANGES = ((0, "all"), (5, "5 min"), (15, "15 min"), (60, "1 h"))
# RichLog.write measures and wraps each line (~0.5 ms, more for long lines),
# so a redraw is sliced by TIME, not by line count, and draws only the newest
# REDRAW_LINES; new lines keep being appended up to MAX_DRAWN.
SLICE_SECONDS = 0.012
REDRAW_LINES = 600
SEARCH_DELAY = 0.25   # seconds after the last key before searching


class LogsTab(BaseTab):
    TAB_ID = "logs"
    TITLE = "6 Logs"

    BINDINGS = [
        Binding("r", "refresh_logs", "fetch now"),
        Binding("l", "cycle_level", "level ≥"),
        Binding("t", "cycle_range", "time range"),
        Binding("u", "cycle_unit", "unit"),
        Binding("v", "cycle_source", "source"),
        Binding("slash", "search", "search text", key_display="/"),
        Binding("z", "clear_filters", "reset filters"),
        Binding("escape", "clear_filter", show=False),
    ]

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.level = "ALL"
        self.range_idx = 0
        self.unit = "ALL"
        self.source = "ALL"
        self._last_drawn = None   # last entry written to the RichLog
        self._shown = 0
        self._matching = 0        # lines matching the filters (may exceed what is drawn)
        self._drawn_key = None    # (server, filters…) of what is on screen
        self._drawing = False
        self._search_timer = None

    def compose(self):
        yield Static("No server connected", id="log-status", classes="subline")
        yield SearchBar(placeholder="Search log messages…  (enter = keep, esc = clear)", id="log-search")
        yield RichLog(id="log-log", wrap=True, markup=False, max_lines=MAX_DRAWN)

    def on_mount(self):
        self.query_one("#log-log").border_title = "JOURNAL"

    @property
    def search(self):
        return self.query_one("#log-search", SearchBar)

    @property
    def log_widget(self):
        return self.query_one("#log-log", RichLog)

    def focus_primary(self):
        self.log_widget.focus()

    @property
    def entries(self):
        return self.backend.collector.server(self.current).logs if self.current else ()

    # ------------------------------------------------------------------
    # hooks
    # ------------------------------------------------------------------
    def restyle(self):
        # colours are baked into the lines; a hidden tab redraws when opened
        if self.app.active_tab() is self:
            self.request_redraw(force=True)
        else:
            self._drawn_key = None

    def on_server_changed(self):
        self.unit = self.source = "ALL"
        # Never show the previous server's lines; the actual drawing waits
        # until the tab is visible (reload).
        self.log_widget.clear()
        self._drawn_key = None
        self._last_drawn = None
        self._shown = 0

    async def reload(self):
        # Opening the tab: redraw only if something changed.
        if self._drawn_key == self._view_key():
            self._append_new()
        else:
            self.request_redraw()

    def on_collected(self, name, kind):
        if kind == "logs" and name == self.current and not self._drawing and self._drawn_key == self._view_key():
            self._append_new()

    # ------------------------------------------------------------------
    # filtering / drawing
    # ------------------------------------------------------------------
    def _view_key(self):
        return (self.current, self.level, self.range_idx, self.unit, self.source, self.search.query_text)

    def _passes(self, e, q, since):
        if self.level != "ALL" and _RANK.get(e["level"], 0) < _RANK[self.level]:
            return False
        if since and (e.get("epoch") or 0) < since:
            return False
        if self.unit != "ALL" and e.get("unit") != self.unit:
            return False
        if self.source != "ALL" and e["source"] != self.source:
            return False
        if q and q not in e["message"].casefold() and q not in e["source"].casefold():
            return False
        return True

    def _filter_args(self):
        minutes = RANGES[self.range_idx][0]
        return self.search.query_text, (time.time() - minutes * 60) if minutes else 0

    @staticmethod
    def _line(e):
        color = P.severity(e["level"]) if e["level"] != "INFO" else P.accent
        return Text.assemble(
            (f"{e['ts']} ", "dim"),
            (f"{e['level']:<8} ", color),
            f"{e['source'][:16]:<16} ",
            e["message"],
        )

    def request_redraw(self, force=False):
        """Redraw everything (cancels a redraw already in progress)."""
        if force:
            self._drawn_key = None
        self.app.spawn(self._redraw(), group="logs-draw", exclusive=True)

    def render_logs(self):
        """Kept for callers/tests: schedule a full redraw."""
        self.request_redraw(force=True)

    async def _redraw(self):
        log_w = self.log_widget
        key = self._view_key()
        entries = list(self.entries)          # snapshot: the buffer keeps growing
        q, since = self._filter_args()
        matching = [e for e in entries if self._passes(e, q, since)]
        self._matching = len(matching)
        shown = matching[-REDRAW_LINES:]

        self._drawing = True
        try:
            log_w.clear()
            self._shown = 0
            self._drawn_key = None
            slice_start = time.perf_counter()
            for e in shown:
                log_w.write(self._line(e))
                self._shown += 1
                if time.perf_counter() - slice_start >= SLICE_SECONDS:
                    await asyncio.sleep(0)    # let the UI draw and read keys
                    slice_start = time.perf_counter()
            self._last_drawn = entries[-1] if entries else None
            self._drawn_key = key
        finally:
            self._drawing = False
        self._append_new()                    # lines that arrived while drawing
        self._status()

    def _append_new(self):
        entries = self.entries
        if not entries:
            self._status()
            return
        # Find where we stopped; if it fell out of the buffer, redraw.
        start = None
        if self._last_drawn is not None:
            for i in range(len(entries) - 1, -1, -1):
                if entries[i] is self._last_drawn:
                    start = i + 1
                    break
        if start is None:
            self.request_redraw(force=True)
            return
        q, since = self._filter_args()
        for i in range(start, len(entries)):
            if self._passes(entries[i], q, since):
                self.log_widget.write(self._line(entries[i]))
                self._shown += 1
                self._matching += 1
        self._last_drawn = entries[-1]
        self._status()

    def _status(self):
        if not self.current:
            self.query_one("#log-status", Static).update("No server selected")
            return
        data = self.backend.collector.server(self.current)
        q = self.search.value.strip()
        extra = ""
        if data.journal_access == "limited":
            extra = f"   [{P.warning}]partial journal (user not in systemd-journal/adm)[/]"
        if data.errors.get("logs"):
            extra += f"   [{P.error}]{esc(data.errors['logs'][:80])}[/]"
        self.query_one("#log-status", Static).update(
            f"[b]{esc(self.current)}[/b]   level≥{self.level}   range={RANGES[self.range_idx][1]}   "
            f"unit={esc(self.unit)}   source={esc(self.source)}"
            + (f"   search='{esc(q)}'" if q else "")
            + f"   shown={min(self._shown, MAX_DRAWN)}/{len(self.entries)}"
            + (f" [{P.warning}](newest {REDRAW_LINES} of {self._matching} — narrow with filters or /)[/]"
               if self._matching > self._shown else "")
            + extra
        )

    # ------------------------------------------------------------------
    # actions
    # ------------------------------------------------------------------
    def on_input_changed(self, ev: Input.Changed):
        if ev.input.id == "log-search":
            # wait until typing pauses: one redraw instead of one per letter
            if self._search_timer is not None:
                self._search_timer.stop()
            self._search_timer = self.set_timer(SEARCH_DELAY, self.request_redraw)

    def on_search_bar_closed(self, ev):
        self.focus_primary()

    def action_search(self):
        if self.entries:
            self.search.open()

    def action_clear_filter(self):
        if self.search.value:
            self.search.clear_filter()

    def action_clear_filters(self):
        self.level, self.range_idx, self.unit, self.source = "ALL", 0, "ALL", "ALL"
        if self.search.value:
            self.search.clear_filter()  # triggers a (delayed) redraw
        else:
            self.request_redraw()

    def action_refresh_logs(self):
        if self.require_connection():
            self.app.spawn(self._fetch(self.current), group="reload-logs", exclusive=True)

    async def _fetch(self, name):
        try:
            await self.backend.collector.refresh_now(name, "logs")
        except Exception as exc:
            self.notify(f"Logs: {exc}", severity="error")

    def action_cycle_level(self):
        self.level = LEVELS[(LEVELS.index(self.level) + 1) % len(LEVELS)]
        self.request_redraw()

    def action_cycle_range(self):
        self.range_idx = (self.range_idx + 1) % len(RANGES)
        self.request_redraw()

    def _cycle(self, attr, field):
        values = sorted({e.get(field) for e in self.entries if e.get(field)})
        if not values:
            return
        order = ["ALL"] + values
        current = getattr(self, attr)
        idx = order.index(current) if current in order else 0
        setattr(self, attr, order[(idx + 1) % len(order)])
        self.request_redraw()

    def action_cycle_unit(self):
        self._cycle("unit", "unit")

    def action_cycle_source(self):
        self._cycle("source", "source")
