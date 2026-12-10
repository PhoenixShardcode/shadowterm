"""Reusable TUI panels for the ShadowTerm dashboard."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Input, ListItem, ListView, RichLog, Static

from shadowterm.database.db import ShadowTermDB
from shadowterm.modules.darkwatch import DarkWatchManager
from shadowterm.modules.forensics import ForensicsManager
from shadowterm.modules.logwatch import LogEntry, LogWatchManager
from shadowterm.modules.threatwatch import ThreatWatchManager


class StatusHeader(Static):
    """Top status bar showing system state, target hardware, and operating mode."""

    def __init__(self, device: str = "RPi 4", mode: str = "DEFENSE") -> None:
        super().__init__()
        self.device = device
        self.mode = mode

    def on_mount(self) -> None:
        self.update(
            f"[bold #00ff88]SHADOWTERM[/]  |  "
            f"SYSTEM: [bold #00ff88]ONLINE[/]  |  "
            f"DEVICE: {self.device}  |  "
            f"MODE: [bold #ffcc00]{self.mode}[/]"
        )


class ModulePanel(Static):
    """Base panel widget for displaying module summaries cleanly on small screens."""

    def __init__(self, title: str, content: str, panel_id: str) -> None:
        super().__init__(id=panel_id)
        self.border_title = title
        self._content = content

    def on_mount(self) -> None:
        self.update(self._content)

    def set_content(self, content: str) -> None:
        """Update panel text safely."""
        self._content = content
        self.update(content)


class TerminalPanel(Vertical):
    """Interactive Linux PTY shell viewport with bounded scrollback and command input."""

    def __init__(self, panel_id: str = "panel-terminal") -> None:
        super().__init__(id=panel_id)
        self.border_title = "INTERACTIVE SHELL [7]"

    def compose(self) -> ComposeResult:
        yield Static("Shell: initializing...", id="pty-status")
        yield RichLog(
            id="pty-log",
            highlight=False,
            markup=False,
            wrap=True,
            max_lines=1000,
        )
        yield Input(
            placeholder="Command> (Enter: run | Ctrl+C: interrupt | Esc: module keys)",
            id="pty-input",
        )

    def set_status(self, shell_name: str, pid: int | None, cwd: str) -> None:
        """Update the shell header bar with process and directory state."""
        status = self.query_one("#pty-status", Static)
        pid_str = str(pid) if pid is not None else "stopped"
        status.update(
            f"[bold #00ff88]{shell_name}[/] (PID {pid_str})  |  "
            f"CWD: [bold]{cwd}[/]  |  [dim][Esc] Nav  [Ctrl+C] SIGINT[/]"
        )

    def write_line(self, line: str) -> None:
        """Append a sanitized line to the terminal viewport."""
        self.query_one("#pty-log", RichLog).write(line)

    def focus_input(self) -> None:
        """Move keyboard focus to the shell command input."""
        self.query_one("#pty-input", Input).focus()


class CaseListItem(ListItem):
    """ListView item carrying a forensic case record."""

    def __init__(self, case_row: dict[str, Any]) -> None:
        label = f"#{case_row['id']} {case_row['name']} ({case_row['evidence_count']})"
        super().__init__(Static(label, markup=False))
        self.case_row = case_row


class ForensicsPanel(Vertical):
    """Interactive Forensics case browser, read-only hasher, verifier, and exporter."""

    BINDINGS = [
        Binding("h", "prompt_hash", "Hash File", show=True),
        Binding("n", "prompt_new_case", "New Case", show=True),
        Binding("v", "verify_case", "Verify", show=True),
        Binding("e", "export_case", "Export", show=True),
        Binding("r", "refresh_cases", "Refresh", show=True),
    ]

    def __init__(
        self,
        forensics: ForensicsManager,
        panel_id: str = "panel-forensics",
    ) -> None:
        super().__init__(id=panel_id)
        self.border_title = "FORENSICS [3]"
        self.forensics = forensics
        self._cases: list[dict[str, Any]] = []
        self._evidence: list[dict[str, Any]] = []
        self._active_case: dict[str, Any] | None = None
        self._status_cache: dict[int, dict[int, str]] = {}
        self._input_mode: str | None = None

    def compose(self) -> ComposeResult:
        yield Static("Forensics: loading...", id="forensics-status")
        with Horizontal(id="forensics-body"):
            yield ListView(id="forensics-cases")
            with Vertical(id="forensics-right"):
                yield DataTable(id="forensics-table", cursor_type="row")
                yield Static(
                    "Policy: Read-only hashing; analyse verified copies only.",
                    id="forensics-inspector",
                    markup=False,
                )
        yield Input(id="forensics-input")

    def on_mount(self) -> None:
        table = self.query_one("#forensics-table", DataTable)
        table.add_columns("ID", "FILE", "SIZE", "SHA-256", "STATUS")

    def _worker_manager(self) -> ForensicsManager:
        """Create a thread-local ForensicsManager so SQLite stays thread-safe."""
        return ForensicsManager(
            db=ShadowTermDB(self.forensics.db.path),
            core=self.forensics.core,
        )

    def _set_status(self, message: str | None = None) -> None:
        bar = self.query_one("#forensics-status", Static)
        open_count = sum(1 for c in self._cases if c["status"] == "OPEN")
        active = (
            f"{self._active_case['name']} [{self._active_case['status']}]"
            if self._active_case
            else "none"
        )
        suffix = f"  |  [bold #ffcc00]{message}[/]" if message else ""
        bar.update(
            f"[bold #00ff88]CASES: {len(self._cases)}[/] ({open_count} OPEN)  |  "
            f"Active: [bold]{active}[/]  |  "
            f"[dim][h] Hash [n] Case [v] Verify [e] Export [r] Refresh[/]{suffix}"
        )

    def _set_inspector(self, text: str) -> None:
        self.query_one("#forensics-inspector", Static).update(text)

    def refresh_data(self, select_case_id: int | None = None) -> None:
        """Reload cases from SQLite and refresh the active evidence table."""
        target_id = select_case_id or (
            self._active_case["id"] if self._active_case else None
        )
        self._cases = self.forensics.db.list_cases()
        case_list = self.query_one("#forensics-cases", ListView)
        case_list.clear()

        selected_idx = 0
        for idx, case_row in enumerate(self._cases):
            case_list.append(CaseListItem(case_row))
            if target_id is not None and case_row["id"] == target_id:
                selected_idx = idx

        if self._cases:
            self._load_case(self._cases[selected_idx])
        else:
            self._active_case = None
            self._evidence = []
            self.query_one("#forensics-table", DataTable).clear()
            self._set_status()
            self._set_inspector(
                "No forensic cases yet. Press [n] to create a case, then [h] to hash a file."
            )

    def _load_case(self, case_row: dict[str, Any]) -> None:
        self._active_case = case_row
        self._evidence = self.forensics.db.list_evidence(case_id=case_row["id"])
        statuses = self._status_cache.get(case_row["id"], {})

        table = self.query_one("#forensics-table", DataTable)
        table.clear()
        for item in self._evidence:
            status = statuses.get(item["id"], "UNVERIFIED")
            table.add_row(
                str(item["id"]),
                item["file_name"],
                f"{item['size']} B",
                f"{item['sha256'][:16]}..",
                status,
                key=str(item["id"]),
            )

        self._set_status()
        if self._evidence:
            self._show_evidence_details(self._evidence[0])
        else:
            notes = case_row["notes"] or "(none)"
            self._set_inspector(
                f"Case #{case_row['id']} ({case_row['created_at']}) — Notes: {notes}\n"
                "No evidence recorded yet. Press [h] to hash a file read-only."
            )

    def _show_evidence_details(self, item: dict[str, Any]) -> None:
        self._set_inspector(
            f"Path: {item['file_path']}\n"
            f"SHA-256: {item['sha256']}  |  {item['notes'] or 'no notes'}"
        )

    def focus_default(self) -> None:
        self.query_one("#forensics-cases", ListView).focus()

    def cancel_input(self) -> None:
        inp = self.query_one("#forensics-input", Input)
        if inp.display:
            inp.value = ""
            inp.display = False
            self._input_mode = None

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        if isinstance(event.item, CaseListItem):
            self._load_case(event.item.case_row)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if isinstance(event.item, CaseListItem):
            self._load_case(event.item.case_row)
            self.query_one("#forensics-table", DataTable).focus()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is None or event.row_key.value is None:
            return
        ev_id = int(event.row_key.value)
        match = next((e for e in self._evidence if e["id"] == ev_id), None)
        if match:
            self._show_evidence_details(match)

    def action_refresh_cases(self) -> None:
        self.refresh_data()
        self._set_status("Refreshed")

    def action_prompt_new_case(self) -> None:
        self._input_mode = "new_case"
        inp = self.query_one("#forensics-input", Input)
        inp.value = ""
        inp.placeholder = "New Case> CASE-NAME | optional notes (Enter: save, Esc: cancel)"
        inp.display = True
        inp.focus()

    def action_prompt_hash(self) -> None:
        if self._active_case is None:
            self._set_status("Create a case first [n]")
            return
        if self._active_case["status"] != "OPEN":
            self._set_status("Active case is CLOSED")
            return
        self._input_mode = "hash"
        inp = self.query_one("#forensics-input", Input)
        inp.value = ""
        inp.placeholder = (
            f"Hash into {self._active_case['name']}> /path/to/file | optional notes"
        )
        inp.display = True
        inp.focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "forensics-input":
            return
        event.stop()
        raw = event.value.strip()
        mode = self._input_mode
        self.cancel_input()
        self.focus_default()

        if not raw or not mode:
            return

        parts = [p.strip() for p in raw.split("|", 1)]
        primary = parts[0]
        notes = parts[1] if len(parts) > 1 else ""

        if mode == "new_case":
            try:
                created = self.forensics.db.create_case(primary, notes=notes)
                self.refresh_data(select_case_id=created["id"])
                self._set_status(f"Created case {created['name']}")
            except Exception as exc:
                self._set_status("Case error")
                self._set_inspector(f"Could not create case: {exc}")
        elif mode == "hash" and self._active_case is not None:
            self._run_hash_worker(
                primary,
                self._active_case["name"],
                self._active_case["id"],
                notes,
            )

    @work(thread=True)
    def _run_hash_worker(
        self, target: str, case_name: str, case_id: int, notes: str
    ) -> None:
        self.app.call_from_thread(self._set_status, f"Hashing {Path(target).name}...")
        try:
            manager = self._worker_manager()
            result, ev_row = manager.hash_and_optionally_register(
                target, case_name=case_name, notes=notes
            )
        except Exception as exc:
            self.app.call_from_thread(self._set_status, "Hash failed")
            self.app.call_from_thread(self._set_inspector, f"Hash error: {exc}")
            return

        ev_id = ev_row["id"] if ev_row is not None else "?"

        def _on_done() -> None:
            self.refresh_data(select_case_id=case_id)
            self._set_status(f"Recorded #{ev_id} ({result.backend})")
            self._set_inspector(
                f"Hashed read-only: {result.file_path}\n"
                f"SHA-256: {result.sha256}"
            )

        self.app.call_from_thread(_on_done)

    def action_verify_case(self) -> None:
        if self._active_case is None:
            self._set_status("No case selected")
            return
        self._run_verify_worker(self._active_case["id"], self._active_case["name"])

    @work(thread=True, exclusive=True)
    def _run_verify_worker(self, case_id: int, case_name: str) -> None:
        self.app.call_from_thread(self._set_status, f"Verifying {case_name}...")
        try:
            manager = self._worker_manager()
            _, report = manager.verify_case_evidence(case_id)
        except Exception as exc:
            self.app.call_from_thread(self._set_status, "Verify failed")
            self.app.call_from_thread(self._set_inspector, f"Verification error: {exc}")
            return

        status_map = {item["id"]: f"[{item['status']}]" for item in report}
        matches = sum(1 for item in report if item["status"] == "MATCH")
        total = len(report)

        def _on_done() -> None:
            self._status_cache[case_id] = status_map
            if self._active_case and self._active_case["id"] == case_id:
                self._load_case(self._active_case)
            self._set_status(f"Verified {matches}/{total} MATCH")

        self.app.call_from_thread(_on_done)

    def action_export_case(self) -> None:
        if self._active_case is None:
            self._set_status("No case selected")
            return
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", self._active_case["name"]).strip("_")
        out_path = Path.cwd() / f"{safe_name.lower()}_manifest.json"
        try:
            _, dest = self.forensics.export_manifest(
                self._active_case["id"], out_path=out_path
            )
            self._set_status("Manifest exported")
            self._set_inspector(
                f"Exported manifest (mode 0600): {dest}\n"
                "Original evidence hashed read-only; analyse verified copies only."
            )
        except Exception as exc:
            self._set_status("Export failed")
            self._set_inspector(f"Export error: {exc}")


class ThreatIntelPanel(Vertical):
    """Interactive ThreatWatch + DarkWatch feed browser, filter, and background syncer."""

    BINDINGS = [
        Binding("s", "sync_feeds", "Sync Feeds", show=True),
        Binding("t", "toggle_scope", "Toggle Scope", show=True),
        Binding("f", "prompt_filter", "Filter", show=True),
        Binding("r", "refresh_items", "Refresh", show=True),
    ]

    _SCOPES: tuple[tuple[str, str | None], ...] = (
        ("ALL", None),
        ("THREATWATCH", "threatwatch:"),
        ("DARKWATCH", "darkwatch:"),
    )

    def __init__(
        self,
        db: ShadowTermDB,
        on_sync_complete=None,
        panel_id: str = "panel-threatintel",
    ) -> None:
        super().__init__(id=panel_id)
        self.border_title = "THREATWATCH / DARKWATCH [2]"
        self.db = db
        self._on_sync_complete = on_sync_complete
        self._scope_idx = 0
        self._filter_query: str | None = None
        self._items: list[dict[str, Any]] = []

    def compose(self) -> ComposeResult:
        yield Static("Threat Intel: loading...", id="threat-status")
        yield DataTable(id="threat-table", cursor_type="row")
        yield Static(
            "Public cyber-threat feeds & published dark-web research (defensive, read-only).",
            id="threat-inspector",
            markup=False,
        )
        yield Input(id="threat-input")

    def on_mount(self) -> None:
        table = self.query_one("#threat-table", DataTable)
        table.add_columns("ID", "SEV", "INDICATOR", "SOURCE", "PUBLISHED", "TITLE")

    def _set_status(self, message: str | None = None) -> None:
        scope_label, _ = self._SCOPES[self._scope_idx]
        flt = f"  |  Filter: '{self._filter_query}'" if self._filter_query else ""
        suffix = f"  |  [bold #ffcc00]{message}[/]" if message else ""
        self.query_one("#threat-status", Static).update(
            f"[bold #00ff88]SCOPE: {scope_label}[/] ({len(self._items)} items){flt}  |  "
            f"[dim][s] Sync [t] Scope [f] Filter [r] Refresh[/]{suffix}"
        )

    def _set_inspector(self, text: str) -> None:
        self.query_one("#threat-inspector", Static).update(text)

    def refresh_data(self) -> None:
        _, prefix = self._SCOPES[self._scope_idx]
        self._items = self.db.list_threat_items(
            source_prefix=prefix,
            query=self._filter_query,
            limit=80,
        )
        table = self.query_one("#threat-table", DataTable)
        table.clear()
        for item in self._items:
            pub = (item["published_at"] or item["fetched_at"] or "-")[:10]
            src = str(item["source"]).split(":", 1)[-1][:16]
            table.add_row(
                str(item["id"]),
                str(item["severity"]),
                item["indicator"] or "-",
                src,
                pub,
                str(item["title"])[:64],
                key=str(item["id"]),
            )
        self._set_status()
        if self._items:
            self._show_item_details(self._items[0])
        else:
            self._set_inspector(
                "No cached intelligence records match this view.\n"
                "Press [s] to sync ThreatWatch + DarkWatch over HTTPS, or [f] to clear filter."
            )

    def _show_item_details(self, item: dict[str, Any]) -> None:
        self._set_inspector(
            f"[{item['severity']}] {item['title']}\n"
            f"Source: {item['source']}  |  Indicator: {item['indicator'] or 'none'}  |  "
            f"Published: {item['published_at'] or 'n/a'}"
        )

    def focus_default(self) -> None:
        self.query_one("#threat-table", DataTable).focus()

    def cancel_input(self) -> None:
        inp = self.query_one("#threat-input", Input)
        if inp.display:
            inp.value = ""
            inp.display = False

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is None or event.row_key.value is None:
            return
        item_id = int(event.row_key.value)
        match = next((it for it in self._items if it["id"] == item_id), None)
        if match:
            self._show_item_details(match)

    def action_refresh_items(self) -> None:
        self.refresh_data()
        self._set_status("Refreshed")

    def action_toggle_scope(self) -> None:
        self._scope_idx = (self._scope_idx + 1) % len(self._SCOPES)
        self.refresh_data()

    def action_prompt_filter(self) -> None:
        inp = self.query_one("#threat-input", Input)
        inp.value = self._filter_query or ""
        inp.placeholder = "Filter> keyword, CVE, or actor (empty clears filter; Enter: apply, Esc: cancel)"
        inp.display = True
        inp.focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "threat-input":
            return
        event.stop()
        self._filter_query = event.value.strip() or None
        self.cancel_input()
        self.refresh_data()
        self.focus_default()

    def action_sync_feeds(self) -> None:
        self._run_sync_worker()

    @work(thread=True, exclusive=True)
    def _run_sync_worker(self) -> None:
        self.app.call_from_thread(self._set_status, "Syncing ThreatWatch & DarkWatch...")
        worker_db = ShadowTermDB(self.db.path)
        tw_results = ThreatWatchManager(db=worker_db).sync()
        dw_results = DarkWatchManager(db=worker_db).sync()
        all_results = tw_results + dw_results
        ok_count = sum(1 for r in all_results if r.ok)
        new_count = sum(r.inserted for r in all_results)
        errors = [f"{r.feed_name}: {r.error}" for r in all_results if not r.ok]

        def _on_done() -> None:
            self.refresh_data()
            if self._on_sync_complete is not None:
                self._on_sync_complete()
            self._set_status(f"Synced {ok_count}/{len(all_results)} feeds (+{new_count} new)")
            if errors:
                self._set_inspector("Feed warnings:\n" + " | ".join(errors[:2]))

        self.app.call_from_thread(_on_done)


class LogWatchPanel(Vertical):
    """Interactive least-privilege LogWatch viewer with anomaly filter and Forensics export."""

    BINDINGS = [
        Binding("s", "cycle_scope", "Source", show=True),
        Binding("a", "toggle_anomalies", "Anomalies", show=True),
        Binding("f", "prompt_filter", "Filter", show=True),
        Binding("c", "prompt_attach", "Attach Case", show=True),
        Binding("r", "refresh_logs", "Refresh", show=True),
    ]

    _SCOPES: tuple[str, ...] = ("all", "system", "auth", "events")

    def __init__(
        self,
        db: ShadowTermDB,
        forensics: ForensicsManager,
        logwatch: LogWatchManager | None = None,
        panel_id: str = "panel-logwatch",
    ) -> None:
        super().__init__(id=panel_id)
        self.border_title = "LOGWATCH [4]"
        self.db = db
        self.forensics = forensics
        self.logwatch = (
            logwatch
            if logwatch is not None
            else LogWatchManager(db=self.db, forensics=self.forensics)
        )
        self._scope_idx = 0
        self._anomalies_only = False
        self._filter_query: str | None = None
        self._input_mode: str | None = None
        self._entries: list[LogEntry] = []

    def compose(self) -> ComposeResult:
        yield Static("LogWatch: loading...", id="logwatch-status")
        yield DataTable(id="logwatch-table", cursor_type="row")
        yield Static(
            "Least-privilege log inspection. Press [c] to snapshot and attach to a Forensics case.",
            id="logwatch-inspector",
            markup=False,
        )
        yield Input(id="logwatch-input")

    def on_mount(self) -> None:
        table = self.query_one("#logwatch-table", DataTable)
        table.add_columns("TIME", "SEV", "SRC", "SERVICE", "FLAG", "MESSAGE")

    def _set_status(self, message: str | None = None) -> None:
        scope = self._SCOPES[self._scope_idx].upper()
        anomalies = sum(1 for e in self._entries if e.anomaly)
        anom_tag = " [bold #ffcc00]ANOMALIES-ONLY[/]" if self._anomalies_only else ""
        flt = f"  |  Filter: '{self._filter_query}'" if self._filter_query else ""
        suffix = f"  |  [bold #ffcc00]{message}[/]" if message else ""
        self.query_one("#logwatch-status", Static).update(
            f"[bold #00ff88]SOURCE: {scope}[/] ({len(self._entries)} lines, "
            f"{anomalies} flagged){anom_tag}{flt}  |  "
            f"[dim][s] Source [a] Anomalies [f] Filter [c] Attach [r] Refresh[/]{suffix}"
        )

    def _set_inspector(self, text: str) -> None:
        self.query_one("#logwatch-inspector", Static).update(text)

    def refresh_data(self) -> None:
        scope = self._SCOPES[self._scope_idx]
        self._entries = self.logwatch.collect(
            scope=scope,
            query=self._filter_query,
            anomalies_only=self._anomalies_only,
            limit=80,
        )
        self._render_entries()

    def _render_entries(self) -> None:
        table = self.query_one("#logwatch-table", DataTable)
        table.clear()
        for idx, entry in enumerate(self._entries):
            table.add_row(
                entry.timestamp[:20],
                entry.severity,
                entry.source[:12],
                entry.service[:14],
                entry.anomaly or "-",
                entry.message[:68],
                key=str(idx),
            )
        self._set_status()
        if self._entries:
            self._show_entry_details(self._entries[0])
        else:
            self._set_inspector(
                "No readable log entries matched the active filter.\n"
                "Press [s] to switch source (ALL/SYSTEM/AUTH/EVENTS), [a] to toggle anomalies, or [f] to clear filter."
            )

    def _show_entry_details(self, entry: LogEntry) -> None:
        flag = f"  |  Flag: {entry.anomaly}" if entry.anomaly else ""
        self._set_inspector(
            f"[{entry.severity}] {entry.service} ({entry.source}) @ {entry.timestamp}{flag}\n"
            f"{entry.message}"
        )

    def focus_default(self) -> None:
        self.query_one("#logwatch-table", DataTable).focus()

    def cancel_input(self) -> None:
        inp = self.query_one("#logwatch-input", Input)
        if inp.display:
            inp.value = ""
            inp.display = False
            self._input_mode = None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is None or event.row_key.value is None:
            return
        idx = int(event.row_key.value)
        if 0 <= idx < len(self._entries):
            self._show_entry_details(self._entries[idx])

    def action_cycle_scope(self) -> None:
        self._scope_idx = (self._scope_idx + 1) % len(self._SCOPES)
        self.refresh_data()

    def action_toggle_anomalies(self) -> None:
        self._anomalies_only = not self._anomalies_only
        self.refresh_data()

    def action_refresh_logs(self) -> None:
        self._run_refresh_worker()

    @work(thread=True, exclusive=True)
    def _run_refresh_worker(self) -> None:
        scope = self._SCOPES[self._scope_idx]
        self.app.call_from_thread(self._set_status, f"Reading {scope.upper()} logs...")
        worker_db = ShadowTermDB(self.db.path)
        worker_mgr = LogWatchManager(
            db=worker_db,
            auth_files=self.logwatch.auth_files,
            system_files=self.logwatch.system_files,
            runner=self.logwatch.runner,
            journal_timeout=self.logwatch.journal_timeout,
        )
        entries = worker_mgr.collect(
            scope=scope,
            query=self._filter_query,
            anomalies_only=self._anomalies_only,
            limit=80,
        )

        def _on_done() -> None:
            self._entries = entries
            self._render_entries()
            self._set_status("Refreshed")

        self.app.call_from_thread(_on_done)

    def action_prompt_filter(self) -> None:
        self._input_mode = "filter"
        inp = self.query_one("#logwatch-input", Input)
        inp.value = self._filter_query or ""
        inp.placeholder = "Filter> keyword or service (empty clears filter; Enter: apply, Esc: cancel)"
        inp.display = True
        inp.focus()

    def action_prompt_attach(self) -> None:
        if not self._entries:
            self._set_status("No log entries to attach")
            return
        self._input_mode = "attach"
        inp = self.query_one("#logwatch-input", Input)
        inp.value = ""
        inp.placeholder = (
            f"Attach {len(self._entries)} entries to Forensics Case> CASE-NAME | optional notes"
        )
        inp.display = True
        inp.focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "logwatch-input":
            return
        event.stop()
        raw = event.value.strip()
        mode = self._input_mode
        self.cancel_input()
        self.focus_default()

        if mode == "filter":
            self._filter_query = raw or None
            self.refresh_data()
            return

        if mode == "attach" and raw:
            parts = [p.strip() for p in raw.split("|", 1)]
            case_name = parts[0]
            notes = parts[1] if len(parts) > 1 else ""
            if case_name:
                self._run_attach_worker(
                    case_name,
                    list(self._entries),
                    self._SCOPES[self._scope_idx],
                    notes,
                )

    @work(thread=True)
    def _run_attach_worker(
        self,
        case_name: str,
        entries: list[LogEntry],
        scope: str,
        notes: str,
    ) -> None:
        self.app.call_from_thread(self._set_status, f"Attaching to {case_name}...")
        try:
            worker_db = ShadowTermDB(self.db.path)
            worker_forensics = ForensicsManager(db=worker_db, core=self.forensics.core)
            worker_mgr = LogWatchManager(db=worker_db, forensics=worker_forensics)
            dest, hash_res, ev_row = worker_mgr.attach_to_forensics_case(
                case_name=case_name,
                entries=entries,
                scope=scope,
                notes=notes,
            )
        except Exception as exc:
            self.app.call_from_thread(self._set_status, "Attach failed")
            self.app.call_from_thread(self._set_inspector, f"Forensics attach error: {exc}")
            return

        def _on_done() -> None:
            self._set_status(f"Attached #{ev_row['id']} to {case_name}")
            self._set_inspector(
                f"Snapshot saved (0600) & hashed: {dest}\n"
                f"SHA-256: {hash_res.sha256}"
            )

        self.app.call_from_thread(_on_done)


def build_syswatch_panel() -> ModulePanel:
    """Initial SysWatch summary panel updated live on mount and refresh."""
    body = (
        "CPU:  [dim]sampling...[/]\n"
        "RAM:  [dim]sampling...[/]\n"
        "TEMP: [dim]sampling...[/]\n"
        "DISK: [dim]sampling...[/]"
    )
    return ModulePanel("LINUX WATCH [1]", body, panel_id="panel-syswatch")


def build_threatwatch_panel() -> ModulePanel:
    """Initial ThreatWatch/DarkWatch summary panel updated from SQLite on mount."""
    body = (
        "Reports:    [dim]0 (Offline)[/]\n"
        "Indicators: [dim]0[/]\n"
        "High/Crit:  [dim]0[/]\n"
        "Last sync:  [dim]Never[/]"
    )
    return ModulePanel("THREAT INTEL [2]", body, panel_id="panel-threatwatch")


def build_netwatch_panel() -> ModulePanel:
    """Initial NetWatch summary panel updated live on mount and refresh."""
    body = (
        "Interface: [dim]Unselected[/]\n"
        "RX:        [dim]0 B[/]\n"
        "TX:        [dim]0 B[/]\n"
        "Status:    [dim]Idle[/]"
    )
    return ModulePanel("NETWORK [5]", body, panel_id="panel-netwatch")


def build_detail_panel() -> ModulePanel:
    """Active module detail viewport."""
    body = (
        "Select a module using the keyboard shortcuts below.\n"
        "  [1] SysWatch    - Linux system monitoring\n"
        "  [2] ThreatWatch - Public cyber-threat intelligence\n"
        "  [3] Forensics   - SHA-256 hashing & evidence manifests\n"
        "  [4] LogWatch    - System & authentication logs\n"
        "  [5] NetWatch    - Authorised network monitoring\n"
        "  [6] Settings    - Configuration & runtime status\n"
        "  [7] Shell       - Interactive Linux PTY terminal\n"
        "  [Q] Quit        - Exit ShadowTerm"
    )
    return ModulePanel("ACTIVE VIEW", body, panel_id="panel-detail")
