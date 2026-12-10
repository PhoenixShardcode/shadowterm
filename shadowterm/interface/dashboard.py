"""Main interactive TUI application for ShadowTerm."""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.timer import Timer
from textual.widgets import Footer, Input

from shadowterm.config import Settings
from shadowterm.corelib import load_core
from shadowterm.database.db import ShadowTermDB
from shadowterm.interface.panels import (
    ForensicsPanel,
    LogWatchPanel,
    ModulePanel,
    StatusHeader,
    TerminalPanel,
    ThreatIntelPanel,
    build_detail_panel,
    build_netwatch_panel,
    build_syswatch_panel,
    build_threatwatch_panel,
)
from shadowterm.modules.forensics import ForensicsManager
from shadowterm.modules.netwatch import (
    NetworkSnapshot,
    NetWatchMonitor,
    format_netwatch_detail_report,
    format_netwatch_summary_panel,
)
from shadowterm.modules.syswatch import (
    SystemSnapshot,
    SysWatchMonitor,
    format_detail_report,
    format_summary_panel,
)
from shadowterm.modules.terminal import PtySession
from shadowterm.modules.threatwatch import format_threatwatch_summary_panel

log = logging.getLogger("shadowterm.tui")


class ShadowTermApp(App[None]):
    """Keyboard-driven Linux security terminal interface."""

    TITLE = "ShadowTerm"
    CSS = """
    Screen {
        background: #0b0f14;
        color: #d0d7de;
    }

    StatusHeader {
        dock: top;
        height: 1;
        padding: 0 1;
        background: #161b22;
        color: #d0d7de;
    }

    #top-row {
        height: 8;
        margin: 1 1 0 1;
    }

    #mid-row {
        height: 7;
        margin: 0 1;
    }

    #detail-container {
        height: 1fr;
        margin: 0 1 1 1;
    }

    ModulePanel, TerminalPanel, ForensicsPanel, ThreatIntelPanel, LogWatchPanel {
        border: solid #30363d;
        padding: 0 1;
        background: #0d1117;
        height: 100%;
    }

    ModulePanel:focus,
    TerminalPanel:focus-within,
    ForensicsPanel:focus-within,
    ThreatIntelPanel:focus-within,
    LogWatchPanel:focus-within {
        border: solid #00ff88;
    }

    #panel-syswatch, #panel-threatwatch {
        width: 1fr;
    }

    #panel-netwatch,
    #panel-detail,
    #panel-terminal,
    #panel-forensics,
    #panel-threatintel,
    #panel-logwatch {
        width: 100%;
    }

    #panel-terminal, #panel-forensics, #panel-threatintel, #panel-logwatch {
        display: none;
    }

    #pty-status {
        height: 1;
        background: #161b22;
        padding: 0 1;
        margin-bottom: 1;
    }

    #pty-log {
        height: 1fr;
        background: #0b0f14;
        color: #d0d7de;
    }

    #pty-input {
        dock: bottom;
        height: 3;
        border: solid #30363d;
        background: #0d1117;
        color: #00ff88;
    }

    #pty-input:focus {
        border: solid #00ff88;
    }

    #forensics-status {
        height: 1;
        background: #161b22;
        padding: 0 1;
        margin-bottom: 1;
    }

    #forensics-body {
        height: 1fr;
    }

    #forensics-cases {
        width: 28;
        height: 100%;
        border-right: solid #30363d;
        background: #0b0f14;
    }

    #forensics-right {
        width: 1fr;
        height: 100%;
        padding-left: 1;
    }

    #forensics-table {
        height: 1fr;
        background: #0b0f14;
    }

    #forensics-inspector {
        height: 2;
        background: #161b22;
        padding: 0 1;
        color: #d0d7de;
    }

    #forensics-input {
        dock: bottom;
        height: 3;
        border: solid #00ff88;
        background: #0d1117;
        color: #00ff88;
        display: none;
    }

    #threat-status {
        height: 1;
        background: #161b22;
        padding: 0 1;
        margin-bottom: 1;
    }

    #threat-table {
        height: 1fr;
        background: #0b0f14;
    }

    #threat-inspector {
        height: 2;
        background: #161b22;
        padding: 0 1;
        color: #d0d7de;
    }

    #threat-input {
        dock: bottom;
        height: 3;
        border: solid #00ff88;
        background: #0d1117;
        color: #00ff88;
        display: none;
    }

    #logwatch-status {
        height: 1;
        background: #161b22;
        padding: 0 1;
        margin-bottom: 1;
    }

    #logwatch-table {
        height: 1fr;
        background: #0b0f14;
    }

    #logwatch-inspector {
        height: 2;
        background: #161b22;
        padding: 0 1;
        color: #d0d7de;
    }

    #logwatch-input {
        dock: bottom;
        height: 3;
        border: solid #00ff88;
        background: #0d1117;
        color: #00ff88;
        display: none;
    }
    """

    BINDINGS = [
        Binding("1", "select_module('syswatch')", "System", show=True),
        Binding("2", "select_module('threatwatch')", "Threats", show=True),
        Binding("3", "select_module('forensics')", "Forensics", show=True),
        Binding("4", "select_module('logwatch')", "Logs", show=True),
        Binding("5", "select_module('netwatch')", "Network", show=True),
        Binding("6", "select_module('settings')", "Settings", show=True),
        Binding("7", "select_module('shell')", "Shell", show=True),
        Binding("escape", "focus_dashboard", "Nav Mode", show=False),
        Binding("ctrl+c", "pty_interrupt", "SIGINT", show=False, priority=True),
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(
        self,
        settings: Settings | None = None,
        log_file: Path | None = None,
        device: str = "RPi 4",
        mode: str = "DEFENSE",
    ) -> None:
        super().__init__()
        self.settings = settings or Settings()
        self.log_file = log_file
        self.device = device
        self.mode = mode
        self.syswatch = SysWatchMonitor()
        self.netwatch = NetWatchMonitor(
            enabled=self.settings.netwatch_enabled,
            default_interface=self.settings.netwatch_interface,
            allowed_interfaces=self.settings.netwatch_allowed_interfaces,
        )
        self._selected_iface: str | None = self.settings.netwatch_interface
        self._latest_sys_snapshot: SystemSnapshot | None = None
        self._latest_net_snapshot: NetworkSnapshot | None = None
        self._active_module: str | None = None
        self.pty_session = PtySession()
        self._pty_buffer = ""
        self._flush_timer: Timer | None = None
        self._metrics_timer: Timer | None = None
        self._reader_fd: int | None = None
        self.db = ShadowTermDB(self.settings.database_path)
        self.forensics = ForensicsManager(db=self.db)

    def compose(self) -> ComposeResult:
        """Assemble the compact dashboard layout."""
        yield StatusHeader(device=self.device, mode=self.mode)
        with Horizontal(id="top-row"):
            yield build_syswatch_panel()
            yield build_threatwatch_panel()
        with Horizontal(id="mid-row"):
            yield build_netwatch_panel()
        with Container(id="detail-container"):
            yield build_detail_panel()
            yield TerminalPanel(panel_id="panel-terminal")
            yield ForensicsPanel(self.forensics, panel_id="panel-forensics")
            yield ThreatIntelPanel(
                self.db,
                on_sync_complete=self._refresh_threat_summary,
                panel_id="panel-threatintel",
            )
            yield LogWatchPanel(
                self.db,
                self.forensics,
                panel_id="panel-logwatch",
            )
        yield Footer()

    def on_mount(self) -> None:
        """Start background PTY shell and periodic telemetry updates."""
        self._start_pty()
        self._refresh_telemetry()
        self._refresh_threat_summary()
        self._metrics_timer = self.set_interval(
            self.settings.refresh_seconds, self._refresh_telemetry
        )

    def on_unmount(self) -> None:
        """Stop timers, detach event-loop reader, and terminate PTY cleanly."""
        if self._metrics_timer is not None:
            self._metrics_timer.stop()
            self._metrics_timer = None
        self._teardown_pty()

    def _refresh_telemetry(self) -> None:
        """Sample live SysWatch and NetWatch telemetry and update active views."""
        sys_snap = self.syswatch.collect(process_limit=8)
        self._latest_sys_snapshot = sys_snap
        self.query_one("#panel-syswatch", ModulePanel).set_content(
            format_summary_panel(sys_snap)
        )

        net_snap = self.netwatch.collect(interface=self._selected_iface)
        self._latest_net_snapshot = net_snap
        self.query_one("#panel-netwatch", ModulePanel).set_content(
            format_netwatch_summary_panel(net_snap)
        )

        if self._active_module == "syswatch":
            detail = self.query_one("#panel-detail", ModulePanel)
            detail.border_title = "SYSWATCH"
            detail.set_content(format_detail_report(sys_snap))
        elif self._active_module == "netwatch":
            detail = self.query_one("#panel-detail", ModulePanel)
            detail.border_title = "NETWATCH"
            detail.set_content(format_netwatch_detail_report(net_snap))

    def _refresh_threat_summary(self) -> None:
        """Update the top-right Threat Intel summary card from SQLite."""
        self.query_one("#panel-threatwatch", ModulePanel).set_content(
            format_threatwatch_summary_panel(self.db)
        )

    def _cycle_network_interface(self) -> None:
        """Cycle through available authorised interfaces when pressing [5] again."""
        snap = self._latest_net_snapshot
        if snap is None or len(snap.interfaces) <= 1:
            return
        names = [iface.name for iface in snap.interfaces]
        current = snap.selected.name if snap.selected else None
        if current in names:
            next_idx = (names.index(current) + 1) % len(names)
            self._selected_iface = names[next_idx]
        else:
            self._selected_iface = names[0]
        updated = self.netwatch.collect(interface=self._selected_iface)
        self._latest_net_snapshot = updated
        self.query_one("#panel-netwatch", ModulePanel).set_content(
            format_netwatch_summary_panel(updated)
        )
        detail = self.query_one("#panel-detail", ModulePanel)
        detail.border_title = "NETWATCH"
        detail.set_content(format_netwatch_detail_report(updated))

    def _start_pty(self) -> None:
        try:
            self.pty_session.start()
        except OSError as exc:
            log.error("Failed to start PTY shell: %s", exc)
            term = self.query_one("#panel-terminal", TerminalPanel)
            term.set_status("unavailable", None, str(Path.cwd()))
            term.write_line(f"[error] Could not start shell: {exc}")
            return

        if self.pty_session.master_fd is not None:
            self._reader_fd = self.pty_session.master_fd
            asyncio.get_running_loop().add_reader(
                self._reader_fd, self._on_pty_readable
            )
        self._refresh_pty_status()

    def _teardown_pty(self) -> None:
        if self._flush_timer is not None:
            self._flush_timer.stop()
            self._flush_timer = None
        if self._reader_fd is not None:
            try:
                asyncio.get_running_loop().remove_reader(self._reader_fd)
            except Exception:
                pass
            self._reader_fd = None
        self.pty_session.close()

    def _refresh_pty_status(self) -> None:
        term = self.query_one("#panel-terminal", TerminalPanel)
        term.set_status(
            Path(self.pty_session.shell).name,
            self.pty_session.pid,
            self.pty_session.current_cwd(),
        )

    def _on_pty_readable(self) -> None:
        """Read non-blocking chunks from the PTY master fd as they arrive."""
        try:
            chunk = self.pty_session.read_available()
        except OSError as exc:
            log.warning("PTY read error: %s", exc)
            self._teardown_pty()
            self._refresh_pty_status()
            return

        if not chunk:
            if not self.pty_session.is_running:
                self._flush_pty_buffer()
                self._teardown_pty()
                self._refresh_pty_status()
                self.query_one("#panel-terminal", TerminalPanel).write_line(
                    "[session ended - press 7 to restart shell]"
                )
            return

        self._pty_buffer += chunk
        if "\n" in self._pty_buffer:
            lines = self._pty_buffer.split("\n")
            term = self.query_one("#panel-terminal", TerminalPanel)
            for line in lines[:-1]:
                term.write_line(line)
            self._pty_buffer = lines[-1]
            self._refresh_pty_status()

        if self._pty_buffer:
            if self._flush_timer is not None:
                self._flush_timer.stop()
            self._flush_timer = self.set_timer(0.05, self._flush_pty_buffer)

    def _flush_pty_buffer(self) -> None:
        """Flush partial lines (such as prompts without trailing newlines)."""
        if self._pty_buffer:
            term = self.query_one("#panel-terminal", TerminalPanel)
            term.write_line(self._pty_buffer)
            self._pty_buffer = ""
            self._refresh_pty_status()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Forward submitted commands from the TUI input widget to the PTY."""
        if event.input.id != "pty-input":
            return
        cmd = event.value
        event.input.value = ""

        if not self.pty_session.is_running:
            self._teardown_pty()
            self._start_pty()

        try:
            self.pty_session.send_command(cmd)
        except OSError as exc:
            self.query_one("#panel-terminal", TerminalPanel).write_line(
                f"[write error] {exc}"
            )

    def action_focus_dashboard(self) -> None:
        """Return keyboard focus to dashboard hotkeys (1-7, Q)."""
        self.query_one("#panel-forensics", ForensicsPanel).cancel_input()
        self.query_one("#panel-threatintel", ThreatIntelPanel).cancel_input()
        self.query_one("#panel-logwatch", LogWatchPanel).cancel_input()
        self.set_focus(None)

    def action_pty_interrupt(self) -> None:
        """Send SIGINT (Ctrl+C) to the active PTY foreground process."""
        term = self.query_one("#panel-terminal", TerminalPanel)
        if term.display and self.pty_session.is_running:
            self.pty_session.send_interrupt()
            term.write_line("^C")

    def _settings_summary(self) -> str:
        core = load_core()
        core_status = f"{core.version} ({core.path})" if core else "not built (run `make`)"
        log_status = str(self.log_file) if self.log_file else "unavailable"
        allowlist = (
            ", ".join(self.settings.netwatch_allowed_interfaces)
            if self.settings.netwatch_allowed_interfaces
            else "all local interfaces"
        )
        return (
            f"Device Profile : {self.device}\n"
            f"Operating Mode : {self.mode}\n"
            f"Config Source  : {self.settings.source}\n"
            f"Database       : {self.db.path}\n"
            f"Refresh Rate   : {self.settings.refresh_seconds} s\n"
            f"Log Level      : {self.settings.log_level}\n"
            f"Log File       : {log_status}\n"
            f"C Core         : {core_status}\n"
            f"NetWatch       : {'enabled' if self.settings.netwatch_enabled else 'disabled'} ({allowlist})\n"
            "Privilege      : Standard User (Least-Privilege Enforced)"
        )

    def action_select_module(self, module_name: str) -> None:
        """Switch the active viewport to the selected module or interactive shell."""
        log.info("TUI switched to module: %s", module_name)
        previously_active = self._active_module
        self._active_module = module_name
        detail = self.query_one("#panel-detail", ModulePanel)
        term = self.query_one("#panel-terminal", TerminalPanel)
        forensics_panel = self.query_one("#panel-forensics", ForensicsPanel)
        threat_panel = self.query_one("#panel-threatintel", ThreatIntelPanel)
        logwatch_panel = self.query_one("#panel-logwatch", LogWatchPanel)

        if module_name == "shell":
            forensics_panel.cancel_input()
            threat_panel.cancel_input()
            logwatch_panel.cancel_input()
            detail.display = False
            forensics_panel.display = False
            threat_panel.display = False
            logwatch_panel.display = False
            term.display = True
            if not self.pty_session.is_running:
                self._teardown_pty()
                self._start_pty()
            self._refresh_pty_status()
            term.focus_input()
            return

        if module_name == "forensics":
            threat_panel.cancel_input()
            logwatch_panel.cancel_input()
            detail.display = False
            term.display = False
            threat_panel.display = False
            logwatch_panel.display = False
            forensics_panel.display = True
            forensics_panel.refresh_data()
            forensics_panel.focus_default()
            return

        if module_name == "threatwatch":
            forensics_panel.cancel_input()
            logwatch_panel.cancel_input()
            detail.display = False
            term.display = False
            forensics_panel.display = False
            logwatch_panel.display = False
            threat_panel.display = True
            threat_panel.refresh_data()
            self._refresh_threat_summary()
            threat_panel.focus_default()
            return

        if module_name == "logwatch":
            forensics_panel.cancel_input()
            threat_panel.cancel_input()
            detail.display = False
            term.display = False
            forensics_panel.display = False
            threat_panel.display = False
            logwatch_panel.display = True
            logwatch_panel.refresh_data()
            logwatch_panel.focus_default()
            return

        # Switching away restores dashboard hotkeys immediately.
        forensics_panel.cancel_input()
        threat_panel.cancel_input()
        logwatch_panel.cancel_input()
        self.set_focus(None)
        term.display = False
        forensics_panel.display = False
        threat_panel.display = False
        logwatch_panel.display = False
        detail.display = True

        if module_name == "syswatch":
            snap = self._latest_sys_snapshot or self.syswatch.collect(process_limit=8)
            detail.border_title = "SYSWATCH"
            detail.set_content(format_detail_report(snap))
            return

        if module_name == "netwatch":
            if previously_active == "netwatch":
                self._cycle_network_interface()
                return
            net_snap = (
                self._latest_net_snapshot
                or self.netwatch.collect(interface=self._selected_iface)
            )
            detail.border_title = "NETWATCH"
            detail.set_content(format_netwatch_detail_report(net_snap))
            return

        views = {
            "settings": (
                "SETTINGS",
                self._settings_summary(),
            ),
        }

        title, content = views.get(
            module_name,
            ("ACTIVE VIEW", f"Unknown module requested: {module_name}"),
        )
        detail.border_title = title
        detail.set_content(content)


def launch_tui(
    settings: Settings | None = None,
    log_file: Path | None = None,
    device: str = "RPi 4",
    mode: str = "DEFENSE",
) -> int:
    """Start the interactive TUI and return a process exit code."""
    try:
        app = ShadowTermApp(
            settings=settings,
            log_file=log_file,
            device=device,
            mode=mode,
        )
        app.run()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:  # pragma: no cover - defensive runtime guard
        log.exception("Fatal TUI error: %s", exc)
        return 1
