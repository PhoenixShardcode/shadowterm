"""Headless tests for the ShadowTerm interactive TUI and embedded PTY shell."""
from __future__ import annotations

import asyncio

import pytest

textual = pytest.importorskip("textual")

from textual.widgets import Input, RichLog

from shadowterm.config import Settings
from shadowterm.interface.dashboard import ShadowTermApp
from shadowterm.interface.panels import ModulePanel, TerminalPanel


def test_tui_mounts_and_handles_navigation_and_shell() -> None:
    async def _run() -> None:
        app = ShadowTermApp(settings=Settings(), device="RPi 4", mode="DEFENSE")
        async with app.run_test() as pilot:
            detail = app.query_one("#panel-detail", ModulePanel)
            term = app.query_one("#panel-terminal", TerminalPanel)
            assert detail.border_title == "ACTIVE VIEW"
            assert term.display is False

            await pilot.press("1")
            assert detail.border_title == "SYSWATCH"

            # Open interactive PTY shell with [7]
            await pilot.press("7")
            assert term.display is True
            assert detail.display is False

            pty_input = app.query_one("#pty-input", Input)
            pty_input.value = "echo SHADOWTERM_SHELL_TEST"
            await pty_input.action_submit()
            await asyncio.sleep(0.25)

            log_widget = app.query_one("#pty-log", RichLog)
            rendered = "\n".join(line.text for line in log_widget.lines)
            assert "SHADOWTERM_SHELL_TEST" in rendered

            # Escape returns focus to dashboard hotkeys
            await pilot.press("escape")
            await pilot.press("6")
            assert detail.display is True
            assert detail.border_title == "SETTINGS"

    asyncio.run(_run())
