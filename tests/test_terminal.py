"""Unit tests for the ShadowTerm Linux PTY session manager."""
from __future__ import annotations

import os
import select
import time

import pytest

from shadowterm.modules.terminal import (
    PtySession,
    resolve_user_shell,
    sanitize_terminal_output,
)


def _read_until(session: PtySession, marker: str, timeout: float = 2.5) -> str:
    """Read from a PtySession until marker appears or timeout expires."""
    assert session.master_fd is not None
    collected = ""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.01, deadline - time.monotonic())
        ready, _, _ = select.select([session.master_fd], [], [], min(0.1, remaining))
        if ready:
            collected += session.read_available()
            if marker in collected:
                return collected
    return collected


def test_sanitize_terminal_output_strips_ansi_and_osc() -> None:
    dirty = "\x1b]0;EvilTitle\x07\x1b[31mALERT\x1b[0m\r\nline2\x00\x07"
    assert sanitize_terminal_output(dirty) == "ALERT\nline2"


def test_resolve_user_shell_falls_back_cleanly() -> None:
    shell = resolve_user_shell("/nonexistent/shell/binary")
    assert os.path.isfile(shell)
    assert os.access(shell, os.X_OK)


def test_pty_session_executes_commands_and_tracks_cwd(tmp_path) -> None:
    session = PtySession(shell="/bin/sh", cwd=tmp_path)
    session.start()
    try:
        assert session.is_running
        session.send_command("printf 'PTY_%s\\n' 'MARKER_123'")
        out = _read_until(session, "PTY_MARKER_123")
        assert "PTY_MARKER_123" in out
        assert os.path.realpath(session.current_cwd()) == os.path.realpath(tmp_path)

        session.send_command("cd /tmp && printf 'CWD_%s\\n' 'READY'")
        _read_until(session, "CWD_READY")
        assert os.path.realpath(session.current_cwd()) == os.path.realpath("/tmp")
    finally:
        pid = session.pid
        session.close()

    assert not session.is_running
    if pid is not None:
        with pytest.raises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)


def test_pty_session_interrupt_stops_blocking_command() -> None:
    session = PtySession(shell="/bin/sh")
    session.start()
    try:
        session.send_command("sleep 10")
        time.sleep(0.15)
        session.send_interrupt()
        session.send_command("printf 'AFTER_%s\\n' 'SIGINT'")
        out = _read_until(session, "AFTER_SIGINT")
        assert "AFTER_SIGINT" in out
    finally:
        session.close()
