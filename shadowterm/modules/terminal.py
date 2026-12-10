"""Linux-native pseudo-terminal (PTY) session manager for ShadowTerm."""
from __future__ import annotations

import errno
import fcntl
import logging
import os
import pty
import re
import shutil
import signal
import struct
import termios
from pathlib import Path

log = logging.getLogger("shadowterm.modules.terminal")

# Multi-character OSC (]) and CSI ([) branches MUST precede the 2-byte Fe
# range ([@-Z\\-_]) because ']' (0x5D) lies within '@' (0x40) .. '_' (0x5F).
_ESCAPE_SEQ_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])"
)


def sanitize_terminal_output(raw: str) -> str:
    """Strip terminal escape sequences and unsafe control characters."""
    cleaned = _ESCAPE_SEQ_RE.sub("", raw)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        ch for ch in cleaned if ch in ("\n", "\t") or ord(ch) >= 32
    )


def resolve_user_shell(preferred: str | None = None) -> str:
    """Select an executable POSIX shell without escalating privileges."""
    candidates = [
        preferred,
        os.environ.get("SHELL"),
        "/bin/bash",
        "/bin/sh",
    ]
    for candidate in candidates:
        if not candidate:
            continue
        resolved = shutil.which(candidate) if not os.path.isabs(candidate) else candidate
        if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
            return resolved
    return "/bin/sh"


class PtySession:
    """Manages an interactive child shell attached to a Linux PTY."""

    def __init__(
        self,
        shell: str | None = None,
        cwd: Path | str | None = None,
        rows: int = 24,
        cols: int = 80,
    ) -> None:
        self.shell = resolve_user_shell(shell)
        self.initial_cwd = Path(cwd).expanduser() if cwd else Path.cwd()
        self.rows = rows
        self.cols = cols
        self.master_fd: int | None = None
        self.pid: int | None = None
        self._closed = False

    @property
    def is_running(self) -> bool:
        """Return True if the child shell process is currently active."""
        if self.pid is None or self._closed:
            return False
        try:
            waited_pid, _ = os.waitpid(self.pid, os.WNOHANG)
            if waited_pid == self.pid:
                self.pid = None
                return False
            return True
        except ChildProcessError:
            self.pid = None
            return False

    def start(self) -> None:
        """Allocate a PTY pair and fork the interactive user shell."""
        if self.master_fd is not None:
            return

        master_fd, slave_fd = pty.openpty()
        self._set_winsize(master_fd, self.rows, self.cols)

        try:
            pid = os.fork()
        except OSError:
            os.close(master_fd)
            os.close(slave_fd)
            raise

        if pid == 0:
            # Child process: detach from parent terminal and attach to slave PTY.
            try:
                os.close(master_fd)
                os.setsid()
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
                os.dup2(slave_fd, 0)
                os.dup2(slave_fd, 1)
                os.dup2(slave_fd, 2)
                if slave_fd > 2:
                    os.close(slave_fd)

                env = os.environ.copy()
                if self.initial_cwd.is_dir():
                    os.chdir(self.initial_cwd)
                    env["PWD"] = str(self.initial_cwd)

                # 'dumb' prevents full-screen curses apps from emitting raw cursor
                # positioning grids into the line-oriented scrollback log.
                env["TERM"] = "dumb"
                env["NO_COLOR"] = "1"
                os.execve(self.shell, [self.shell], env)
            except BaseException:
                os._exit(127)

        # Parent process
        os.close(slave_fd)
        os.set_blocking(master_fd, False)
        self.master_fd = master_fd
        self.pid = pid
        self._closed = False
        log.info("Started PTY session pid=%d shell=%s", pid, self.shell)

    @staticmethod
    def _set_winsize(fd: int, rows: int, cols: int) -> None:
        winsize = struct.pack("HHHH", max(1, rows), max(1, cols), 0, 0)
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
        except OSError as exc:
            log.debug("TIOCSWINSZ failed on fd=%d: %s", fd, exc)

    def resize(self, rows: int, cols: int) -> None:
        """Update PTY window size when the TUI viewport changes."""
        self.rows = rows
        self.cols = cols
        if self.master_fd is not None:
            self._set_winsize(self.master_fd, rows, cols)

    def write(self, data: str | bytes) -> None:
        """Write raw bytes or UTF-8 text into the PTY master descriptor."""
        if self.master_fd is None or self._closed:
            raise OSError(errno.EBADF, "PTY session is not open")
        payload = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
        view = memoryview(payload)
        total = 0
        while total < len(view):
            written = os.write(self.master_fd, view[total:])
            total += written

    def send_command(self, command: str) -> None:
        """Send a command line terminated by newline."""
        self.write(command.rstrip("\r\n") + "\n")

    def send_interrupt(self) -> None:
        """Send Ctrl+C (ETX / SIGINT) to the foreground PTY process."""
        if self.master_fd is not None and not self._closed:
            self.write(b"\x03")

    def read_available(self, max_bytes: int = 8192) -> str:
        """Drain currently available output from the PTY without blocking."""
        if self.master_fd is None or self._closed:
            return ""
        chunks: list[bytes] = []
        while True:
            try:
                data = os.read(self.master_fd, max_bytes)
                if not data:
                    break
                chunks.append(data)
            except BlockingIOError:
                break
            except OSError as exc:
                # Linux returns EIO on the master PTY when the slave side closes.
                if exc.errno in (errno.EIO, errno.EBADF):
                    break
                raise
        if not chunks:
            return ""
        raw_text = b"".join(chunks).decode("utf-8", errors="replace")
        return sanitize_terminal_output(raw_text)

    def current_cwd(self) -> str:
        """Inspect the active working directory of the child shell via /proc."""
        if self.pid is None:
            return str(self.initial_cwd)
        proc_cwd = Path(f"/proc/{self.pid}/cwd")
        try:
            return os.readlink(proc_cwd)
        except OSError:
            return str(self.initial_cwd)

    def close(self) -> None:
        """Close the PTY master descriptor and reap the child process cleanly."""
        if self._closed:
            return
        self._closed = True

        if self.master_fd is not None:
            try:
                os.close(self.master_fd)
            except OSError:
                pass
            self.master_fd = None

        if self.pid is not None:
            try:
                os.kill(self.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(self.pid, 0)
            except (ChildProcessError, InterruptedError):
                pass
            log.info("Closed PTY session pid=%d", self.pid)
            self.pid = None
