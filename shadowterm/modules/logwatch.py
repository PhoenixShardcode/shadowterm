"""LogWatch: Least-privilege system, auth, and SQLite audit log inspection."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from shadowterm.database.db import ShadowTermDB, utc_now_iso
from shadowterm.modules.forensics import FileHashResult, ForensicsManager

log = logging.getLogger("shadowterm.modules.logwatch")

_MAX_TAIL_BYTES = 256 * 1024  # 256 KiB cap to protect RPi 4 RAM on large logs
_DEFAULT_AUTH_FILES: tuple[Path, ...] = (
    Path("/var/log/auth.log"),
    Path("/var/log/secure"),
)
_DEFAULT_SYSTEM_FILES: tuple[Path, ...] = (
    Path("/var/log/syslog"),
    Path("/var/log/messages"),
)
_AUTH_IDENTIFIERS: tuple[str, ...] = (
    "sshd",
    "sudo",
    "su",
    "login",
    "systemd-logind",
    "passwd",
    "polkitd",
)

_PRIORITY_TO_SEVERITY: dict[int, str] = {
    0: "CRITICAL",
    1: "CRITICAL",
    2: "CRITICAL",
    3: "ERROR",
    4: "WARNING",
    5: "INFO",
    6: "INFO",
    7: "INFO",
}

_SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s*"
    r"(?P<msg>.*)$"
)

_ANOMALY_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "SSH_AUTH_FAIL",
        "WARNING",
        re.compile(
            r"failed password|invalid user|authentication failure|"
            r"connection closed by authenticating user|maximum authentication attempts",
            re.IGNORECASE,
        ),
    ),
    (
        "SUDO_DENIED",
        "ERROR",
        re.compile(
            r"not in sudoers|incorrect password attempts|user not allowed to execute",
            re.IGNORECASE,
        ),
    ),
    (
        "ROOT_LOGIN",
        "WARNING",
        re.compile(
            r"accepted\s+\S+\s+for\s+root\b|session opened for user root",
            re.IGNORECASE,
        ),
    ),
    (
        "KERNEL_OOM",
        "CRITICAL",
        re.compile(r"out of memory|oom-killer|killed process", re.IGNORECASE),
    ),
    (
        "SERVICE_FAIL",
        "ERROR",
        re.compile(
            r"entered failed state|failed with result|segfault at|core dumped",
            re.IGNORECASE,
        ),
    ),
)

_SEVERITY_RANK: dict[str, int] = {
    "INFO": 1,
    "WARNING": 2,
    "ERROR": 3,
    "CRITICAL": 4,
}

CommandRunner = Callable[[Sequence[str], float], tuple[int, str, str]]


@dataclass(frozen=True)
class LogEntry:
    timestamp: str
    source: str
    service: str
    severity: str
    message: str
    anomaly: str | None = None


@dataclass(frozen=True)
class SourceStatus:
    name: str
    kind: str
    available: bool
    detail: str


def _default_command_runner(cmd: Sequence[str], timeout: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout:.1f}s"
    except OSError as exc:
        return 1, "", str(exc)


def detect_anomaly(message: str, service: str = "") -> tuple[str | None, str | None]:
    """Match defensive security and reliability patterns without modifying log lines."""
    haystack = f"{service} {message}" if service else message
    for tag, min_sev, pattern in _ANOMALY_RULES:
        if pattern.search(haystack):
            return tag, min_sev
    return None, None


def _elevate_severity(current: str, candidate: str | None) -> str:
    cur = current.upper() if current.upper() in _SEVERITY_RANK else "INFO"
    if not candidate or candidate not in _SEVERITY_RANK:
        return cur
    return candidate if _SEVERITY_RANK[candidate] > _SEVERITY_RANK[cur] else cur


def _infer_line_severity(message: str) -> str:
    lower = message.lower()
    if any(k in lower for k in ("critical", "panic", "fatal", "oom-killer")):
        return "CRITICAL"
    if any(k in lower for k in ("error", "failed", "denied", "segfault")):
        return "ERROR"
    if any(k in lower for k in ("warn", "invalid", "refused", "timeout")):
        return "WARNING"
    return "INFO"


def parse_journal_json_line(line: str, source_label: str = "journal") -> LogEntry | None:
    """Parse one NDJSON record emitted by `journalctl --output=json`."""
    stripped = line.strip()
    if not stripped:
        return None
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    raw_msg = obj.get("MESSAGE")
    if isinstance(raw_msg, list):
        message = bytes(raw_msg).decode("utf-8", errors="replace").strip()
    else:
        message = str(raw_msg or "").strip()
    if not message:
        return None

    ts_raw = obj.get("__REALTIME_TIMESTAMP")
    ts = utc_now_iso()
    if ts_raw is not None:
        try:
            usec = int(ts_raw)
            ts = datetime.fromtimestamp(usec / 1_000_000, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except (ValueError, OSError, OverflowError):
            ts = utc_now_iso()

    service = str(
        obj.get("SYSLOG_IDENTIFIER")
        or obj.get("_SYSTEMD_UNIT")
        or obj.get("_COMM")
        or "systemd"
    ).strip()

    try:
        prio = int(obj.get("PRIORITY", 6))
    except (TypeError, ValueError):
        prio = 6
    base_sev = _PRIORITY_TO_SEVERITY.get(prio, "INFO")
    anomaly, anomaly_sev = detect_anomaly(message, service=service)
    severity = _elevate_severity(base_sev, anomaly_sev)

    return LogEntry(
        timestamp=ts,
        source=source_label,
        service=service,
        severity=severity,
        message=message,
        anomaly=anomaly,
    )


def parse_syslog_line(line: str, source_label: str) -> LogEntry | None:
    """Parse a standard RFC-3164 or ISO-8601 Linux syslog/auth.log line."""
    text = line.strip()
    if not text:
        return None

    match = _SYSLOG_RE.match(text)
    if match:
        ts = match.group("ts")
        service = match.group("service")
        message = match.group("msg").strip()
    else:
        ts = "-"
        service = source_label
        message = text

    base_sev = _infer_line_severity(message)
    anomaly, anomaly_sev = detect_anomaly(message, service=service)
    severity = _elevate_severity(base_sev, anomaly_sev)

    return LogEntry(
        timestamp=ts,
        source=source_label,
        service=service,
        severity=severity,
        message=message,
        anomaly=anomaly,
    )


def tail_file_lines(
    path: Path,
    limit: int = 100,
    max_bytes: int = _MAX_TAIL_BYTES,
) -> list[str]:
    """Read at most `max_bytes` from the end of a file without modifying it."""
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        start = max(0, size - max_bytes)
        fh.seek(start)
        raw = fh.read()

    decoded = raw.decode("utf-8", errors="replace")
    lines = decoded.splitlines()
    if start > 0 and lines:
        lines = lines[1:]  # Drop potentially truncated leading line
    return lines[-limit:] if limit > 0 else []


class LogWatchManager:
    """Coordinates least-privilege log inspection and Forensics evidence export."""

    def __init__(
        self,
        db: ShadowTermDB | None = None,
        forensics: ForensicsManager | None = None,
        auth_files: Sequence[Path] = _DEFAULT_AUTH_FILES,
        system_files: Sequence[Path] = _DEFAULT_SYSTEM_FILES,
        runner: CommandRunner = _default_command_runner,
        journal_timeout: float = 2.0,
    ) -> None:
        self.db = db if db is not None else ShadowTermDB()
        self.forensics = forensics if forensics is not None else ForensicsManager(db=self.db)
        self.auth_files = tuple(auth_files)
        self.system_files = tuple(system_files)
        self.runner = runner
        self.journal_timeout = journal_timeout

    def probe_sources(self) -> list[SourceStatus]:
        """Report which least-privilege log sources are readable by the current user."""
        statuses: list[SourceStatus] = []

        journal_bin = shutil.which("journalctl")
        if journal_bin:
            rc, out, err = self.runner(
                [journal_bin, "-n", "1", "--output=json", "--no-pager"],
                self.journal_timeout,
            )
            if rc == 0 and out.strip():
                statuses.append(
                    SourceStatus("journalctl", "journal", True, "readable (systemd journal)")
                )
            elif rc == 0:
                statuses.append(
                    SourceStatus(
                        "journalctl",
                        "journal",
                        False,
                        "no visible entries (add user to systemd-journal group if needed)",
                    )
                )
            else:
                statuses.append(
                    SourceStatus("journalctl", "journal", False, err.strip() or f"exit {rc}")
                )
        else:
            statuses.append(SourceStatus("journalctl", "journal", False, "not installed"))

        for kind, paths in (("auth", self.auth_files), ("system", self.system_files)):
            for p in paths:
                if not p.exists():
                    statuses.append(SourceStatus(str(p), kind, False, "not present"))
                elif os.access(p, os.R_OK):
                    statuses.append(SourceStatus(str(p), kind, True, "readable"))
                else:
                    statuses.append(
                        SourceStatus(
                            str(p),
                            kind,
                            False,
                            "permission denied (join `adm` group for non-root read)",
                        )
                    )

        statuses.append(
            SourceStatus(
                str(self.db.path),
                "events",
                True,
                "ShadowTerm SQLite audit events",
            )
        )
        return statuses

    def _read_journal(self, auth_only: bool, limit: int) -> list[LogEntry]:
        cmd = ["journalctl", "-n", str(max(1, limit)), "--output=json", "--no-pager"]
        if auth_only:
            for ident in _AUTH_IDENTIFIERS:
                cmd.extend(["-t", ident])
        rc, stdout, stderr = self.runner(cmd, self.journal_timeout)
        if rc != 0 or not stdout.strip():
            if stderr.strip():
                log.debug("journalctl unavailable: %s", stderr.strip())
            return []

        label = "journal:auth" if auth_only else "journal"
        entries: list[LogEntry] = []
        for line in stdout.splitlines():
            parsed = parse_journal_json_line(line, source_label=label)
            if parsed is not None:
                entries.append(parsed)
        entries.reverse()
        return entries

    def _read_log_file(self, path: Path, source_label: str, limit: int) -> list[LogEntry]:
        if not path.is_file():
            return []
        try:
            lines = tail_file_lines(path, limit=limit)
        except OSError as exc:
            log.debug("Skipping unreadable log %s: %s", path, exc)
            return []

        entries: list[LogEntry] = []
        for line in reversed(lines):
            parsed = parse_syslog_line(line, source_label=source_label)
            if parsed is not None:
                entries.append(parsed)
        return entries

    def _read_events(self, limit: int) -> list[LogEntry]:
        rows = self.db.list_events(limit=limit)
        entries: list[LogEntry] = []
        for row in rows:
            msg = str(row["summary"])
            if row.get("raw_ref"):
                msg = f"{msg} [{row['raw_ref']}]"
            anomaly, anomaly_sev = detect_anomaly(msg, service=str(row["source"]))
            severity = _elevate_severity(str(row["severity"]), anomaly_sev)
            entries.append(
                LogEntry(
                    timestamp=str(row["ts"]),
                    source="events",
                    service=str(row["source"]),
                    severity=severity,
                    message=msg,
                    anomaly=anomaly,
                )
            )
        return entries

    def collect(
        self,
        scope: str = "all",
        file_path: str | Path | None = None,
        severity: str | None = None,
        query: str | None = None,
        anomalies_only: bool = False,
        limit: int = 60,
    ) -> list[LogEntry]:
        """Collect normalized log entries from permitted sources and apply filters."""
        scope_norm = scope.lower().strip()
        fetch_cap = max(limit * 2, 80)
        collected: list[LogEntry] = []

        if scope_norm == "file":
            if not file_path:
                raise ValueError("--file is required when source is 'file'")
            target = Path(file_path).expanduser()
            if not target.is_file():
                raise FileNotFoundError(f"log file not found: {file_path}")
            collected.extend(self._read_log_file(target, target.name, limit=fetch_cap))
        else:
            if scope_norm in ("all", "system"):
                sys_entries = self._read_journal(auth_only=False, limit=fetch_cap)
                if not sys_entries:
                    for path in self.system_files:
                        sys_entries = self._read_log_file(path, "syslog", limit=fetch_cap)
                        if sys_entries:
                            break
                collected.extend(sys_entries)

            if scope_norm in ("all", "auth"):
                auth_entries = self._read_journal(auth_only=True, limit=fetch_cap)
                if not auth_entries:
                    for path in self.auth_files:
                        auth_entries = self._read_log_file(path, "auth", limit=fetch_cap)
                        if auth_entries:
                            break
                collected.extend(auth_entries)

            if scope_norm in ("all", "events"):
                collected.extend(self._read_events(limit=fetch_cap))

        # Deduplicate overlapping entries (e.g., auth events also present in system journal)
        seen: set[tuple[str, str, str]] = set()
        filtered: list[LogEntry] = []
        sev_filter = severity.upper().strip() if severity else None
        q_lower = query.lower().strip() if query else None

        for entry in collected:
            key = (entry.timestamp, entry.service, entry.message)
            if key in seen:
                continue
            seen.add(key)

            if sev_filter and entry.severity != sev_filter:
                continue
            if anomalies_only and entry.anomaly is None:
                continue
            if q_lower:
                blob = (
                    f"{entry.source} {entry.service} {entry.severity} "
                    f"{entry.anomaly or ''} {entry.message}"
                ).lower()
                if q_lower not in blob:
                    continue
            filtered.append(entry)
            if len(filtered) >= limit:
                break

        return filtered

    def attach_to_forensics_case(
        self,
        case_name: str,
        entries: Sequence[LogEntry],
        scope: str = "all",
        out_path: str | Path | None = None,
        notes: str = "",
    ) -> tuple[Path, FileHashResult, dict[str, Any]]:
        """Persist a read-only JSONL log slice and register it in a Forensics case."""
        if not entries:
            raise ValueError("No log entries to attach to the forensic case")

        if out_path is not None:
            dest = Path(out_path).expanduser()
        else:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            safe_scope = re.sub(r"[^A-Za-z0-9_-]+", "_", scope.lower())
            dest = (
                self.db.path.parent
                / "log_snapshots"
                / f"logwatch_{safe_scope}_{stamp}.jsonl"
            )

        dest.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(asdict(entry), ensure_ascii=False) for entry in entries]
        dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass

        anomaly_count = sum(1 for e in entries if e.anomaly)
        base_note = (
            f"LogWatch slice scope={scope} entries={len(entries)} anomalies={anomaly_count}"
        )
        combined_notes = f"{notes.strip()} | {base_note}" if notes.strip() else base_note

        hash_res, ev_row = self.forensics.hash_and_optionally_register(
            target=dest,
            case_name=case_name,
            notes=combined_notes,
        )
        if ev_row is None:
            raise RuntimeError("Forensics manager did not return an evidence record")

        self.db.record_event(
            source="logwatch",
            severity="INFO",
            summary=(
                f"Attached {len(entries)} log entries ({anomaly_count} anomalies) "
                f"to case '{case_name}'"
            ),
            raw_ref=hash_res.sha256,
        )
        return dest, hash_res, ev_row


def format_log_entries_table(
    entries: Sequence[LogEntry],
    scope: str,
    empty_hint: str = "no readable log entries matched — run `shadowterm logs sources`",
) -> str:
    anomalies = sum(1 for e in entries if e.anomaly)
    lines = [
        f"LOGWATCH [{scope.upper()}]  |  Entries: {len(entries)}  |  Anomalies: {anomalies}",
        f"{'TIMESTAMP':<20} {'SEV':<8} {'SOURCE':<12} {'SERVICE':<14} {'FLAG':<14} MESSAGE",
    ]
    if not entries:
        lines.append(f"  ({empty_hint})")
        return "\n".join(lines)

    for entry in entries:
        ts = entry.timestamp[:20]
        sev = entry.severity[:8]
        src = entry.source[:12]
        svc = entry.service[:14]
        flag = (entry.anomaly or "-")[:14]
        msg = entry.message if len(entry.message) <= 68 else entry.message[:65] + "..."
        lines.append(f"{ts:<20} {sev:<8} {src:<12} {svc:<14} {flag:<14} {msg}")
    return "\n".join(lines)


def format_source_status_report(statuses: Sequence[SourceStatus]) -> str:
    lines = [
        "LOGWATCH SOURCES (Least-Privilege Check)",
        f"{'STATUS':<8} {'KIND':<8} {'SOURCE':<28} DETAIL",
    ]
    for st in statuses:
        tag = "[OK  ]" if st.available else "[SKIP]"
        lines.append(f"{tag:<8} {st.kind:<8} {st.name[:28]:<28} {st.detail}")
    return "\n".join(lines)
