"""Offline unit tests for LogWatch ingestion, anomaly detection, Forensics attach, and TUI."""
from __future__ import annotations

import asyncio
import json

import pytest

from shadowterm.cli import main
from shadowterm.config import Settings
from shadowterm.database.db import ShadowTermDB
from shadowterm.interface.dashboard import ShadowTermApp
from shadowterm.interface.panels import LogWatchPanel
from shadowterm.modules.forensics import ForensicsManager
from shadowterm.modules.logwatch import (
    LogWatchManager,
    parse_journal_json_line,
    parse_syslog_line,
    tail_file_lines,
)

SAMPLE_AUTH_LOG = "\n".join(
    [
        "Dec  9 04:01:12 rpi4 sshd[1422]: Failed password for invalid user admin from 192.168.1.55 port 52110 ssh2",
        "Dec  9 04:02:01 rpi4 sudo[1500]: phoenix : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/sh",
        "Dec  9 04:03:00 rpi4 sshd[1601]: Accepted publickey for phoenix from 192.168.1.10 port 44100 ssh2",
    ]
)

SAMPLE_JOURNAL_NDJSON = "\n".join(
    [
        json.dumps(
            {
                "__REALTIME_TIMESTAMP": "1765252800000000",
                "SYSLOG_IDENTIFIER": "kernel",
                "PRIORITY": "3",
                "MESSAGE": "Out of memory: Killed process 2104 (python3)",
            }
        ),
        json.dumps(
            {
                "__REALTIME_TIMESTAMP": "1765252860000000",
                "SYSLOG_IDENTIFIER": "systemd",
                "PRIORITY": "6",
                "MESSAGE": "Started ShadowTerm telemetry watcher.",
            }
        ),
    ]
)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("SHADOWTERM_CONFIG", raising=False)
    monkeypatch.delenv("SHADOWTERM_DB", raising=False)


def test_syslog_and_journal_parsing_detects_anomalies() -> None:
    ssh_entry = parse_syslog_line(SAMPLE_AUTH_LOG.splitlines()[0], "auth")
    assert ssh_entry is not None
    assert ssh_entry.service == "sshd"
    assert ssh_entry.anomaly == "SSH_AUTH_FAIL"
    assert ssh_entry.severity in ("WARNING", "ERROR")

    sudo_entry = parse_syslog_line(SAMPLE_AUTH_LOG.splitlines()[1], "auth")
    assert sudo_entry is not None
    assert sudo_entry.anomaly == "SUDO_DENIED"
    assert sudo_entry.severity == "ERROR"

    oom_entry = parse_journal_json_line(SAMPLE_JOURNAL_NDJSON.splitlines()[0])
    assert oom_entry is not None
    assert oom_entry.anomaly == "KERNEL_OOM"
    assert oom_entry.severity == "CRITICAL"


def test_tail_file_lines_bounds_reads(tmp_path) -> None:
    big_log = tmp_path / "big.log"
    lines = [f"Dec  9 04:00:{i:02d} rpi4 app: message line {i}" for i in range(60)]
    big_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tailed = tail_file_lines(big_log, limit=5, max_bytes=512)
    assert len(tailed) == 5
    assert tailed[-1].endswith("message line 59")


def test_manager_collects_journal_fallback_events_and_attaches_to_forensics(tmp_path) -> None:
    db = ShadowTermDB(tmp_path / "lw.db")
    db.record_event("forensics", "INFO", "Case audit initialized", raw_ref="abc123")

    auth_file = tmp_path / "auth.log"
    auth_file.write_text(SAMPLE_AUTH_LOG + "\n", encoding="utf-8")

    # Simulate journalctl unavailable so manager falls back cleanly to readable files + events
    def fake_runner(_cmd, _timeout):
        return 127, "", "journalctl not found"

    mgr = LogWatchManager(
        db=db,
        auth_files=(auth_file,),
        system_files=(),
        runner=fake_runner,
    )

    anomalies = mgr.collect(scope="auth", anomalies_only=True)
    assert len(anomalies) == 2

    events = mgr.collect(scope="events")
    assert len(events) == 1
    assert events[0].service == "forensics"

    # Attach filtered anomalies to a Forensics case and verify integrity
    snap_path, hash_res, ev_row = mgr.attach_to_forensics_case(
        case_name="INCIDENT-LOG-01",
        entries=anomalies,
        scope="auth",
        notes="Triage SSH and sudo anomalies",
    )
    assert snap_path.is_file()
    assert len(hash_res.sha256) == 64
    assert ev_row["id"] >= 1

    forensics = ForensicsManager(db=db)
    _, verify_report = forensics.verify_case_evidence("INCIDENT-LOG-01")
    assert len(verify_report) == 1
    assert verify_report[0]["status"] == "MATCH"


def test_cli_logs_list_sources_and_attach(tmp_path, capsys) -> None:
    auth_file = tmp_path / "sample_auth.log"
    auth_file.write_text(SAMPLE_AUTH_LOG + "\n", encoding="utf-8")

    assert main(["logs", "sources"]) == 0
    assert "LOGWATCH SOURCES" in capsys.readouterr().out

    assert main(["logs", "list", "--source", "file", "--file", str(auth_file), "--anomalies-only"]) == 0
    out = capsys.readouterr().out
    assert "SSH_AUTH_FAIL" in out
    assert "SUDO_DENIED" in out

    assert (
        main(
            [
                "logs",
                "attach",
                "--case",
                "CLI-LOG-CASE",
                "--source",
                "file",
                "--file",
                str(auth_file),
                "--anomalies-only",
            ]
        )
        == 0
    )
    attach_out = capsys.readouterr().out
    assert "SHA-256" in attach_out
    assert "CLI-LOG-CASE" in attach_out


def test_tui_opens_logwatch_panel_and_cycles_scopes(tmp_path) -> None:
    db_path = tmp_path / "tui_lw.db"
    db = ShadowTermDB(db_path)
    db.record_event("sshd", "WARNING", "Failed password for invalid user root")

    async def _run() -> None:
        settings = Settings(database_path=str(db_path))
        app = ShadowTermApp(settings=settings)
        async with app.run_test() as pilot:
            await pilot.press("4")
            panel = app.query_one("#panel-logwatch", LogWatchPanel)
            assert panel.display is True

            # Cycle scopes: all -> system -> auth -> events
            await pilot.press("s")
            await pilot.press("s")
            await pilot.press("s")
            assert panel._SCOPES[panel._scope_idx] == "events"
            assert len(panel._entries) == 1
            assert panel._entries[0].anomaly == "SSH_AUTH_FAIL"

            # Toggle anomalies-only filter
            await pilot.press("a")
            assert panel._anomalies_only is True
            assert len(panel._entries) == 1

    asyncio.run(_run())
