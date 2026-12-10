"""Unit tests for the Forensics module and SQLite persistence layer."""
from __future__ import annotations

import hashlib
import json

import pytest

from shadowterm.cli import main
from shadowterm.database.db import ShadowTermDB
from shadowterm.modules.forensics import ForensicsManager, hash_file_readonly


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("SHADOWTERM_CONFIG", raising=False)
    monkeypatch.delenv("SHADOWTERM_DB", raising=False)


def test_hash_file_readonly_preserves_content_and_mtime(tmp_path) -> None:
    sample = tmp_path / "capture.bin"
    payload = b"ShadowTerm forensic evidence sample\n" * 64
    sample.write_bytes(payload)
    before_stat = sample.stat()

    res = hash_file_readonly(sample)
    after_stat = sample.stat()

    assert res.sha256 == hashlib.sha256(payload).hexdigest()
    assert res.size_bytes == len(payload)
    assert before_stat.st_mtime_ns == after_stat.st_mtime_ns
    assert sample.read_bytes() == payload


def test_case_evidence_verification_and_manifest_export(tmp_path) -> None:
    db = ShadowTermDB(tmp_path / "forensics.db")
    mgr = ForensicsManager(db=db)

    artifact = tmp_path / "suspicious.sh"
    artifact.write_text("#!/bin/sh\necho benign_sample\n", encoding="utf-8")

    res, ev_row = mgr.hash_and_optionally_register(
        target=artifact,
        case_name="INC-2026-001",
        notes="Collected from /tmp staging copy",
    )
    assert ev_row is not None
    assert ev_row["sha256"] == res.sha256

    # Integrity verification passes when file is untouched
    _, report_ok = mgr.verify_case_evidence("INC-2026-001")
    assert len(report_ok) == 1
    assert report_ok[0]["status"] == "MATCH"

    # Export JSON manifest
    out_json = tmp_path / "manifest.json"
    manifest, written = mgr.export_manifest("INC-2026-001", out_path=out_json)
    assert written == out_json
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["evidence_count"] == 1
    assert parsed["evidence"][0]["sha256"] == res.sha256

    # Tampering with the file is detected as MISMATCH
    artifact.write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
    _, report_tampered = mgr.verify_case_evidence("INC-2026-001")
    assert report_tampered[0]["status"] == "MISMATCH"


def test_cli_forensics_workflow(tmp_path, capsys) -> None:
    sample = tmp_path / "evidence.log"
    sample.write_text("2026-12-08T03:00:00Z auth failure\n", encoding="utf-8")

    assert main(["forensics", "case", "create", "CASE-ALPHA", "--notes", "Initial triage"]) == 0
    assert main(["forensics", "hash", str(sample), "--case", "CASE-ALPHA", "--notes", "auth log copy"]) == 0
    out = capsys.readouterr().out
    assert "SHA-256  :" in out
    assert "CASE-ALPHA" in out

    assert main(["forensics", "case", "show", "CASE-ALPHA"]) == 0
    show_out = capsys.readouterr().out
    assert "evidence.log" in show_out

    assert main(["forensics", "case", "verify", "CASE-ALPHA"]) == 0
    verify_out = capsys.readouterr().out
    assert "[MATCH" in verify_out

    assert main(["forensics", "case", "export", "CASE-ALPHA"]) == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported["case"]["name"] == "CASE-ALPHA"
    assert exported["evidence_count"] == 1

