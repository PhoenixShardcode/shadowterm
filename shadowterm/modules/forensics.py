"""Forensics: Read-only SHA-256 file integrity hashing, case tracking, and manifest export."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from shadowterm.corelib import CoreLibrary, load_core
from shadowterm.database.db import ShadowTermDB, utc_now_iso

log = logging.getLogger("shadowterm.modules.forensics")
_HASH_CHUNK_SIZE = 65536


@dataclass(frozen=True)
class FileHashResult:
    file_name: str
    file_path: str
    size_bytes: int
    sha256: str
    permissions: str
    mtime_utc: str
    inode: int
    backend: str


def _format_mtime(mtime_sec: float) -> str:
    return datetime.fromtimestamp(mtime_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_file_readonly(
    target: str | Path,
    core: CoreLibrary | None = None,
) -> FileHashResult:
    """Compute SHA-256 and read-only metadata without modifying the source file."""
    raw_path = Path(target).expanduser()
    if not raw_path.exists():
        raise FileNotFoundError(f"target file not found: {target}")
    if raw_path.is_dir():
        raise IsADirectoryError(f"target path is a directory, expected regular file: {target}")

    resolved = raw_path.resolve()
    if not resolved.is_file():
        raise OSError(f"target is not a regular file: {target}")

    active_core = core if core is not None else load_core()
    size_bytes: int
    inode: int
    permissions: str
    mtime_utc: str

    if active_core is not None:
        try:
            meta = active_core.file_meta(resolved)
            size_bytes = meta.size_bytes
            inode = meta.inode
            permissions = stat.filemode(meta.mode)
            mtime_utc = _format_mtime(float(meta.mtime_sec))
        except OSError:
            st = resolved.stat()
            size_bytes = st.st_size
            inode = st.st_ino
            permissions = stat.filemode(st.st_mode)
            mtime_utc = _format_mtime(st.st_mtime)
    else:
        st = resolved.stat()
        size_bytes = st.st_size
        inode = st.st_ino
        permissions = stat.filemode(st.st_mode)
        mtime_utc = _format_mtime(st.st_mtime)

    digest: str | None = None
    backend = "Python hashlib (read-only)"
    if active_core is not None:
        try:
            digest, _ = active_core.sha256_file(resolved)
            backend = f"C core {active_core.version} (AF_ALG)"
        except OSError:
            digest = None

    if digest is None:
        hasher = hashlib.sha256()
        with resolved.open("rb") as fh:
            while True:
                chunk = fh.read(_HASH_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
        digest = hasher.hexdigest()

    return FileHashResult(
        file_name=resolved.name,
        file_path=str(resolved),
        size_bytes=size_bytes,
        sha256=digest,
        permissions=permissions,
        mtime_utc=mtime_utc,
        inode=inode,
        backend=backend,
    )


class ForensicsManager:
    """Coordinates read-only evidence hashing and SQLite case persistence."""

    def __init__(
        self,
        db: ShadowTermDB | None = None,
        core: CoreLibrary | None = None,
    ) -> None:
        self.db = db if db is not None else ShadowTermDB()
        self.core = core if core is not None else load_core()

    def hash_and_optionally_register(
        self,
        target: str | Path,
        case_name: str | None = None,
        notes: str = "",
    ) -> tuple[FileHashResult, dict[str, Any] | None]:
        """Hash a file read-only and optionally attach it to a forensic case."""
        result = hash_file_readonly(target, core=self.core)
        if not case_name:
            return result, None

        case_row = self.db.get_or_create_case(case_name)
        if case_row["status"] != "OPEN":
            raise ValueError(f"Case '{case_row['name']}' is CLOSED and cannot accept new evidence")

        provenance_note = (
            f"{notes.strip()} | mode={result.permissions} mtime={result.mtime_utc} inode={result.inode}"
            if notes.strip()
            else f"mode={result.permissions} mtime={result.mtime_utc} inode={result.inode}"
        )
        ev_row = self.db.add_evidence(
            case_id=case_row["id"],
            file_name=result.file_name,
            file_path=result.file_path,
            size=result.size_bytes,
            sha256=result.sha256,
            notes=provenance_note,
        )
        self.db.record_event(
            source="forensics",
            severity="INFO",
            summary=f"Registered evidence '{result.file_name}' in case '{case_row['name']}'",
            raw_ref=result.sha256,
        )
        return result, ev_row

    def verify_case_evidence(self, case_identifier: str | int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Re-hash stored evidence files on disk and compare against recorded SHA-256 digests."""
        case_row = self.db.get_case(case_identifier)
        if case_row is None:
            raise KeyError(f"Case not found: {case_identifier}")

        items = self.db.list_evidence(case_id=case_row["id"])
        report: list[dict[str, Any]] = []
        for item in items:
            path = Path(item["file_path"])
            if not path.is_file():
                report.append(
                    {
                        **item,
                        "status": "MISSING",
                        "current_sha256": None,
                    }
                )
                continue
            current = hash_file_readonly(path, core=self.core)
            matched = (
                current.sha256 == item["sha256"]
                and current.size_bytes == item["size"]
            )
            report.append(
                {
                    **item,
                    "status": "MATCH" if matched else "MISMATCH",
                    "current_sha256": current.sha256,
                }
            )
        return case_row, report

    def build_manifest(self, case_identifier: str | int) -> dict[str, Any]:
        """Build a verifiable JSON-serializable evidence manifest for a case."""
        case_row = self.db.get_case(case_identifier)
        if case_row is None:
            raise KeyError(f"Case not found: {case_identifier}")

        items = self.db.list_evidence(case_id=case_row["id"])
        return {
            "manifest_version": "1.0",
            "tool": "ShadowTerm Forensics",
            "exported_at": utc_now_iso(),
            "handling_notice": "Original evidence hashed read-only; perform deep analysis on verified copies.",
            "case": {
                "id": case_row["id"],
                "name": case_row["name"],
                "status": case_row["status"],
                "created_at": case_row["created_at"],
                "notes": case_row["notes"],
            },
            "evidence_count": len(items),
            "evidence": [
                {
                    "id": item["id"],
                    "file_name": item["file_name"],
                    "file_path": item["file_path"],
                    "size_bytes": item["size"],
                    "sha256": item["sha256"],
                    "collected_at": item["collected_at"],
                    "notes": item["notes"],
                }
                for item in items
            ],
        }

    def export_manifest(
        self, case_identifier: str | int, out_path: str | Path | None = None
    ) -> tuple[dict[str, Any], Path | None]:
        manifest = self.build_manifest(case_identifier)
        if out_path is None:
            return manifest, None
        dest = Path(out_path).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        return manifest, dest


def format_hash_output(
    result: FileHashResult,
    evidence_row: dict[str, Any] | None = None,
    case_name: str | None = None,
) -> str:
    lines = [
        f"Backend  : {result.backend}",
        f"File     : {result.file_name}",
        f"Path     : {result.file_path}",
        f"Size     : {result.size_bytes} bytes",
        f"Mode     : {result.permissions}  |  Inode: {result.inode}  |  MTime: {result.mtime_utc}",
        f"SHA-256  : {result.sha256}",
    ]
    if evidence_row is not None and case_name:
        lines.append(
            f"Recorded : Case '{case_name}' (Evidence #{evidence_row['id']} at {evidence_row['collected_at']})"
        )
    lines.append("Notice   : Read-only hash completed; perform binary/malware analysis on verified copies.")
    return "\n".join(lines)


def format_cases_list(cases: list[dict[str, Any]], db_path: Path) -> str:
    lines = [
        f"Database : {db_path}",
        f"{'ID':<4} {'NAME':<22} {'STATUS':<8} {'ITEMS':>5}  {'CREATED (UTC)':<20} NOTES",
    ]
    if not cases:
        lines.append("  (no forensic cases recorded — create one with `shadowterm forensics case create <name>`)")
        return "\n".join(lines)
    for c in cases:
        notes_preview = (c["notes"][:28] + "...") if len(c["notes"]) > 31 else c["notes"]
        lines.append(
            f"{c['id']:<4} {c['name'][:22]:<22} {c['status']:<8} {c['evidence_count']:>5}  "
            f"{c['created_at']:<20} {notes_preview}"
        )
    return "\n".join(lines)


def format_case_detail(case_row: dict[str, Any], evidence_items: list[dict[str, Any]]) -> str:
    lines = [
        f"Case #{case_row['id']} : {case_row['name']} [{case_row['status']}]",
        f"Created : {case_row['created_at']}",
        f"Notes   : {case_row['notes'] or '(none)'}",
        "",
        f"{'ID':<4} {'FILE':<22} {'SIZE':>10}  {'SHA-256':<18} COLLECTED (UTC)",
    ]
    if not evidence_items:
        lines.append("  (no evidence registered in this case)")
        return "\n".join(lines)
    for item in evidence_items:
        short_hash = f"{item['sha256'][:16]}.."
        lines.append(
            f"{item['id']:<4} {item['file_name'][:22]:<22} {item['size']:>10}  "
            f"{short_hash:<18} {item['collected_at']}"
        )
    return "\n".join(lines)


def format_forensics_tui_report(manager: ForensicsManager) -> str:
    """Render live Forensics overview for the [3] ACTIVE VIEW panel."""
    cases = manager.db.list_cases()
    recent = manager.db.list_evidence(limit=6)
    open_count = sum(1 for c in cases if c["status"] == "OPEN")
    total_items = sum(int(c["evidence_count"]) for c in cases)

    lines = [
        f"Database : {manager.db.path}",
        f"Cases    : {len(cases)} total ({open_count} OPEN)  |  Evidence Items: {total_items}",
        "Policy   : Read-only hashing; analyse copies only, preserve originals.",
        "",
        "RECENT CASES",
        f"{'ID':<4} {'NAME':<20} {'STATUS':<8} {'ITEMS':>5}  CREATED (UTC)",
    ]
    if not cases:
        lines.append("  (none — run `shadowterm forensics hash <file> --case <name>`)")
    else:
        for c in cases[:4]:
            lines.append(
                f"{c['id']:<4} {c['name'][:20]:<20} {c['status']:<8} {c['evidence_count']:>5}  {c['created_at']}"
            )

    lines.extend(
        [
            "",
            "RECENT EVIDENCE (SHA-256)",
            f"{'CASE':<14} {'FILE':<18} {'SIZE':>9}  DIGEST",
        ]
    )
    if not recent:
        lines.append("  (no evidence hashes recorded yet)")
    else:
        for item in recent:
            lines.append(
                f"{item['case_name'][:14]:<14} {item['file_name'][:18]:<18} "
                f"{item['size']:>9}  {item['sha256'][:24]}..."
            )
    return "\n".join(lines)
