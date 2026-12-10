"""Local-first SQLite persistence with parameterized queries and restrictive file permissions."""
from __future__ import annotations

import logging
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("shadowterm.database")
_SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_db_path(configured_path: str | None = None) -> Path:
    """Resolve the local SQLite database path under XDG_STATE_HOME."""
    if configured_path:
        return Path(configured_path).expanduser()
    env_override = os.environ.get("SHADOWTERM_DB")
    if env_override:
        return Path(env_override).expanduser()
    state_home = os.environ.get("XDG_STATE_HOME") or str(
        Path.home() / ".local" / "state"
    )
    return Path(state_home) / "shadowterm" / "shadowterm.db"


class ShadowTermDB:
    """Thin parameterized SQLite wrapper for cases, evidence, events, and threat state."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.path = default_db_path(str(db_path) if db_path is not None else None)
        self._ensure_storage_permissions()
        self.initialize()

    def _ensure_storage_permissions(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def initialize(self) -> None:
        schema_sql = _SCHEMA_FILE.read_text(encoding="utf-8")
        with self.connect() as conn:
            conn.executescript(schema_sql)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def record_event(
        self,
        source: str,
        severity: str,
        summary: str,
        raw_ref: str | None = None,
        ts: str | None = None,
    ) -> int:
        timestamp = ts or utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO events (ts, source, severity, summary, raw_ref) VALUES (?, ?, ?, ?, ?)",
                (timestamp, source, severity.upper(), summary, raw_ref),
            )
            return int(cur.lastrowid or 0)

    def create_case(self, name: str, notes: str = "") -> dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Case name must not be empty")
        created_at = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO cases (name, created_at, status, notes) VALUES (?, ?, 'OPEN', ?)",
                (clean_name, created_at, notes.strip()),
            )
            case_id = int(cur.lastrowid or 0)
            row = conn.execute(
                "SELECT id, name, created_at, status, notes FROM cases WHERE id = ?",
                (case_id,),
            ).fetchone()
        return dict(row) if row is not None else {}

    def get_case(self, identifier: str | int) -> dict[str, Any] | None:
        with self.connect() as conn:
            if isinstance(identifier, int) or (
                isinstance(identifier, str) and identifier.isdigit()
            ):
                row = conn.execute(
                    "SELECT id, name, created_at, status, notes FROM cases WHERE id = ?",
                    (int(identifier),),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT id, name, created_at, status, notes FROM cases WHERE name = ?",
                    (str(identifier).strip(),),
                ).fetchone()
        return dict(row) if row is not None else None

    def get_or_create_case(self, name: str, notes: str = "") -> dict[str, Any]:
        existing = self.get_case(name)
        if existing is not None:
            return existing
        return self.create_case(name=name, notes=notes)

    def list_cases(self) -> list[dict[str, Any]]:
        query = """
        SELECT
            c.id,
            c.name,
            c.created_at,
            c.status,
            c.notes,
            COUNT(e.id) AS evidence_count
        FROM cases c
        LEFT JOIN evidence e ON e.case_id = c.id
        GROUP BY c.id
        ORDER BY c.id DESC
        """
        with self.connect() as conn:
            rows = conn.execute(query).fetchall()
        return [dict(r) for r in rows]

    def close_case(self, identifier: str | int) -> dict[str, Any] | None:
        target = self.get_case(identifier)
        if target is None:
            return None
        with self.connect() as conn:
            conn.execute(
                "UPDATE cases SET status = 'CLOSED' WHERE id = ?",
                (target["id"],),
            )
        return self.get_case(target["id"])

    def add_evidence(
        self,
        case_id: int,
        file_name: str,
        file_path: str,
        size: int,
        sha256: str,
        notes: str = "",
        collected_at: str | None = None,
    ) -> dict[str, Any]:
        ts = collected_at or utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO evidence (case_id, file_name, file_path, size, sha256, collected_at, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (case_id, file_name, file_path, int(size), sha256.lower(), ts, notes.strip()),
            )
            ev_id = int(cur.lastrowid or 0)
            row = conn.execute(
                """
                SELECT id, case_id, file_name, file_path, size, sha256, collected_at, notes
                FROM evidence WHERE id = ?
                """,
                (ev_id,),
            ).fetchone()
        return dict(row) if row is not None else {}

    def list_evidence(self, case_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if case_id is not None:
                rows = conn.execute(
                    """
                    SELECT e.id, e.case_id, c.name AS case_name, e.file_name, e.file_path,
                           e.size, e.sha256, e.collected_at, e.notes
                    FROM evidence e
                    JOIN cases c ON c.id = e.case_id
                    WHERE e.case_id = ?
                    ORDER BY e.id ASC
                    LIMIT ?
                    """,
                    (case_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT e.id, e.case_id, c.name AS case_name, e.file_name, e.file_path,
                           e.size, e.sha256, e.collected_at, e.notes
                    FROM evidence e
                    JOIN cases c ON c.id = e.case_id
                    ORDER BY e.id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]



    def upsert_threat_items(self, items: list[dict[str, Any]]) -> int:
        """Insert threat/research records, skipping existing (source, title, indicator) rows."""
        inserted = 0
        with self.connect() as conn:
            for item in items:
                source = str(item["source"]).strip()
                title = str(item["title"]).strip()
                indicator = (item.get("indicator") or "").strip() or None
                severity = str(item.get("severity") or "INFO").upper()
                published_at = (item.get("published_at") or "").strip() or None
                fetched_at = str(item.get("fetched_at") or utc_now_iso())

                exists = conn.execute(
                    """
                    SELECT 1 FROM threat_items
                    WHERE source = ? AND title = ? AND COALESCE(indicator, '') = COALESCE(?, '')
                    LIMIT 1
                    """,
                    (source, title, indicator),
                ).fetchone()
                if exists is not None:
                    continue

                conn.execute(
                    """
                    INSERT INTO threat_items (source, title, indicator, severity, published_at, fetched_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (source, title, indicator, severity, published_at, fetched_at),
                )
                inserted += 1
        return inserted

    def list_threat_items(
        self,
        source_prefix: str | None = None,
        severity: str | None = None,
        query: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Query stored threat and dark-web research records with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []

        if source_prefix:
            clauses.append("source LIKE ?")
            params.append(f"{source_prefix}%")
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if query:
            like = f"%{query.strip()}%"
            clauses.append("(title LIKE ? OR COALESCE(indicator, '') LIKE ? OR source LIKE ?)")
            params.extend([like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, source, title, indicator, severity, published_at, fetched_at
            FROM threat_items
            {where_sql}
            ORDER BY COALESCE(published_at, fetched_at) DESC, id DESC
            LIMIT ?
        """
        params.append(int(limit))
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def update_feed_state(
        self, feed_name: str, success: bool, error: str | None = None
    ) -> None:
        """Record latest sync success or error timestamp for a named feed."""
        now = utc_now_iso()
        with self.connect() as conn:
            if success:
                conn.execute(
                    """
                    INSERT INTO feed_state (feed_name, last_success, last_error)
                    VALUES (?, ?, NULL)
                    ON CONFLICT(feed_name) DO UPDATE SET
                        last_success = excluded.last_success,
                        last_error = NULL
                    """,
                    (feed_name, now),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO feed_state (feed_name, last_success, last_error)
                    VALUES (?, NULL, ?)
                    ON CONFLICT(feed_name) DO UPDATE SET
                        last_error = excluded.last_error
                    """,
                    (feed_name, f"{now}: {error or 'unknown error'}"),
                )

    def list_feed_states(self, prefix: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if prefix:
                rows = conn.execute(
                    "SELECT feed_name, last_success, last_error FROM feed_state WHERE feed_name LIKE ? ORDER BY feed_name",
                    (f"{prefix}%",),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT feed_name, last_success, last_error FROM feed_state ORDER BY feed_name"
                ).fetchall()
        return [dict(r) for r in rows]


    def threat_summary(self) -> dict[str, Any]:
        """Aggregate counts and last sync time for dashboard summary panels."""
        with self.connect() as conn:
            counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN source LIKE 'threatwatch:%' THEN 1 ELSE 0 END) AS threatwatch_count,
                    SUM(CASE WHEN source LIKE 'darkwatch:%' THEN 1 ELSE 0 END) AS darkwatch_count,
                    SUM(CASE WHEN indicator IS NOT NULL AND indicator != '' THEN 1 ELSE 0 END) AS indicator_count,
                    SUM(CASE WHEN severity IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END) AS high_priority_count
                FROM threat_items
                """
            ).fetchone()
            sync_row = conn.execute(
                "SELECT MAX(last_success) AS last_sync FROM feed_state"
            ).fetchone()

        return {
            "total": int(counts["total"] or 0) if counts else 0,
            "threatwatch": int(counts["threatwatch_count"] or 0) if counts else 0,
            "darkwatch": int(counts["darkwatch_count"] or 0) if counts else 0,
            "indicators": int(counts["indicator_count"] or 0) if counts else 0,
            "high_priority": int(counts["high_priority_count"] or 0) if counts else 0,
            "last_sync": sync_row["last_sync"] if sync_row else None,
        }


    def list_events(
        self,
        source: str | None = None,
        severity: str | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query ShadowTerm's internal SQLite audit events table."""
        clauses: list[str] = []
        params: list[Any] = []

        if source:
            clauses.append("source = ?")
            params.append(source.strip())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if query:
            like = f"%{query.strip()}%"
            clauses.append("(summary LIKE ? OR source LIKE ? OR COALESCE(raw_ref, '') LIKE ?)")
            params.extend([like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, ts, source, severity, summary, raw_ref
            FROM events
            {where_sql}
            ORDER BY ts DESC, id DESC
            LIMIT ?
        """
        params.append(int(limit))
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
   
