"""DarkWatch: Defensive tracking of published dark-web & ransomware threat research."""
from __future__ import annotations

import json
import logging
import urllib.error
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from shadowterm.database.db import ShadowTermDB, utc_now_iso
from shadowterm.modules.threatwatch import (
    FeedSpec,
    FetcherFn,
    SyncResult,
    fetch_https_bytes,
    normalize_timestamp,
    parse_rss_or_atom,
)

log = logging.getLogger("shadowterm.modules.darkwatch")

_DARKWEB_KEYWORDS: tuple[str, ...] = (
    "ransomware",
    "dark web",
    "darkweb",
    "extortion",
    "data breach",
    "leak site",
    "initial access",
    "infostealer",
    "stealer",
    "malware",
    "threat actor",
    "lockbit",
    "clop",
    "blackcat",
    "akira",
    "ransomhub",
)

DEFAULT_DARKWATCH_FEEDS: tuple[FeedSpec, ...] = (
    FeedSpec(
        name="darkwatch:ransomware_live",
        url="https://api.ransomware.live/v2/recentvictims",
        kind="ransomware_live",
    ),
    FeedSpec(
        name="darkwatch:bleeping_research",
        url="https://www.bleepingcomputer.com/feed/",
        kind="research_rss",
    ),
)


def parse_ransomware_live(payload: bytes, source: str, limit: int = 40) -> list[dict[str, Any]]:
    """Parse public ransomware.live v2 recent victims JSON research feed."""
    data = json.loads(payload.decode("utf-8", errors="replace"))
    if isinstance(data, dict):
        entries = data.get("victims") or data.get("data") or []
    elif isinstance(data, list):
        entries = data
    else:
        return []

    now = utc_now_iso()
    records: list[dict[str, Any]] = []
    for row in entries[:limit]:
        if not isinstance(row, dict):
            continue
        group = str(row.get("group") or row.get("group_name") or "unknown").strip()
        victim = str(row.get("victim") or row.get("post_title") or "unspecified").strip()
        country = str(row.get("country") or "").strip()
        sector = str(row.get("activity") or row.get("sector") or "").strip()
        published = row.get("published") or row.get("discovered")

        meta_parts = [p for p in (sector, country) if p]
        meta = f" ({', '.join(meta_parts)})" if meta_parts else ""
        title = f"[{group}] Extortion claim: {victim}{meta}"
        records.append(
            {
                "source": source,
                "title": title,
                "indicator": f"actor:{group.lower()}",
                "severity": "HIGH",
                "published_at": normalize_timestamp(str(published) if published else None),
                "fetched_at": now,
            }
        )
    return records


class DarkWatchManager:
    """Synchronizes published open-web dark-web research into SQLite (no Tor scraping)."""

    def __init__(
        self,
        db: ShadowTermDB | None = None,
        feeds: tuple[FeedSpec, ...] = DEFAULT_DARKWATCH_FEEDS,
        fetcher: FetcherFn = fetch_https_bytes,
    ) -> None:
        self.db = db if db is not None else ShadowTermDB()
        self.feeds = feeds
        self.fetcher = fetcher

    def sync(self, timeout: float = 15.0) -> list[SyncResult]:
        results: list[SyncResult] = []
        for feed in self.feeds:
            try:
                raw = self.fetcher(feed.url, timeout)
                if feed.kind == "ransomware_live":
                    items = parse_ransomware_live(raw, source=feed.name)
                else:
                    items = parse_rss_or_atom(
                        raw,
                        source=feed.name,
                        keyword_filter=_DARKWEB_KEYWORDS,
                    )
                inserted = self.db.upsert_threat_items(items)
                self.db.update_feed_state(feed.name, success=True)
                self.db.record_event(
                    source="darkwatch",
                    severity="INFO",
                    summary=f"Synced {feed.name}: {inserted} new of {len(items)} research items",
                    raw_ref=feed.url,
                )
                results.append(
                    SyncResult(
                        feed_name=feed.name,
                        ok=True,
                        fetched=len(items),
                        inserted=inserted,
                    )
                )
            except (urllib.error.URLError, OSError, ValueError, ET.ParseError, json.JSONDecodeError) as exc:
                err_msg = str(exc)
                log.warning("DarkWatch sync failed for %s: %s", feed.name, err_msg)
                self.db.update_feed_state(feed.name, success=False, error=err_msg)
                results.append(
                    SyncResult(
                        feed_name=feed.name,
                        ok=False,
                        fetched=0,
                        inserted=0,
                        error=err_msg,
                    )
                )
        return results

    def ingest_local_file(self, path: str | Path, source_label: str = "local_research") -> int:
        """Import a local JSON or RSS dark-web research digest for offline environments."""
        target = Path(path).expanduser()
        raw = target.read_bytes()
        source = f"darkwatch:{source_label}"
        stripped = raw.lstrip()
        if stripped.startswith((b"{", b"[")):
            items = parse_ransomware_live(raw, source=source)
        else:
            items = parse_rss_or_atom(raw, source=source, keyword_filter=_DARKWEB_KEYWORDS)
        inserted = self.db.upsert_threat_items(items)
        self.db.update_feed_state(source, success=True)
        return inserted

    def list_items(
        self,
        severity: str | None = None,
        query: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        return self.db.list_threat_items(
            source_prefix="darkwatch:",
            severity=severity,
            query=query,
            limit=limit,
        )
