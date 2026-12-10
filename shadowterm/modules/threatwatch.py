"""ThreatWatch: Public cyber-threat intelligence feed ingestion and local SQLite cache."""
from __future__ import annotations

import json
import logging
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable

from shadowterm.database.db import ShadowTermDB, utc_now_iso

log = logging.getLogger("shadowterm.modules.threatwatch")

_USER_AGENT = "ShadowTerm/0.5 (Linux defensive security workstation)"
_MAX_FEED_BYTES = 4 * 1024 * 1024  # 4 MiB cap to protect RPi 4 RAM
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

FetcherFn = Callable[[str, float], bytes]


@dataclass(frozen=True)
class FeedSpec:
    name: str
    url: str
    kind: str  # "cisa_kev" | "rss"


@dataclass(frozen=True)
class SyncResult:
    feed_name: str
    ok: bool
    fetched: int
    inserted: int
    error: str | None = None


DEFAULT_THREAT_FEEDS: tuple[FeedSpec, ...] = (
    FeedSpec(
        name="threatwatch:cisa_kev",
        url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        kind="cisa_kev",
    ),
    FeedSpec(
        name="threatwatch:cisa_advisories",
        url="https://www.cisa.gov/cybersecurity-advisories/all.xml",
        kind="rss",
    ),
)


def fetch_https_bytes(url: str, timeout: float = 15.0) -> bytes:
    """Download an HTTPS feed with strict scheme validation and size cap."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Only HTTPS feed URLs are permitted: {url}")

    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read(_MAX_FEED_BYTES + 1)
    if len(raw) > _MAX_FEED_BYTES:
        raise ValueError(f"Feed exceeded {_MAX_FEED_BYTES} byte safety limit: {url}")
    return raw


def normalize_timestamp(raw: str | None) -> str | None:
    """Normalize RFC-2822 or ISO date strings to UTC ISO-8601 when possible."""
    if not raw or not raw.strip():
        return None
    val = raw.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", val):
        return f"{val}T00:00:00Z"
    if re.match(r"^\d{4}-\d{2}-\d{2}T", val):
        return val
    try:
        dt = parsedate_to_datetime(val)
        return dt.utctimetuple() and dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return val[:32]


def extract_cve(text: str) -> str | None:
    match = _CVE_RE.search(text)
    return match.group(0).upper() if match else None


def infer_severity(text: str, default: str = "MEDIUM") -> str:
    lower = text.lower()
    if any(k in lower for k in ("zero-day", "0-day", "critical", "actively exploited", "ransomware", "rce")):
        return "CRITICAL"
    if any(k in lower for k in ("high", "vulnerability", "exploit", "advisory", "backdoor", "botnet")):
        return "HIGH"
    if any(k in lower for k in ("medium", "phishing", "alert", "update")):
        return "MEDIUM"
    return default


def parse_cisa_kev(payload: bytes, source: str, limit: int = 50) -> list[dict[str, Any]]:
    """Parse CISA Known Exploited Vulnerabilities JSON catalog."""
    data = json.loads(payload.decode("utf-8", errors="replace"))
    vulns = data.get("vulnerabilities", [])
    if not isinstance(vulns, list):
        return []

    sorted_vulns = sorted(
        vulns,
        key=lambda v: str(v.get("dateAdded") or ""),
        reverse=True,
    )[:limit]

    now = utc_now_iso()
    records: list[dict[str, Any]] = []
    for v in sorted_vulns:
        cve = str(v.get("cveID") or "").strip() or None
        vendor = str(v.get("vendorProject") or "").strip()
        product = str(v.get("product") or "").strip()
        name = str(v.get("vulnerabilityName") or "Known Exploited Vulnerability").strip()
        ransomware = str(v.get("knownRansomwareCampaignUse") or "").strip().lower()
        severity = "CRITICAL" if ransomware == "known" else "HIGH"
        prefix = f"{vendor} {product}".strip()
        title = f"{prefix}: {name}" if prefix else name
        records.append(
            {
                "source": source,
                "title": title,
                "indicator": cve,
                "severity": severity,
                "published_at": normalize_timestamp(v.get("dateAdded")),
                "fetched_at": now,
            }
        )
    return records


def parse_rss_or_atom(
    payload: bytes,
    source: str,
    limit: int = 40,
    keyword_filter: tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """Parse standard RSS 2.0 or Atom XML feeds using stdlib ElementTree."""
    root = ET.fromstring(payload)
    entries = root.findall(".//item")
    is_atom = False
    if not entries:
        entries = root.findall(".//{http://www.w3.org/2005/Atom}entry")
        is_atom = True

    now = utc_now_iso()
    records: list[dict[str, Any]] = []
    for entry in entries:
        if is_atom:
            title = (entry.findtext("{http://www.w3.org/2005/Atom}title") or "").strip()
            pub = (
                entry.findtext("{http://www.w3.org/2005/Atom}updated")
                or entry.findtext("{http://www.w3.org/2005/Atom}published")
            )
            summary = (entry.findtext("{http://www.w3.org/2005/Atom}summary") or "").strip()
        else:
            title = (entry.findtext("title") or "").strip()
            pub = entry.findtext("pubDate") or entry.findtext("dc:date")
            summary = (entry.findtext("description") or "").strip()

        if not title:
            continue

        combined = f"{title} {summary}"
        if keyword_filter and not any(kw in combined.lower() for kw in keyword_filter):
            continue

        records.append(
            {
                "source": source,
                "title": title,
                "indicator": extract_cve(combined),
                "severity": infer_severity(combined, default="MEDIUM"),
                "published_at": normalize_timestamp(pub),
                "fetched_at": now,
            }
        )
        if len(records) >= limit:
            break
    return records


class ThreatWatchManager:
    """Synchronizes and queries public cyber-threat intelligence feeds."""

    def __init__(
        self,
        db: ShadowTermDB | None = None,
        feeds: tuple[FeedSpec, ...] = DEFAULT_THREAT_FEEDS,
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
                if feed.kind == "cisa_kev":
                    items = parse_cisa_kev(raw, source=feed.name)
                else:
                    items = parse_rss_or_atom(raw, source=feed.name)
                inserted = self.db.upsert_threat_items(items)
                self.db.update_feed_state(feed.name, success=True)
                self.db.record_event(
                    source="threatwatch",
                    severity="INFO",
                    summary=f"Synced {feed.name}: {inserted} new of {len(items)} items",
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
                log.warning("ThreatWatch sync failed for %s: %s", feed.name, err_msg)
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

    def list_items(
        self,
        severity: str | None = None,
        query: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        return self.db.list_threat_items(
            source_prefix="threatwatch:",
            severity=severity,
            query=query,
            limit=limit,
        )


def format_threat_items_table(
    items: list[dict[str, Any]],
    title: str,
    db_path: Path,
    empty_hint: str,
) -> str:
    lines = [
        f"{title}  |  Database: {db_path}",
        f"{'ID':<4} {'SEV':<8} {'INDICATOR':<16} {'SOURCE':<20} {'PUBLISHED':<10} TITLE",
    ]
    if not items:
        lines.append(f"  ({empty_hint})")
        return "\n".join(lines)
    for item in items:
        sev = str(item["severity"])[:8]
        ind = (item["indicator"] or "-")[:16]
        src = str(item["source"]).split(":", 1)[-1][:20]
        pub = (item["published_at"] or item["fetched_at"] or "-")[:10]
        headline = str(item["title"])
        if len(headline) > 56:
            headline = headline[:53] + "..."
        lines.append(
            f"{item['id']:<4} {sev:<8} {ind:<16} {src:<20} {pub:<10} {headline}"
        )
    return "\n".join(lines)


def format_sync_results(results: list[SyncResult]) -> str:
    lines = ["Feed Synchronization Report"]
    for res in results:
        if res.ok:
            lines.append(
                f"  [OK  ] {res.feed_name:<28} fetched={res.fetched:<3} new={res.inserted}"
            )
        else:
            lines.append(f"  [FAIL] {res.feed_name:<28} {res.error}")
    return "\n".join(lines)


def format_threatwatch_summary_panel(db: ShadowTermDB) -> str:
    """Format live counts for the top-right THREAT INTEL [2] summary panel."""
    summary = db.threat_summary()
    last_sync = summary["last_sync"]
    sync_label = last_sync.replace("T", " ").rstrip("Z") if last_sync else "[dim]Never (press 2 -> s)[/]"
    status_tag = (
        f"[bold #00ff88]{summary['total']}[/]"
        if summary["total"] > 0
        else "[dim]0 (Offline)[/]"
    )
    high_tag = (
        f"[bold #ff5555]{summary['high_priority']}[/]"
        if summary["high_priority"] > 0
        else "[dim]0[/]"
    )
    return (
        f"Reports:    {status_tag} (TW:{summary['threatwatch']} DW:{summary['darkwatch']})\n"
        f"Indicators: [bold]{summary['indicators']}[/]\n"
        f"High/Crit:  {high_tag}\n"
        f"Last sync:  {sync_label}"
    )
