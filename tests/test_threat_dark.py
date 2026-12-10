"""Offline unit tests for ThreatWatch, DarkWatch, and ThreatIntelPanel."""
from __future__ import annotations

import asyncio
import json

import pytest

from shadowterm.cli import main
from shadowterm.config import Settings
from shadowterm.database.db import ShadowTermDB
from shadowterm.interface.dashboard import ShadowTermApp
from shadowterm.interface.panels import ThreatIntelPanel
from shadowterm.modules.darkwatch import DEFAULT_DARKWATCH_FEEDS, DarkWatchManager
from shadowterm.modules.threatwatch import DEFAULT_THREAT_FEEDS, ThreatWatchManager

SAMPLE_KEV = json.dumps(
    {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-4242",
                "vendorProject": "LinuxEdge",
                "product": "Gateway",
                "vulnerabilityName": "Remote Code Execution",
                "dateAdded": "2026-12-05",
                "knownRansomwareCampaignUse": "Known",
            }
        ]
    }
).encode("utf-8")

SAMPLE_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>Advisory: Active Exploitation of CVE-2026-9999</title>
    <pubDate>Tue, 08 Dec 2026 10:00:00 GMT</pubDate>
    <description>Ransomware extortion campaign targeting unpatched appliances.</description>
  </item>
  <item>
    <title>Unrelated Consumer Hardware Review</title>
    <pubDate>Tue, 08 Dec 2026 09:00:00 GMT</pubDate>
    <description>New mechanical keyboard benchmarks.</description>
  </item>
</channel></rss>
"""

SAMPLE_RANSOMWARE_LIVE = json.dumps(
    [
        {
            "group": "Akira",
            "victim": "Example Logistics Corp",
            "country": "US",
            "activity": "Transport",
            "published": "2026-12-08T12:00:00Z",
        }
    ]
).encode("utf-8")


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("SHADOWTERM_CONFIG", raising=False)
    monkeypatch.delenv("SHADOWTERM_DB", raising=False)


def test_threatwatch_sync_parses_and_deduplicates(tmp_path) -> None:
    db = ShadowTermDB(tmp_path / "tw.db")

    def fake_fetch(url: str, _timeout: float) -> bytes:
        return SAMPLE_KEV if url.endswith(".json") else SAMPLE_RSS

    mgr = ThreatWatchManager(db=db, feeds=DEFAULT_THREAT_FEEDS, fetcher=fake_fetch)
    first = mgr.sync()
    assert all(r.ok for r in first)
    assert sum(r.inserted for r in first) == 3

    # Re-syncing identical data inserts zero duplicates
    second = mgr.sync()
    assert sum(r.inserted for r in second) == 0

    items = mgr.list_items(query="CVE-2026-4242")
    assert len(items) == 1
    assert items[0]["severity"] == "CRITICAL"


def test_darkwatch_sync_filters_research_and_records_errors(tmp_path) -> None:
    db = ShadowTermDB(tmp_path / "dw.db")

    def fake_fetch(url: str, _timeout: float) -> bytes:
        if "ransomware.live" in url:
            return SAMPLE_RANSOMWARE_LIVE
        return SAMPLE_RSS

    mgr = DarkWatchManager(db=db, feeds=DEFAULT_DARKWATCH_FEEDS, fetcher=fake_fetch)
    results = mgr.sync()
    assert all(r.ok for r in results)
    # 1 ransomware.live item + 1 keyword-matched RSS item (keyboard review filtered out)
    items = mgr.list_items()
    assert len(items) == 2
    assert any(it["indicator"] == "actor:akira" for it in items)

    # Verify offline local import works too
    local_json = tmp_path / "offline_research.json"
    local_json.write_bytes(SAMPLE_RANSOMWARE_LIVE)
    assert mgr.ingest_local_file(local_json, source_label="offline") == 1


def test_cli_threatwatch_and_darkwatch_offline(capsys) -> None:
    assert main(["threatwatch"]) == 0
    assert "THREATWATCH" in capsys.readouterr().out

    assert main(["darkwatch"]) == 0
    assert "DARKWATCH" in capsys.readouterr().out

    assert main(["threatwatch", "search", "CVE-2026"]) == 0
    assert main(["darkwatch", "search", "akira"]) == 0


def test_tui_opens_threatintel_panel_and_toggles_scope(tmp_path) -> None:
    db_path = tmp_path / "tui_intel.db"
    db = ShadowTermDB(db_path)
    db.upsert_threat_items(
        [
            {
                "source": "threatwatch:cisa_kev",
                "title": "Sample KEV Entry",
                "indicator": "CVE-2026-4242",
                "severity": "CRITICAL",
                "published_at": "2026-12-08T00:00:00Z",
            },
            {
                "source": "darkwatch:ransomware_live",
                "title": "[Akira] Sample Research",
                "indicator": "actor:akira",
                "severity": "HIGH",
                "published_at": "2026-12-08T01:00:00Z",
            },
        ]
    )

    async def _run() -> None:
        settings = Settings(database_path=str(db_path))
        app = ShadowTermApp(settings=settings)
        async with app.run_test() as pilot:
            await pilot.press("2")
            panel = app.query_one("#panel-threatintel", ThreatIntelPanel)
            assert panel.display is True
            assert len(panel._items) == 2

            await pilot.press("t")  # ALL -> THREATWATCH
            assert len(panel._items) == 1
            await pilot.press("t")  # THREATWATCH -> DARKWATCH
            assert len(panel._items) == 1

    asyncio.run(_run())
